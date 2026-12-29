//! Hardened shell command parser: single-pass quote-aware incremental lexer,
//! recursion and expansion caps, heredoc/here-string handling, wrapper/subshell
//! unwrapping, copy-on-write variable tracking, and accurate `cwd` tracking.

use crate::path;
use crate::shlex;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Maximum recursion depth across nested parsing (`$(...)`, `bash -c`, `eval`, heredocs).
pub const MAX_PARSE_DEPTH: usize = 32;

/// Maximum total parsed commands emitted across a single parse call.
pub const MAX_PARSE_COMMANDS: usize = 1024;

/// Maximum total parser/lexer steps allowed across a single parse call.
pub const MAX_PARSE_STEPS: usize = 16_384;

/// Maximum byte length allowed for any single variable expansion.
pub const MAX_VAR_EXPAND_BYTES: usize = 65_536;

/// Maximum number of tracked environment variables in a single environment map.
pub const MAX_ENV_VARS: usize = 256;

/// Maximum total byte size of keys and values in a single environment map.
pub const MAX_TOTAL_ENV_BYTES: usize = 262_144;

/// Maximum cumulative bytes of cloned/mutated environment snapshots across a parse.
pub const MAX_ENV_SNAPSHOT_BYTES: usize = 1_048_576;

/// Maximum wrapper unwrapping depth before failing closed as `unparseable`.
const MAX_WRAPPER_DEPTH: usize = 64;

/// Maximum byte length allowed for any single physical input line.
pub const MAX_LINE_BYTES: usize = 262_144;

/// Maximum byte length allowed for a tracked working directory (`cwd`).
pub const MAX_CWD_BYTES: usize = 4096;

/// Maximum number of prefix variable assignments allowed on a single command.
pub const MAX_PREFIX_ASSIGNS: usize = 64;

/// Maximum total byte size (keys + values) of prefix variable assignments on a single command.
pub const MAX_PREFIX_ASSIGN_BYTES: usize = 65_536;

/// Underlying map for tracked shell variables.
/// `None` indicates the variable was assigned an unknown, dynamic, or oversized value.
pub type EnvMap = BTreeMap<String, Option<String>>;

/// Copy-on-write tracked shell environment (`Arc::make_mut` on write, `Arc::clone` on read).
pub type Env = Arc<EnvMap>;

const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!",
];

/// One parsed simple command with its argv tokens, inline assignments, working directory,
/// and tracked environment snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCommand {
    pub seg: Vec<String>,
    pub assigns: BTreeMap<String, String>,
    pub cwd: Option<Arc<str>>,
    pub env: Env,
    pub allow_process_env: bool,
}

/// Alias for [`ParsedCommand`].
pub type Item = ParsedCommand;

/// Direction of a parsed shell I/O redirection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectKind {
    /// Input redirection (`<`, `<&` with target word).
    Input,
    /// Output redirection (`>`, `>>`, `>|`, `&>`, `&>>`, `>&` with target word).
    Output,
    /// Read-write redirection (`<>`).
    ReadWrite,
}

/// One parsed file redirection target with its tracked working directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRedirect {
    pub kind: RedirectKind,
    pub target: String,
    pub cwd: Option<Arc<str>>,
}

/// Structured result returned by the hardened shell parser.
///
/// Policy evaluators should inspect `unparseable` and fail closed (deny or ask)
/// whenever a command cannot be safely parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseResult {
    pub commands: Vec<ParsedCommand>,
    pub redirects: Vec<ParsedRedirect>,
    pub unparseable: bool,
    pub unparseable_reason: Option<String>,
}

impl ParseResult {
    fn new() -> Self {
        Self {
            commands: Vec::new(),
            redirects: Vec::new(),
            unparseable: false,
            unparseable_reason: None,
        }
    }

    fn mark_unparseable(&mut self, reason: impl Into<String>) {
        if !self.unparseable {
            self.unparseable = true;
            self.unparseable_reason = Some(reason.into());
        }
    }
}

struct ParseBudget {
    commands: usize,
    max_commands: usize,
    steps: usize,
    max_steps: usize,
    env_snapshot_bytes: usize,
    max_env_snapshot_bytes: usize,
    empty_env: Env,
    allow_process_env: bool,
}

impl ParseBudget {
    fn with_process_env(allow_process_env: bool) -> Self {
        Self {
            commands: 0,
            max_commands: MAX_PARSE_COMMANDS,
            steps: 0,
            max_steps: MAX_PARSE_STEPS,
            env_snapshot_bytes: 0,
            max_env_snapshot_bytes: MAX_ENV_SNAPSHOT_BYTES,
            empty_env: Arc::new(EnvMap::new()),
            allow_process_env,
        }
    }

    fn step(&mut self, result: &mut ParseResult) -> bool {
        if result.unparseable {
            return false;
        }
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.max_steps {
            result.mark_unparseable("parse step budget exceeded");
            return false;
        }
        true
    }

    fn step_err(&mut self) -> Result<(), String> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.max_steps {
            return Err("parse step budget exceeded".into());
        }
        Ok(())
    }

    fn record_command(&mut self, result: &mut ParseResult) -> bool {
        if result.unparseable {
            return false;
        }
        self.commands = self.commands.saturating_add(1);
        if self.commands > self.max_commands {
            result.mark_unparseable("parsed command count budget exceeded");
            return false;
        }
        true
    }
}

fn env_map_bytes(map: &EnvMap) -> usize {
    map.iter()
        .map(|(k, v)| k.len() + v.as_deref().map_or(0, str::len))
        .sum()
}

fn env_set(
    env: &mut Env,
    key: String,
    val: Option<String>,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) -> bool {
    if result.unparseable {
        return false;
    }

    let existing_val_bytes = env
        .get(&key)
        .map(|v| v.as_deref().map_or(0, str::len))
        .unwrap_or(0);
    let key_exists = env.contains_key(&key);

    if !key_exists && env.len() >= MAX_ENV_VARS {
        result.mark_unparseable("tracked environment variable count limit exceeded");
        return false;
    }

    let current_bytes = env_map_bytes(env);
    let new_val_bytes = val.as_deref().map_or(0, str::len);
    let added_key_bytes = if key_exists { 0 } else { key.len() };
    let projected_bytes = current_bytes
        .saturating_sub(existing_val_bytes)
        .saturating_add(added_key_bytes)
        .saturating_add(new_val_bytes);

    if projected_bytes > MAX_TOTAL_ENV_BYTES {
        result.mark_unparseable("tracked environment byte size limit exceeded");
        return false;
    }

    let clone_cost = if Arc::strong_count(env) > 1 {
        current_bytes
            .saturating_add(env.len().saturating_mul(64))
            .max(64)
    } else {
        0
    };
    let delta_cost = added_key_bytes.saturating_add(new_val_bytes);
    let next_snapshot_bytes = budget
        .env_snapshot_bytes
        .saturating_add(clone_cost)
        .saturating_add(delta_cost);

    if next_snapshot_bytes > budget.max_env_snapshot_bytes {
        result.mark_unparseable("tracked environment snapshot byte budget exceeded");
        return false;
    }

    budget.env_snapshot_bytes = next_snapshot_bytes;
    Arc::make_mut(env).insert(key, val);
    true
}

fn env_remove(
    env: &mut Env,
    key: &str,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) -> bool {
    if result.unparseable {
        return false;
    }
    if !env.contains_key(key) {
        return true;
    }
    let clone_cost = if Arc::strong_count(env) > 1 {
        env_map_bytes(env)
            .saturating_add(env.len().saturating_mul(64))
            .max(64)
    } else {
        0
    };
    let next_snapshot_bytes = budget.env_snapshot_bytes.saturating_add(clone_cost);
    if next_snapshot_bytes > budget.max_env_snapshot_bytes {
        result.mark_unparseable("tracked environment snapshot byte budget exceeded");
        return false;
    }
    budget.env_snapshot_bytes = next_snapshot_bytes;
    Arc::make_mut(env).remove(key);
    true
}

fn env_clear(env: &mut Env, budget: &mut ParseBudget) {
    *env = Arc::clone(&budget.empty_env);
}

fn push_command(result: &mut ParseResult, budget: &mut ParseBudget, cmd: ParsedCommand) {
    if budget.record_command(result) {
        result.commands.push(cmd);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Semi,
    DoubleSemi,
    AndIf,
    OrIf,
    Pipe,
    PipeAmp,
    Amp,
    LParen,
    RParen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RedirectOp {
    /// Standard redirect expecting a following target word (`<`, `>`, `>>`, `>|`, `<>`, `&>`, `&>>`).
    NeedsWord(RedirectKind),
    /// Here-string (`<<<`) expecting a following word whose body may feed a shell interpreter.
    HereString,
    /// File-descriptor duplication (`<&`, `>&`) where target was already attached (`2>&1`, `2>&-`).
    SelfContained,
    /// Heredoc (`<<`, `<<-`) referencing an entry in `LexOutput::heredocs`.
    HereDoc { id: usize, quoted: bool },
}

#[derive(Clone, Debug)]
struct WordTok {
    raw: String,
    unquoted: String,
    quoted: bool,
    has_brace_expansion: bool,
    has_dynamic_var: bool,
    substitutions: Vec<String>,
}

#[derive(Clone, Debug)]
enum Token {
    Word(WordTok),
    Op(Op),
    Redirect(RedirectOp),
    ProcSubst(String),
    ArithCmd,
    Newline,
}

#[derive(Clone, Debug)]
struct HereDocBody {
    body: String,
    quoted: bool,
}

struct PendingHereDoc {
    id: usize,
    delimiter: String,
    strip_tabs: bool,
}

struct LexOutput {
    tokens: Vec<Token>,
    heredocs: Vec<HereDocBody>,
}

struct Lexer<'a, 'b> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    base_depth: usize,
    at_word_start: bool,
    budget: &'b mut ParseBudget,
    tokens: Vec<Token>,
    heredocs: Vec<HereDocBody>,
    pending_heredocs: Vec<PendingHereDoc>,
}

impl<'a, 'b> Lexer<'a, 'b> {
    fn new(src: &'a str, base_depth: usize, budget: &'b mut ParseBudget) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            base_depth,
            at_word_start: true,
            budget,
            tokens: Vec::new(),
            heredocs: Vec::new(),
            pending_heredocs: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn lex_all(mut self) -> Result<LexOutput, String> {
        for line in self.src.split('\n') {
            if line.len() > MAX_LINE_BYTES {
                return Err(format!(
                    "line length {} exceeds limit {MAX_LINE_BYTES}",
                    line.len()
                ));
            }
        }

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' => {
                    self.pos += 1;
                    self.at_word_start = true;
                }
                b'\r' => {
                    return Err("unquoted carriage return in shell input".into());
                }
                b'\n' => {
                    self.budget.step_err()?;
                    self.pos += 1;
                    self.tokens.push(Token::Newline);
                    self.at_word_start = true;
                    if !self.pending_heredocs.is_empty() {
                        self.consume_pending_heredocs()?;
                    }
                }
                b'#' if self.at_word_start => {
                    // Comment runs strictly to the next newline (apostrophes do not affect it).
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                b'\\' if self.peek_at(1) == Some(b'\n') => {
                    // Unquoted line continuation (only `\<LF>`, never `\<CR><LF>`).
                    self.pos += 2;
                }
                b';' => {
                    self.budget.step_err()?;
                    if self.peek_at(1) == Some(b';') {
                        self.pos += 2;
                        self.tokens.push(Token::Op(Op::DoubleSemi));
                    } else {
                        self.pos += 1;
                        self.tokens.push(Token::Op(Op::Semi));
                    }
                    self.at_word_start = true;
                }
                b'|' => {
                    self.budget.step_err()?;
                    if self.peek_at(1) == Some(b'|') {
                        self.pos += 2;
                        self.tokens.push(Token::Op(Op::OrIf));
                    } else if self.peek_at(1) == Some(b'&') {
                        self.pos += 2;
                        self.tokens.push(Token::Op(Op::PipeAmp));
                    } else {
                        self.pos += 1;
                        self.tokens.push(Token::Op(Op::Pipe));
                    }
                    self.at_word_start = true;
                }
                b'&' => {
                    self.budget.step_err()?;
                    if self.peek_at(1) == Some(b'&') {
                        self.pos += 2;
                        self.tokens.push(Token::Op(Op::AndIf));
                    } else if self.peek_at(1) == Some(b'>') {
                        if self.peek_at(2) == Some(b'>') {
                            self.pos += 3;
                        } else {
                            self.pos += 2;
                        }
                        self.tokens
                            .push(Token::Redirect(RedirectOp::NeedsWord(RedirectKind::Output)));
                    } else {
                        self.pos += 1;
                        self.tokens.push(Token::Op(Op::Amp));
                    }
                    self.at_word_start = true;
                }
                b'(' => {
                    self.budget.step_err()?;
                    if self.peek_at(1) == Some(b'(') {
                        // Only contiguous `((` can be an arithmetic command; verify it closes with `))`.
                        if let Some(end_pos) = self.try_scan_arith_command(self.pos + 2)? {
                            self.pos = end_pos;
                            self.tokens.push(Token::ArithCmd);
                            self.at_word_start = true;
                        } else {
                            // Nested subshells `((cmd); ...)`: emit single `(`.
                            self.pos += 1;
                            self.tokens.push(Token::Op(Op::LParen));
                            self.at_word_start = true;
                        }
                    } else {
                        self.pos += 1;
                        self.tokens.push(Token::Op(Op::LParen));
                        self.at_word_start = true;
                    }
                }
                b')' => {
                    self.budget.step_err()?;
                    self.pos += 1;
                    self.tokens.push(Token::Op(Op::RParen));
                    self.at_word_start = true;
                }
                b'<' | b'>' => {
                    self.budget.step_err()?;
                    self.lex_redirect()?;
                }
                _ => {
                    self.budget.step_err()?;
                    // Check for fd-prefixed redirection like `2>&1`, `0<file`, `3>>log`
                    // or bash `{varname}>file` / `{varname}<file`.
                    if b.is_ascii_digit() && self.is_fd_redirect_start() {
                        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                            self.pos += 1;
                        }
                        self.lex_redirect()?;
                    } else if b == b'{'
                        && let Some(redir_pos) = self.is_brace_fd_redirect_end()
                    {
                        self.pos = redir_pos;
                        self.lex_redirect()?;
                    } else {
                        let word = self.lex_word()?;
                        self.tokens.push(Token::Word(word));
                        self.at_word_start = false;
                    }
                }
            }
        }

        if !self.pending_heredocs.is_empty() {
            return Err("unterminated heredoc at end of input".into());
        }

        Ok(LexOutput {
            tokens: self.tokens,
            heredocs: self.heredocs,
        })
    }

    fn is_fd_redirect_start(&self) -> bool {
        let mut i = self.pos;
        while i < self.bytes.len() && self.bytes[i].is_ascii_digit() {
            i += 1;
        }
        matches!(self.bytes.get(i), Some(b'<' | b'>'))
    }

    /// Detect bash `{ident}>...` / `{ident}<...` fd-allocating redirection prefixes.
    fn is_brace_fd_redirect_end(&self) -> Option<usize> {
        if self.bytes.get(self.pos) != Some(&b'{') {
            return None;
        }
        let start = self.pos + 1;
        let first = *self.bytes.get(start)?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        let mut i = start + 1;
        while i < self.bytes.len()
            && (self.bytes[i].is_ascii_alphanumeric() || self.bytes[i] == b'_')
        {
            i += 1;
        }
        if self.bytes.get(i) == Some(&b'}') && matches!(self.bytes.get(i + 1), Some(b'<' | b'>')) {
            Some(i + 1)
        } else {
            None
        }
    }

    fn lex_redirect(&mut self) -> Result<(), String> {
        let b = self.bytes[self.pos];
        let b1 = self.peek_at(1);
        let b2 = self.peek_at(2);

        // Process substitution `<(...)` or `>(...)`.
        if b1 == Some(b'(') {
            self.pos += 2;
            let body = self.scan_balanced_paren(self.base_depth + 1)?;
            self.tokens.push(Token::ProcSubst(body));
            self.at_word_start = false;
            return Ok(());
        }

        if b == b'<' && b1 == Some(b'<') && b2 == Some(b'<') {
            // Here-string `<<<`: NOT a heredoc.
            self.pos += 3;
            self.tokens.push(Token::Redirect(RedirectOp::HereString));
            self.at_word_start = true;
            return Ok(());
        }

        if b == b'<' && b1 == Some(b'<') {
            // Heredoc `<<` or `<<-`.
            let strip_tabs = b2 == Some(b'-');
            self.pos += if strip_tabs { 3 } else { 2 };
            // Skip horizontal whitespace before delimiter word.
            while matches!(self.peek(), Some(b' ' | b'\t')) {
                self.pos += 1;
            }
            if matches!(
                self.peek(),
                None | Some(b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>')
            ) {
                return Err("missing heredoc delimiter".into());
            }
            let delim_word = self.lex_word()?;
            if !delim_word.substitutions.is_empty() {
                return Err("dynamic command substitution in heredoc delimiter".into());
            }
            let id = self.heredocs.len();
            self.heredocs.push(HereDocBody {
                body: String::new(),
                quoted: delim_word.quoted,
            });
            self.pending_heredocs.push(PendingHereDoc {
                id,
                delimiter: delim_word.unquoted,
                strip_tabs,
            });
            self.tokens.push(Token::Redirect(RedirectOp::HereDoc {
                id,
                quoted: delim_word.quoted,
            }));
            self.at_word_start = false;
            return Ok(());
        }

        if (b == b'>' || b == b'<') && b1 == Some(b'&') {
            self.pos += 2;
            // Consume attached fd target (`2>&1`, `2>&-`) immediately so it isn't parsed as a command word.
            if self.peek() == Some(b'-') {
                self.pos += 1;
                self.tokens.push(Token::Redirect(RedirectOp::SelfContained));
                self.at_word_start = true;
                return Ok(());
            }
            if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                let mut i = self.pos;
                while i < self.bytes.len() && self.bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let next_after = self.bytes.get(i).copied();
                if matches!(
                    next_after,
                    None | Some(
                        b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>'
                    )
                ) {
                    self.pos = i;
                    self.tokens.push(Token::Redirect(RedirectOp::SelfContained));
                    self.at_word_start = true;
                    return Ok(());
                }
            }
            let kind = if b == b'<' {
                RedirectKind::Input
            } else {
                RedirectKind::Output
            };
            self.tokens
                .push(Token::Redirect(RedirectOp::NeedsWord(kind)));
            self.at_word_start = true;
            return Ok(());
        }

        // Standard 2-char redirects (`>>`, `>|`, `<>`) or 1-char (`<`, `>`).
        let kind = if b == b'<' && b1 == Some(b'>') {
            self.pos += 2;
            RedirectKind::ReadWrite
        } else if b == b'>' && matches!(b1, Some(b'>' | b'|')) {
            self.pos += 2;
            RedirectKind::Output
        } else {
            self.pos += 1;
            if b == b'<' {
                RedirectKind::Input
            } else {
                RedirectKind::Output
            }
        };
        self.tokens
            .push(Token::Redirect(RedirectOp::NeedsWord(kind)));
        self.at_word_start = true;
        Ok(())
    }

    fn consume_pending_heredocs(&mut self) -> Result<(), String> {
        let pending = std::mem::take(&mut self.pending_heredocs);
        for hd in pending {
            let quoted = self.heredocs[hd.id].quoted;
            let mut body = String::new();
            let mut found = false;
            while self.pos < self.bytes.len() {
                let line_start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                let line_end = self.pos;
                let has_nl = self.pos < self.bytes.len() && self.bytes[self.pos] == b'\n';
                if has_nl {
                    self.pos += 1;
                }
                // Do NOT strip `\r`: in POSIX/bash, `EOF\r` does NOT match delimiter `EOF`.
                let raw_line = &self.src[line_start..line_end];
                let check_line = if hd.strip_tabs {
                    raw_line.trim_start_matches('\t')
                } else {
                    raw_line
                };
                if check_line == hd.delimiter {
                    found = true;
                    break;
                }
                if !quoted && raw_line.ends_with('\\') {
                    return Err("line continuation backslash in unquoted heredoc".into());
                }
                body.push_str(check_line);
                if has_nl {
                    body.push('\n');
                }
            }
            if !found {
                return Err(format!("unterminated heredoc delimiter '{}'", hd.delimiter));
            }
            self.heredocs[hd.id].body = body;
        }
        Ok(())
    }

    /// Try to scan an arithmetic command `(( ... ))` starting right after `((`.
    /// Returns `Ok(Some(end_pos))` if it closes with `))`,
    /// `Ok(None)` if it is actually nested subshells `((cmd); ...)`,
    /// or `Err(...)` on quotes/substitutions/unclosed syntax/depth overflow.
    fn try_scan_arith_command(&mut self, start: usize) -> Result<Option<usize>, String> {
        let mut p = start;
        let mut paren_depth: usize = 0;
        while p < self.bytes.len() {
            self.budget.step_err()?;
            match self.bytes[p] {
                b'\r' => {
                    return Err("unquoted carriage return in arithmetic command".into());
                }
                b'\\' => {
                    if p + 1 >= self.bytes.len() {
                        return Err("trailing backslash in arithmetic command".into());
                    }
                    if self.bytes[p + 1] == b'\n' {
                        return Err("line continuation inside arithmetic command".into());
                    }
                    p += 2;
                }
                b'\'' | b'"' => {
                    return Err("quote inside arithmetic command".into());
                }
                b'$' if self.bytes.get(p + 1) == Some(&b'(') => {
                    return Err("command substitution inside arithmetic command".into());
                }
                b'$' if self.bytes.get(p + 1) == Some(&b'{') => {
                    p = scan_param_expand_slice(
                        self.src,
                        p + 2,
                        false,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                }
                b'`' => {
                    return Err("backtick substitution inside arithmetic command".into());
                }
                b'(' => {
                    paren_depth += 1;
                    p += 1;
                }
                b')' => {
                    if paren_depth == 0 {
                        if self.bytes.get(p + 1) == Some(&b')') {
                            return Ok(Some(p + 2));
                        }
                        // Closed inner `(` with a single `)` -> nested subshells, not `((...))`.
                        return Ok(None);
                    }
                    paren_depth -= 1;
                    p += 1;
                }
                _ => {
                    p += 1;
                }
            }
        }
        Err("unclosed '((' arithmetic command or subshell".into())
    }

    fn lex_word(&mut self) -> Result<WordTok, String> {
        let start = self.pos;
        let mut unquoted = String::new();
        let mut quoted = false;
        let mut has_brace_expansion = false;
        let mut has_dynamic_var = false;
        let mut brace_has_sep: Vec<bool> = Vec::new();
        let mut substitutions = Vec::new();

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' => {
                    break;
                }
                b'\r' => {
                    return Err("unquoted carriage return in shell input".into());
                }
                b'\\' => {
                    if self.peek_at(1) == Some(b'\n') {
                        self.pos += 2;
                        continue;
                    }
                    quoted = true;
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err("trailing backslash at end of input".into());
                    }
                    let ch = self.next_char();
                    unquoted.push(ch);
                }
                b'\'' => {
                    quoted = true;
                    self.pos += 1;
                    let q_start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\'' {
                        self.pos += 1;
                    }
                    if self.pos >= self.bytes.len() {
                        return Err("unclosed single quote".into());
                    }
                    unquoted.push_str(&self.src[q_start..self.pos]);
                    self.pos += 1;
                }
                b'"' => {
                    quoted = true;
                    self.pos += 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                        let db = self.bytes[self.pos];
                        if db == b'\\' {
                            if self.peek_at(1) == Some(b'\n') {
                                self.pos += 2;
                                continue;
                            }
                            self.pos += 1;
                            if self.pos >= self.bytes.len() {
                                return Err("unclosed double quote after backslash".into());
                            }
                            let esc = self.next_char();
                            if !matches!(esc, '"' | '\\' | '$' | '`') {
                                unquoted.push('\\');
                            }
                            unquoted.push(esc);
                        } else if db == b'$'
                            && self.peek_at(1) == Some(b'\\')
                            && self.peek_at(2) == Some(b'\n')
                        {
                            return Err("line continuation after '$' in double quotes".into());
                        } else if db == b'$' && self.peek_at(1) == Some(b'(') {
                            let (next_p, body) = scan_dollar_paren_full(
                                self.src,
                                self.pos,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            unquoted.push_str(&self.src[self.pos..next_p]);
                            if let Some(s) = body {
                                substitutions.push(s);
                            }
                            self.pos = next_p;
                        } else if db == b'$' && self.peek_at(1) == Some(b'{') {
                            has_dynamic_var = true;
                            let next_p = scan_param_expand_slice(
                                self.src,
                                self.pos + 2,
                                true,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            unquoted.push_str(&self.src[self.pos..next_p]);
                            self.pos = next_p;
                        } else if db == b'`' {
                            let (next_p, body) = scan_backtick_slice(
                                self.src,
                                self.pos + 1,
                                true,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            unquoted.push_str(&self.src[self.pos..next_p]);
                            substitutions.push(body);
                            self.pos = next_p;
                        } else {
                            if db == b'$' && is_shell_var_start(self.peek_at(1)) {
                                has_dynamic_var = true;
                            }
                            let ch = self.next_char();
                            unquoted.push(ch);
                        }
                    }
                    if self.pos >= self.bytes.len() {
                        return Err("unclosed double quote".into());
                    }
                    self.pos += 1;
                }
                b'$' if self.peek_at(1) == Some(b'\'') => {
                    // ANSI-C quoting `$'...'`.
                    quoted = true;
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\'' {
                        if self.bytes[self.pos] == b'\\' {
                            self.pos += 1;
                            if self.pos >= self.bytes.len() {
                                return Err("unclosed ANSI-C quote".into());
                            }
                            let esc = self.next_char();
                            match esc {
                                'a' => unquoted.push('\x07'),
                                'b' => unquoted.push('\x08'),
                                'e' | 'E' => unquoted.push('\x1b'),
                                'f' => unquoted.push('\x0c'),
                                'n' => unquoted.push('\n'),
                                'r' => unquoted.push('\r'),
                                't' => unquoted.push('\t'),
                                'v' => unquoted.push('\x0b'),
                                '\\' => unquoted.push('\\'),
                                '\'' => unquoted.push('\''),
                                '"' => unquoted.push('"'),
                                '?' => unquoted.push('?'),
                                'x' => {
                                    let val = self.read_hex_digits(2)?;
                                    if val == 0 {
                                        return Err("NUL byte in ANSI-C quote".into());
                                    }
                                    if val > 0x7f {
                                        return Err("non-ASCII ANSI-C hex escape".into());
                                    }
                                    unquoted.push(val as u8 as char);
                                }
                                'u' => {
                                    let val = self.read_hex_digits(4)?;
                                    if val == 0 {
                                        return Err("NUL byte in ANSI-C quote".into());
                                    }
                                    let ch = char::from_u32(val)
                                        .ok_or("invalid ANSI-C \\u unicode escape")?;
                                    unquoted.push(ch);
                                }
                                'U' => {
                                    let val = self.read_hex_digits(8)?;
                                    if val == 0 {
                                        return Err("NUL byte in ANSI-C quote".into());
                                    }
                                    let ch = char::from_u32(val)
                                        .ok_or("invalid ANSI-C \\U unicode escape")?;
                                    unquoted.push(ch);
                                }
                                '0'..='7' => {
                                    let mut val = (esc as u32) - ('0' as u32);
                                    for _ in 0..2 {
                                        if let Some(d) = self.peek()
                                            && (b'0'..=b'7').contains(&d)
                                        {
                                            self.pos += 1;
                                            val = val * 8 + (d - b'0') as u32;
                                        } else {
                                            break;
                                        }
                                    }
                                    if val == 0 {
                                        return Err("NUL byte in ANSI-C quote".into());
                                    }
                                    if val > 0x7f {
                                        return Err("non-ASCII ANSI-C octal escape".into());
                                    }
                                    unquoted.push(val as u8 as char);
                                }
                                'c' => {
                                    if self.pos >= self.bytes.len() {
                                        return Err("unclosed ANSI-C control escape".into());
                                    }
                                    let ctrl = self.bytes[self.pos];
                                    if !ctrl.is_ascii() {
                                        return Err("invalid ANSI-C control escape".into());
                                    }
                                    self.pos += 1;
                                    let decoded = ctrl.to_ascii_uppercase() ^ 0x40;
                                    if decoded == 0 {
                                        return Err("NUL byte in ANSI-C quote".into());
                                    }
                                    unquoted.push(decoded as char);
                                }
                                other => {
                                    if other == '\0' {
                                        return Err("NUL byte in ANSI-C quote".into());
                                    }
                                    unquoted.push('\\');
                                    unquoted.push(other);
                                }
                            }
                        } else {
                            let ch = self.next_char();
                            if ch == '\0' {
                                return Err("NUL byte in ANSI-C quote".into());
                            }
                            unquoted.push(ch);
                        }
                    }
                    if self.pos >= self.bytes.len() {
                        return Err("unclosed ANSI-C quote".into());
                    }
                    self.pos += 1;
                }
                b'$' if self.peek_at(1) == Some(b'\\') && self.peek_at(2) == Some(b'\n') => {
                    return Err("line continuation after '$'".into());
                }
                b'$' if self.peek_at(1) == Some(b'"') => {
                    // Locale-translated double-quoted string `$"..."`: treat as `"..."`.
                    self.pos += 1;
                }
                b'$' if self.peek_at(1) == Some(b'(') => {
                    let (next_p, body) = scan_dollar_paren_full(
                        self.src,
                        self.pos,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    if let Some(s) = body {
                        substitutions.push(s);
                    }
                    self.pos = next_p;
                }
                b'$' if self.peek_at(1) == Some(b'{') => {
                    has_dynamic_var = true;
                    let next_p = scan_param_expand_slice(
                        self.src,
                        self.pos + 2,
                        false,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    self.pos = next_p;
                }
                b'`' => {
                    let (next_p, body) = scan_backtick_slice(
                        self.src,
                        self.pos + 1,
                        false,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    substitutions.push(body);
                    self.pos = next_p;
                }
                b'{' => {
                    brace_has_sep.push(false);
                    self.pos += 1;
                    unquoted.push('{');
                }
                b',' => {
                    if let Some(flag) = brace_has_sep.last_mut() {
                        *flag = true;
                    }
                    self.pos += 1;
                    unquoted.push(',');
                }
                b'.' => {
                    if self.peek_at(1) == Some(b'.')
                        && let Some(flag) = brace_has_sep.last_mut()
                    {
                        *flag = true;
                    }
                    self.pos += 1;
                    unquoted.push('.');
                }
                b'}' => {
                    if let Some(had_sep) = brace_has_sep.pop()
                        && had_sep
                    {
                        has_brace_expansion = true;
                    }
                    self.pos += 1;
                    unquoted.push('}');
                }
                _ => {
                    if b == b'$' && is_shell_var_start(self.peek_at(1)) {
                        has_dynamic_var = true;
                    }
                    let ch = self.next_char();
                    unquoted.push(ch);
                }
            }
        }

        let raw = self.src[start..self.pos].to_string();
        Ok(WordTok {
            raw,
            unquoted,
            quoted,
            has_brace_expansion,
            has_dynamic_var,
            substitutions,
        })
    }

    fn read_hex_digits(&mut self, max_digits: usize) -> Result<u32, String> {
        let mut val: u32 = 0;
        let mut count = 0usize;
        while count < max_digits
            && let Some(b) = self.peek()
            && (b as char).is_ascii_hexdigit()
        {
            self.pos += 1;
            let digit = (b as char).to_digit(16).expect("ascii hexdigit");
            val = val * 16 + digit;
            count += 1;
        }
        if count == 0 {
            return Err("invalid ANSI-C hex escape".into());
        }
        Ok(val)
    }

    fn next_char(&mut self) -> char {
        let ch = self.src[self.pos..].chars().next().expect("valid UTF-8");
        self.pos += ch.len_utf8();
        ch
    }

    fn scan_balanced_paren(&mut self, depth: usize) -> Result<String, String> {
        let (end_pos, body) = scan_cmd_subst_body(self.src, self.pos, depth, self.budget)?;
        self.pos = end_pos;
        Ok(body)
    }
}

fn is_shell_var_start(next: Option<u8>) -> bool {
    matches!(
        next,
        Some(b'{')
            | Some(b'_')
            | Some(b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!')
            | Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9')
    )
}

/// Scan `$(...)` or `$((...))` starting at `$`.
/// Returns `(next_pos, Option<cmd_subst_body>)`.
fn scan_dollar_paren_full(
    src: &str,
    dollar_pos: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, Option<String>), String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    if bytes.get(dollar_pos + 2) == Some(&b'(') {
        // Arithmetic expansion `$(( ... ))` (note: `<<` inside is bitshift, not heredoc!).
        let end_pos = scan_arith_expand(src, dollar_pos + 3, depth, budget)?;
        Ok((end_pos, None))
    } else {
        // Command substitution `$( ... )`.
        let (end_pos, body) = scan_cmd_subst_body(src, dollar_pos + 2, depth, budget)?;
        Ok((end_pos, Some(body)))
    }
}

/// Scan `$(( ... ))` starting right after `$((`.
/// Fails closed on any quote (`'`/`"`) or substitution (`$(` / `` ` ``) inside arithmetic.
fn scan_arith_expand(
    src: &str,
    start: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<usize, String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    let mut p = start;
    let mut paren_depth: usize = 0;
    while p < bytes.len() {
        budget.step_err()?;
        match bytes[p] {
            b'\r' => {
                return Err("unquoted carriage return in arithmetic expansion".into());
            }
            b'\\' => {
                if p + 1 >= bytes.len() {
                    return Err("trailing backslash in arithmetic expansion".into());
                }
                if bytes[p + 1] == b'\n' {
                    return Err("line continuation inside arithmetic expansion".into());
                }
                p += 2;
            }
            b'\'' | b'"' => {
                return Err("quote inside arithmetic expansion".into());
            }
            b'$' if bytes.get(p + 1) == Some(&b'(') => {
                return Err("command substitution inside arithmetic expansion".into());
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                p = scan_param_expand_slice(src, p + 2, false, depth + 1, budget)?;
            }
            b'`' => {
                return Err("backtick substitution inside arithmetic expansion".into());
            }
            b'(' => {
                paren_depth += 1;
                p += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    if bytes.get(p + 1) == Some(&b')') {
                        return Ok(p + 2);
                    }
                    // Fallback: `$((cmd); ...)` -> single `)` does not close `$((`.
                    return Err("malformed arithmetic expansion".into());
                }
                paren_depth -= 1;
                p += 1;
            }
            _ => {
                p += 1;
            }
        }
    }
    Err("unclosed '$((...))' arithmetic expansion".into())
}

/// Scan `$( ... )` body starting right after `$(`.
/// Returns `(pos_after_closing_paren, inner_body)`.
fn scan_cmd_subst_body(
    src: &str,
    start: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, String), String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    let mut p = start;
    let mut paren_is_proc_subst: Vec<bool> = Vec::new();
    let mut at_word_start = true;
    while p < bytes.len() {
        let b = bytes[p];
        match b {
            b'\r' => {
                return Err("unquoted carriage return in command substitution".into());
            }
            b'\\' => {
                if p + 1 >= bytes.len() {
                    return Err("trailing backslash inside command substitution".into());
                }
                if bytes[p + 1] == b'\n' {
                    return Err("line continuation inside command substitution".into());
                }
                p += 2;
                at_word_start = false;
            }
            b'#' if at_word_start => {
                while p < bytes.len() && bytes[p] != b'\n' {
                    if bytes[p] == b')' {
                        return Err("comment containing ')' inside command substitution".into());
                    }
                    p += 1;
                }
                at_word_start = true;
            }
            b'c' if at_word_start
                && bytes[p..].starts_with(b"case")
                && matches!(
                    bytes.get(p + 4),
                    None | Some(
                        b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>'
                    )
                ) =>
            {
                return Err("case statement inside command substitution".into());
            }
            b'\'' => {
                p += 1;
                while p < bytes.len() && bytes[p] != b'\'' {
                    p += 1;
                }
                if p >= bytes.len() {
                    return Err("unclosed single quote inside command substitution".into());
                }
                p += 1;
                at_word_start = false;
            }
            b'"' => {
                p += 1;
                while p < bytes.len() && bytes[p] != b'"' {
                    if bytes[p] == b'\\' {
                        if bytes.get(p + 1) == Some(&b'\n') {
                            return Err("line continuation inside command substitution".into());
                        }
                        p += 2;
                    } else if bytes[p] == b'$' && bytes.get(p + 1) == Some(&b'(') {
                        let (next_p, _) = scan_dollar_paren_full(src, p, depth + 1, budget)?;
                        p = next_p;
                    } else if bytes[p] == b'$' && bytes.get(p + 1) == Some(&b'{') {
                        let next_p = scan_param_expand_slice(src, p + 2, true, depth + 1, budget)?;
                        p = next_p;
                    } else if bytes[p] == b'`' {
                        let (next_p, _) = scan_backtick_slice(src, p + 1, true, depth + 1, budget)?;
                        p = next_p;
                    } else {
                        p += 1;
                    }
                }
                if p >= bytes.len() {
                    return Err("unclosed double quote inside command substitution".into());
                }
                p += 1;
                at_word_start = false;
            }
            b'$' if bytes.get(p + 1) == Some(&b'(') => {
                let (next_p, _) = scan_dollar_paren_full(src, p, depth + 1, budget)?;
                p = next_p;
                at_word_start = false;
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                let next_p = scan_param_expand_slice(src, p + 2, false, depth + 1, budget)?;
                p = next_p;
                at_word_start = false;
            }
            b'`' => {
                let (next_p, _) = scan_backtick_slice(src, p + 1, false, depth + 1, budget)?;
                p = next_p;
                at_word_start = false;
            }
            b'<' | b'>' if bytes.get(p + 1) == Some(&b'(') => {
                paren_is_proc_subst.push(true);
                p += 2;
                at_word_start = true;
            }
            b'<' | b'>' => {
                if bytes.get(p + 1) == Some(&b'&') && bytes.get(p + 2) == Some(&b'-') {
                    p += 3;
                } else {
                    p += 1;
                }
                at_word_start = true;
            }
            b'(' => {
                paren_is_proc_subst.push(false);
                p += 1;
                at_word_start = true;
            }
            b')' => {
                if let Some(is_ps) = paren_is_proc_subst.pop() {
                    p += 1;
                    at_word_start = !is_ps;
                } else {
                    return Ok((p + 1, src[start..p].to_string()));
                }
            }
            b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' => {
                p += 1;
                at_word_start = true;
            }
            _ => {
                p += 1;
                at_word_start = false;
            }
        }
    }
    Err("unclosed '$(' command substitution".into())
}

fn is_safe_param_literal(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'.' | b'/' | b':' | b',' | b'+' | b'@' | b'%' | b'=' | b'-'
        )
}

/// Scan `${ ... }` starting right after `${`.
/// Allows only strict simple parameter expansion forms: optional `#` prefix,
/// valid identifier/digits/special (`@`, `*`, `?`, `#`, `$`, `!`, `-`), and
/// optional simple operator (`:-`, `:=`, `:+`, `:?`, `-`, `=`, `+`, `?`)
/// followed only by safe literal characters (`[A-Za-z0-9_./:,+@%=-]`).
fn scan_param_expand_slice(
    src: &str,
    start: usize,
    _in_dquote: bool,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<usize, String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    let mut p = start;
    if p >= bytes.len() {
        return Err("unclosed '${...}' parameter expansion".into());
    }

    // Optional `#` length prefix (unless `#` itself is the special parameter `${#}` or `${#:-...}`).
    if bytes[p] == b'#'
        && !matches!(
            bytes.get(p + 1),
            Some(b'}' | b':' | b'-' | b'=' | b'+' | b'?')
        )
    {
        p += 1;
        if p >= bytes.len() {
            return Err("unclosed '${...}' parameter expansion".into());
        }
    }

    // Parameter name: identifier, positional digits, or single special parameter.
    let first = bytes[p];
    if first.is_ascii_alphabetic() || first == b'_' {
        p += 1;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
            p += 1;
        }
    } else if first.is_ascii_digit() {
        p += 1;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
    } else if matches!(first, b'@' | b'*' | b'?' | b'#' | b'$' | b'!' | b'-') {
        p += 1;
    } else {
        return Err("disallowed parameter name inside '${...}' parameter expansion".into());
    }

    if p >= bytes.len() {
        return Err("unclosed '${...}' parameter expansion".into());
    }
    if bytes[p] == b'}' {
        return Ok(p + 1);
    }

    // Optional simple operator (`:-`, `:=`, `:+`, `:?`, `-`, `=`, `+`, `?`).
    if bytes[p] == b':' && matches!(bytes.get(p + 1), Some(b'-' | b'=' | b'+' | b'?')) {
        p += 2;
    } else if matches!(bytes[p], b'-' | b'=' | b'+' | b'?') {
        p += 1;
    } else {
        return Err("disallowed operator inside '${...}' parameter expansion".into());
    }

    // Safe literal value only until closing `}`.
    while p < bytes.len() {
        budget.step_err()?;
        if bytes[p] == b'}' {
            return Ok(p + 1);
        }
        if is_safe_param_literal(bytes[p]) {
            p += 1;
        } else {
            return Err("disallowed character inside '${...}' parameter expansion".into());
        }
    }
    Err("unclosed '${...}' parameter expansion".into())
}

/// Scan `` `...` `` starting right after the opening backtick.
fn scan_backtick_slice(
    src: &str,
    start: usize,
    in_dquote: bool,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, String), String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    let mut p = start;
    let mut body = String::new();
    while p < bytes.len() {
        let b = bytes[p];
        if b == b'`' {
            return Ok((p + 1, body));
        }
        if b == b'\\' {
            if p + 1 >= bytes.len() {
                return Err("unclosed backtick substitution".into());
            }
            let next = bytes[p + 1];
            if matches!(next, b'$' | b'`' | b'\\') || (in_dquote && next == b'"') {
                body.push(next as char);
                p += 2;
            } else {
                body.push('\\');
                p += 1;
            }
        } else {
            let ch = src[p..].chars().next().expect("valid UTF-8");
            body.push(ch);
            p += ch.len_utf8();
        }
    }
    Err("unclosed backtick substitution".into())
}

/// Extract command substitutions (`$(...)` and `` `...` ``) from an unquoted heredoc body.
fn extract_heredoc_substitutions(
    body: &str,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Vec<String>, String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = body.as_bytes();
    let mut p = 0;
    let mut subs = Vec::new();
    while p < bytes.len() {
        match bytes[p] {
            b'\\' => {
                p += 2;
            }
            b'$' if bytes.get(p + 1) == Some(&b'(') => {
                let (next_p, cmd) = scan_dollar_paren_full(body, p, depth + 1, budget)?;
                if let Some(s) = cmd {
                    subs.push(s);
                }
                p = next_p;
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                p = scan_param_expand_slice(body, p + 2, true, depth + 1, budget)?;
            }
            b'`' => {
                let (next_p, cmd) = scan_backtick_slice(body, p + 1, false, depth + 1, budget)?;
                subs.push(cmd);
                p = next_p;
            }
            _ => {
                p += 1;
            }
        }
    }
    Ok(subs)
}

/// Unescape `\$`, `` \` ``, `\\`, and `\<LF>` in an unquoted heredoc body as the outer shell does
/// before passing it to a child shell interpreter's stdin.
fn unescape_unquoted_heredoc(body: &str) -> String {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut p = 0;
    while p < bytes.len() {
        if bytes[p] == b'\\' && p + 1 < bytes.len() {
            let next = bytes[p + 1];
            if next == b'\n' {
                p += 2;
                continue;
            }
            if matches!(next, b'$' | b'`' | b'\\') {
                out.push(next as char);
                p += 2;
                continue;
            }
        }
        let ch = body[p..].chars().next().expect("valid UTF-8");
        out.push(ch);
        p += ch.len_utf8();
    }
    out
}

/// Check whether an unquoted heredoc body contains unescaped `$VAR` or `${VAR}` references.
fn heredoc_has_dynamic_vars(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut p = 0;
    while p < bytes.len() {
        if bytes[p] == b'\\' {
            p += 2;
            continue;
        }
        if bytes[p] == b'$' {
            match bytes.get(p + 1).copied() {
                Some(b'{') => return true,
                Some(c) if c.is_ascii_alphabetic() || c == b'_' => return true,
                _ => {}
            }
        }
        p += 1;
    }
    false
}

enum VarExpandResult {
    Ok(String),
    Unknown,
    LimitExceeded,
}

/// Expand leading `~` and `$VAR` / `${VAR}` references using `env` and process environment.
///
/// Enforces [`MAX_VAR_EXPAND_BYTES`]: if expansion exceeds the limit, returns `None`.
/// Also returns `None` if any referenced variable is unknown or dynamic command substitution remains.
pub fn expand_path(p: Option<&str>, env: &Env) -> Option<String> {
    expand_path_with_process_env(p, env, true)
}

/// Expand shell variables and `~` in `p`, optionally disabling fallback to the
/// host process environment (`std::env::var` / `HOME`) for isolated dry-run callers.
pub fn expand_path_with_process_env(
    p: Option<&str>,
    env: &Env,
    allow_process_env: bool,
) -> Option<String> {
    match expand_path_with_limit(p, env, MAX_VAR_EXPAND_BYTES, allow_process_env) {
        VarExpandResult::Ok(s) => Some(s),
        VarExpandResult::Unknown | VarExpandResult::LimitExceeded => None,
    }
}

fn expand_path_with_limit(
    p: Option<&str>,
    env: &Env,
    max_bytes: usize,
    allow_process_env: bool,
) -> VarExpandResult {
    let Some(raw) = p else {
        return VarExpandResult::Unknown;
    };
    let expanded = match expand_vars_bounded_with_limit(raw, env, max_bytes, allow_process_env) {
        VarExpandResult::Ok(s) => s,
        other => return other,
    };
    let with_home = if let Some(rest) = expanded.strip_prefix('~') {
        if allow_process_env {
            path::expanduser(&expanded)
        } else if rest.is_empty() || rest.starts_with('/') {
            let Some(home) = env
                .get("HOME")
                .and_then(|v| v.as_deref())
                .filter(|h| !h.is_empty())
            else {
                return VarExpandResult::Unknown;
            };
            format!("{}{rest}", home.trim_end_matches('/'))
        } else {
            return VarExpandResult::Unknown;
        }
    } else {
        expanded
    };
    if with_home.len() > max_bytes {
        return VarExpandResult::LimitExceeded;
    }
    if with_home.contains('$') || with_home.contains('`') {
        return VarExpandResult::Unknown;
    }
    VarExpandResult::Ok(with_home)
}

/// Expand `$VAR` and `${VAR}` references in `s`, enforcing [`MAX_VAR_EXPAND_BYTES`].
/// Returns `None` if any referenced variable is unknown or if the expanded result exceeds the cap.
fn expand_vars_bounded(s: &str, env: &Env, allow_process_env: bool) -> Option<String> {
    match expand_vars_bounded_with_limit(s, env, MAX_VAR_EXPAND_BYTES, allow_process_env) {
        VarExpandResult::Ok(out) => Some(out),
        VarExpandResult::Unknown | VarExpandResult::LimitExceeded => None,
    }
}

fn expand_vars_bounded_with_limit(
    s: &str,
    env: &Env,
    max_bytes: usize,
    allow_process_env: bool,
) -> VarExpandResult {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len().min(max_bytes));
    let mut p = 0;
    while p < bytes.len() {
        if bytes[p] == b'$' {
            if bytes.get(p + 1) == Some(&b'{') {
                let start = p + 2;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    end += 1;
                }
                if end < bytes.len() && is_valid_ident(&s[start..end]) {
                    let name = &s[start..end];
                    let Some(val) = lookup_var(name, env, allow_process_env) else {
                        return VarExpandResult::Unknown;
                    };
                    if out.len().saturating_add(val.len()) > max_bytes {
                        return VarExpandResult::LimitExceeded;
                    }
                    out.push_str(&val);
                    p = end + 1;
                    continue;
                }
                // Complex `${...}` expression -> unknown.
                return VarExpandResult::Unknown;
            }
            if bytes
                .get(p + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            {
                let start = p + 1;
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &s[start..end];
                let Some(val) = lookup_var(name, env, allow_process_env) else {
                    return VarExpandResult::Unknown;
                };
                if out.len().saturating_add(val.len()) > max_bytes {
                    return VarExpandResult::LimitExceeded;
                }
                out.push_str(&val);
                p = end;
                continue;
            }
            if matches!(bytes.get(p + 1), Some(b'(')) {
                return VarExpandResult::Unknown;
            }
        }
        let ch = s[p..].chars().next().expect("valid UTF-8");
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            return VarExpandResult::LimitExceeded;
        }
        out.push(ch);
        p += ch.len_utf8();
    }
    VarExpandResult::Ok(out)
}

fn lookup_var(name: &str, env: &Env, allow_process_env: bool) -> Option<String> {
    match env.get(name) {
        Some(v) => v.clone(),
        None if allow_process_env => std::env::var(name).ok(),
        None => None,
    }
}

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn split_assignment(word: &str) -> Option<(&str, &str, bool)> {
    let (lhs, val) = word.split_once('=')?;
    if let Some(name) = lhs.strip_suffix('+') {
        if is_valid_ident(name) {
            return Some((name, val, true));
        }
        return None;
    }
    if is_valid_ident(lhs) {
        Some((lhs, val, false))
    } else {
        None
    }
}

fn eval_assignment_value(
    name: &str,
    val: &str,
    is_append: bool,
    env: &Env,
    allow_process_env: bool,
) -> Option<String> {
    let expanded = expand_vars_bounded(val, env, allow_process_env)?;
    if !is_append {
        return Some(expanded);
    }
    match env.get(name) {
        Some(Some(prev)) => {
            if prev.len().saturating_add(expanded.len()) > MAX_VAR_EXPAND_BYTES {
                None
            } else {
                let mut combined = String::with_capacity(prev.len() + expanded.len());
                combined.push_str(prev);
                combined.push_str(&expanded);
                Some(combined)
            }
        }
        Some(None) => None,
        None if allow_process_env => match std::env::var(name) {
            Ok(prev) => {
                if prev.len().saturating_add(expanded.len()) > MAX_VAR_EXPAND_BYTES {
                    None
                } else {
                    let mut combined = String::with_capacity(prev.len() + expanded.len());
                    combined.push_str(&prev);
                    combined.push_str(&expanded);
                    Some(combined)
                }
            }
            Err(_) => Some(expanded),
        },
        None => Some(expanded),
    }
}

/// Parse a shell script into structured [`ParseResult`] with full security hardening.
pub fn parse_commands(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
) -> ParseResult {
    let (res, _, _) = parse_commands_with_env_fallback(script, initial_cwd, initial_env, true);
    res
}

/// Alias for [`parse_commands`] matching the policy engine's shell parsing API.
pub fn parse_shell_command(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
) -> ParseResult {
    parse_commands(script, initial_cwd, initial_env)
}

/// Parse a shell script while controlling whether undefined variables and `~`
/// may fall back to the host process environment (`std::env::var` / `HOME`).
pub fn parse_shell_command_with_env_fallback(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
    allow_process_env: bool,
) -> ParseResult {
    let (res, _, _) =
        parse_commands_with_env_fallback(script, initial_cwd, initial_env, allow_process_env);
    res
}

/// Parse a shell script and also return the final tracked environment and working directory.
pub fn parse_commands_with_env(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
) -> (ParseResult, Env, Option<Arc<str>>) {
    parse_commands_with_env_fallback(script, initial_cwd, initial_env, true)
}

fn parse_commands_with_env_fallback(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
    allow_process_env: bool,
) -> (ParseResult, Env, Option<Arc<str>>) {
    let mut env = initial_env.unwrap_or_else(|| Arc::new(EnvMap::new()));
    let mut result = ParseResult::new();
    let mut cwd: Option<Arc<str>> = match initial_cwd {
        Some(raw) => {
            if raw.len() > MAX_CWD_BYTES {
                result.mark_unparseable("initial working directory exceeds MAX_CWD_BYTES");
                None
            } else {
                let norm = path::normpath(raw);
                if norm.len() > MAX_CWD_BYTES {
                    result.mark_unparseable("initial working directory exceeds MAX_CWD_BYTES");
                    None
                } else {
                    Some(Arc::from(norm))
                }
            }
        }
        None => None,
    };
    let mut dir_stack: Vec<Option<Arc<str>>> = Vec::new();
    let mut budget = ParseBudget::with_process_env(allow_process_env);
    parse_script_into(
        script,
        &mut cwd,
        &mut env,
        &mut dir_stack,
        0,
        &mut result,
        &mut budget,
    );
    (result, env, cwd)
}

/// Convenience wrapper returning only the parsed commands list.
pub fn simple_commands(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
) -> Vec<ParsedCommand> {
    parse_commands(script, initial_cwd, initial_env).commands
}

#[derive(Clone)]
struct SubshellFrame {
    env: Env,
    cwd: Option<Arc<str>>,
    dir_stack: Vec<Option<Arc<str>>>,
}

struct SimpleCmdBuf {
    words: Vec<WordTok>,
    heredoc_ids: Vec<usize>,
    herestrings: Vec<WordTok>,
    proc_substs: Vec<String>,
    extra_substs: Vec<String>,
}

impl SimpleCmdBuf {
    fn new() -> Self {
        Self {
            words: Vec::new(),
            heredoc_ids: Vec::new(),
            herestrings: Vec::new(),
            proc_substs: Vec::new(),
            extra_substs: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.words.is_empty()
            && self.heredoc_ids.is_empty()
            && self.herestrings.is_empty()
            && self.proc_substs.is_empty()
            && self.extra_substs.is_empty()
    }
}

fn is_brace_grouping_prefix(words: &[WordTok]) -> bool {
    let mut idx = 0;
    while idx < words.len()
        && !words[idx].quoted
        && !words[idx].has_brace_expansion
        && SHELL_KEYWORDS.contains(&words[idx].unquoted.as_str())
    {
        idx += 1;
    }
    let rest = &words[idx..];
    if rest.is_empty() {
        return true;
    }
    if rest[0].quoted || rest[0].has_brace_expansion || !rest[0].substitutions.is_empty() {
        return false;
    }
    match rest[0].unquoted.as_str() {
        "time" => rest[1..].iter().all(|w| {
            !w.quoted && !w.has_brace_expansion && matches!(w.unquoted.as_str(), "-p" | "--")
        }),
        "coproc" => rest.len() <= 2,
        "function" => rest.len() == 2,
        "for" => true,
        _ => false,
    }
}

fn parse_script_into(
    script: &str,
    cwd: &mut Option<Arc<str>>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<Arc<str>>>,
    depth: usize,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) {
    if result.unparseable || !budget.step(result) {
        return;
    }
    if depth > MAX_PARSE_DEPTH {
        result.mark_unparseable("maximum parse recursion depth exceeded");
        return;
    }

    let lexed = match Lexer::new(script, depth, budget).lex_all() {
        Ok(out) => out,
        Err(reason) => {
            result.mark_unparseable(reason);
            return;
        }
    };

    let tokens = lexed.tokens;
    let heredocs = lexed.heredocs;
    let mut frames: Vec<SubshellFrame> = Vec::new();
    let mut pipeline_cmds: Vec<SimpleCmdBuf> = Vec::new();
    let mut current = SimpleCmdBuf::new();
    let mut in_pipeline = false;

    let mut i = 0;
    while i < tokens.len() {
        if result.unparseable || !budget.step(result) {
            return;
        }
        match &tokens[i] {
            Token::Word(w) => {
                let is_open_brace = !w.quoted && w.substitutions.is_empty() && w.raw == "{";
                let is_close_brace = !w.quoted && w.substitutions.is_empty() && w.raw == "}";
                let at_cmd_start = current.words.iter().all(|prev| {
                    !prev.quoted
                        && !prev.has_brace_expansion
                        && SHELL_KEYWORDS.contains(&prev.unquoted.as_str())
                });
                let is_grouping_brace = (is_close_brace && at_cmd_start)
                    || (is_open_brace && is_brace_grouping_prefix(&current.words));
                if is_grouping_brace {
                    // `{` and `}` are shell grouping tokens in command position
                    // (and `{` after `time [-p]`, `coproc`, `function`, `for`).
                    for prev in current.words.drain(..) {
                        current.extra_substs.extend(prev.substitutions);
                    }
                    if !current.is_empty() {
                        flush_pipeline(
                            &mut pipeline_cmds,
                            &mut current,
                            &mut in_pipeline,
                            false,
                            &heredocs,
                            cwd,
                            env,
                            dir_stack,
                            depth,
                            result,
                            budget,
                        );
                        if result.unparseable {
                            return;
                        }
                    }
                } else {
                    current.words.push(w.clone());
                }
            }
            Token::Redirect(RedirectOp::SelfContained) => {}
            Token::Redirect(RedirectOp::NeedsWord(kind)) => {
                // Consume the redirect target word (if present), recording it and inspecting its substitutions.
                if let Some(Token::Word(target)) = tokens.get(i + 1) {
                    let expanded = expand_path_with_process_env(
                        Some(&target.unquoted),
                        env,
                        budget.allow_process_env,
                    )
                    .unwrap_or_else(|| target.unquoted.clone());
                    result.redirects.push(ParsedRedirect {
                        kind: *kind,
                        target: expanded,
                        cwd: cwd.clone(),
                    });
                    current
                        .extra_substs
                        .extend(target.substitutions.iter().cloned());
                    i += 1;
                }
            }
            Token::Redirect(RedirectOp::HereString) => {
                if let Some(Token::Word(target)) = tokens.get(i + 1) {
                    current
                        .extra_substs
                        .extend(target.substitutions.iter().cloned());
                    current.herestrings.push(target.clone());
                    i += 1;
                }
            }
            Token::Redirect(RedirectOp::HereDoc { id, .. }) => {
                current.heredoc_ids.push(*id);
            }
            Token::ProcSubst(body) => {
                current.proc_substs.push(body.clone());
            }
            Token::ArithCmd => {}
            Token::Op(Op::Pipe | Op::PipeAmp) => {
                if !current.is_empty() {
                    pipeline_cmds.push(current);
                    current = SimpleCmdBuf::new();
                }
                in_pipeline = true;
            }
            Token::Op(Op::LParen) => {
                flush_pipeline(
                    &mut pipeline_cmds,
                    &mut current,
                    &mut in_pipeline,
                    false,
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                    budget,
                );
                if result.unparseable {
                    return;
                }
                frames.push(SubshellFrame {
                    env: Arc::clone(env),
                    cwd: cwd.clone(),
                    dir_stack: dir_stack.clone(),
                });
            }
            Token::Op(Op::RParen) => {
                flush_pipeline(
                    &mut pipeline_cmds,
                    &mut current,
                    &mut in_pipeline,
                    false,
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                    budget,
                );
                if result.unparseable {
                    return;
                }
                if let Some(frame) = frames.pop() {
                    *env = frame.env;
                    *cwd = frame.cwd;
                    *dir_stack = frame.dir_stack;
                } else {
                    result.mark_unparseable("unmatched closing parenthesis");
                    return;
                }
            }
            Token::Op(Op::Amp) => {
                // Backgrounded command/pipeline executes in a subshell and must not mutate parent cwd/env.
                flush_pipeline(
                    &mut pipeline_cmds,
                    &mut current,
                    &mut in_pipeline,
                    true,
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                    budget,
                );
                if result.unparseable {
                    return;
                }
            }
            Token::Op(Op::Semi | Op::DoubleSemi | Op::AndIf | Op::OrIf) | Token::Newline => {
                flush_pipeline(
                    &mut pipeline_cmds,
                    &mut current,
                    &mut in_pipeline,
                    false,
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                    budget,
                );
                if result.unparseable {
                    return;
                }
            }
        }
        i += 1;
    }

    flush_pipeline(
        &mut pipeline_cmds,
        &mut current,
        &mut in_pipeline,
        false,
        &heredocs,
        cwd,
        env,
        dir_stack,
        depth,
        result,
        budget,
    );
    if result.unparseable {
        return;
    }

    if !frames.is_empty() {
        result.mark_unparseable("unclosed subshell '('");
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_pipeline(
    pipeline_cmds: &mut Vec<SimpleCmdBuf>,
    current: &mut SimpleCmdBuf,
    in_pipeline: &mut bool,
    background: bool,
    heredocs: &[HereDocBody],
    cwd: &mut Option<Arc<str>>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<Arc<str>>>,
    depth: usize,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) {
    if result.unparseable {
        pipeline_cmds.clear();
        *current = SimpleCmdBuf::new();
        *in_pipeline = false;
        return;
    }
    if !current.is_empty() {
        pipeline_cmds.push(std::mem::replace(current, SimpleCmdBuf::new()));
    }
    if pipeline_cmds.is_empty() {
        *in_pipeline = false;
        return;
    }

    let isolate = background || *in_pipeline || pipeline_cmds.len() > 1;
    for cmd in pipeline_cmds.drain(..) {
        if result.unparseable {
            break;
        }
        if isolate {
            // Pipeline stages and backgrounded commands run in subshells and cannot mutate parent cwd/env.
            let mut stage_cwd = cwd.clone();
            let mut stage_env = Arc::clone(env);
            let mut stage_stack = dir_stack.clone();
            process_simple_cmd(
                cmd,
                heredocs,
                &mut stage_cwd,
                &mut stage_env,
                &mut stage_stack,
                depth,
                result,
                budget,
            );
        } else {
            process_simple_cmd(cmd, heredocs, cwd, env, dir_stack, depth, result, budget);
        }
    }
    *in_pipeline = false;
}

#[allow(clippy::too_many_arguments)]
fn process_simple_cmd(
    cmd: SimpleCmdBuf,
    heredocs: &[HereDocBody],
    cwd: &mut Option<Arc<str>>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<Arc<str>>>,
    depth: usize,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) {
    if result.unparseable || !budget.step(result) {
        return;
    }

    // 1. Parse command substitutions from redirect targets, arithmetic commands, and process substitutions.
    for sub in &cmd.extra_substs {
        if result.unparseable {
            return;
        }
        let mut sub_cwd = cwd.clone();
        let mut sub_env = Arc::clone(env);
        let mut sub_stack = dir_stack.clone();
        parse_script_into(
            sub,
            &mut sub_cwd,
            &mut sub_env,
            &mut sub_stack,
            depth + 1,
            result,
            budget,
        );
    }
    for proc_sub in &cmd.proc_substs {
        if result.unparseable {
            return;
        }
        let mut sub_cwd = cwd.clone();
        let mut sub_env = Arc::clone(env);
        let mut sub_stack = dir_stack.clone();
        parse_script_into(
            proc_sub,
            &mut sub_cwd,
            &mut sub_env,
            &mut sub_stack,
            depth + 1,
            result,
            budget,
        );
    }

    // 2. Parse command substitutions embedded inside word tokens.
    for word in &cmd.words {
        for sub in &word.substitutions {
            if result.unparseable {
                return;
            }
            let mut sub_cwd = cwd.clone();
            let mut sub_env = Arc::clone(env);
            let mut sub_stack = dir_stack.clone();
            parse_script_into(
                sub,
                &mut sub_cwd,
                &mut sub_env,
                &mut sub_stack,
                depth + 1,
                result,
                budget,
            );
        }
    }

    // 3. Inspect unquoted heredoc bodies for `$(...)` and backticks.
    for &hd_id in &cmd.heredoc_ids {
        if result.unparseable {
            return;
        }
        let hd = &heredocs[hd_id];
        if !hd.quoted {
            match extract_heredoc_substitutions(&hd.body, depth + 1, budget) {
                Ok(subs) => {
                    for sub in subs {
                        if result.unparseable {
                            return;
                        }
                        let mut sub_cwd = cwd.clone();
                        let mut sub_env = Arc::clone(env);
                        let mut sub_stack = dir_stack.clone();
                        parse_script_into(
                            &sub,
                            &mut sub_cwd,
                            &mut sub_env,
                            &mut sub_stack,
                            depth + 1,
                            result,
                            budget,
                        );
                    }
                }
                Err(reason) => {
                    result.mark_unparseable(reason);
                    return;
                }
            }
        }
    }

    if result.unparseable {
        return;
    }

    let mut seg_items: Vec<(String, bool)> = cmd
        .words
        .into_iter()
        .map(|w| (w.unquoted, w.has_brace_expansion))
        .collect();

    // Strip leading shell keywords (`if`, `then`, `do`, `!`, etc.).
    while let Some((first, has_brace)) = seg_items.first() {
        if !has_brace && SHELL_KEYWORDS.contains(&first.as_str()) {
            seg_items.remove(0);
        } else {
            break;
        }
    }

    if seg_items.is_empty() {
        return;
    }

    // 4. Collect leading `NAME=VALUE` and `NAME+=VALUE` assignments (bounded).
    let mut assigns: BTreeMap<String, String> = BTreeMap::new();
    let mut assign_bytes: usize = 0;
    let mut assign_vals: Vec<(String, Option<String>)> = Vec::new();
    while let Some((first, _)) = seg_items.first() {
        if let Some((name, val, is_append)) = split_assignment(first) {
            if !record_prefix_assign(&mut assigns, &mut assign_bytes, name, val, result) {
                return;
            }
            let expanded =
                eval_assignment_value(name, val, is_append, env, budget.allow_process_env);
            assign_vals.push((name.to_string(), expanded));
            seg_items.remove(0);
        } else {
            break;
        }
    }

    // Pure variable assignment command (`FOO=bar` / `FOO+=bar`): persist into `env` via copy-on-write.
    if seg_items.is_empty() {
        for (k, v) in assign_vals {
            if !env_set(env, k, v, result, budget) {
                return;
            }
        }
        return;
    }

    // Reject unquoted brace expansion in the command head (e.g. `{rm,-rf,/}`).
    if seg_items[0].1 {
        result.mark_unparseable("brace expansion in command head");
        return;
    }

    // Build command-scoped environment if there were inline assignments.
    let mut cmd_env = Arc::clone(env);
    if !assign_vals.is_empty() {
        for (k, v) in assign_vals {
            if !env_set(&mut cmd_env, k, v, result, budget) {
                return;
            }
        }
    }

    // 5. Handle `export`, `local`, `readonly`, `declare`, `typeset`, `unset` builtins.
    let head0 = path::basename(&seg_items[0].0);
    if matches!(
        head0.as_str(),
        "export" | "local" | "readonly" | "declare" | "typeset"
    ) {
        for (arg, _) in seg_items.iter().skip(1) {
            if arg.starts_with('-') {
                continue;
            }
            if let Some((name, val, is_append)) = split_assignment(arg) {
                let expanded =
                    eval_assignment_value(name, val, is_append, &cmd_env, budget.allow_process_env);
                if !env_set(env, name.to_string(), expanded, result, budget) {
                    return;
                }
            }
        }
        let seg: Vec<String> = seg_items.into_iter().map(|(s, _)| s).collect();
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cwd.clone(),
                env: Arc::clone(env),
                allow_process_env: budget.allow_process_env,
            },
        );
        return;
    }
    if head0 == "unset" {
        for (arg, _) in seg_items.iter().skip(1) {
            if !arg.starts_with('-') && is_valid_ident(arg) && !env_remove(env, arg, result, budget)
            {
                return;
            }
        }
        let seg: Vec<String> = seg_items.into_iter().map(|(s, _)| s).collect();
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cwd.clone(),
                env: Arc::clone(env),
                allow_process_env: budget.allow_process_env,
            },
        );
        return;
    }

    // 6. Track `cd` / `pushd` / `popd` even after prefix assignments or `command`/`builtin`.
    if let Some(dir_idx) = unwrap_dir_builtin_index(&seg_items) {
        let dir_seg: Vec<String> = seg_items[dir_idx..]
            .iter()
            .map(|(s, _)| s.clone())
            .collect();
        update_cwd(
            &dir_seg,
            cwd,
            &cmd_env,
            dir_stack,
            result,
            budget.allow_process_env,
        );
        if result.unparseable {
            return;
        }
        push_command(
            result,
            budget,
            ParsedCommand {
                seg: dir_seg,
                assigns,
                cwd: cwd.clone(),
                env: cmd_env,
                allow_process_env: budget.allow_process_env,
            },
        );
        return;
    }

    // 7. Unwrap command wrappers by basename (`sudo`, `env`, `command`, `exec`, `time`, etc.).
    let mut cmd_cwd = cwd.clone();
    if !unwrap_wrappers(
        &mut seg_items,
        &mut assigns,
        &mut assign_bytes,
        &mut cmd_env,
        &mut cmd_cwd,
        result,
        budget,
    ) {
        return;
    }
    if seg_items.is_empty() || result.unparseable {
        return;
    }

    // Re-check brace expansion on the unwrapped command head (e.g. `sudo {rm,-rf,/}`).
    if seg_items[0].1 {
        result.mark_unparseable("brace expansion in command head");
        return;
    }

    // Re-check `cd` / `pushd` / `popd` if revealed after unwrapping (e.g., `command -p cd /x`).
    if matches!(seg_items[0].0.as_str(), "cd" | "pushd" | "popd") {
        let seg: Vec<String> = seg_items.into_iter().map(|(s, _)| s).collect();
        update_cwd(
            &seg,
            cwd,
            &cmd_env,
            dir_stack,
            result,
            budget.allow_process_env,
        );
        if result.unparseable {
            return;
        }
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cwd.clone(),
                env: cmd_env,
                allow_process_env: budget.allow_process_env,
            },
        );
        return;
    }

    // 8. Unwrap shell interpreters (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`).
    let prog = path::basename(&seg_items[0].0);
    if SHELL_INTERPRETERS.contains(&prog.as_str()) {
        if seg_items.iter().any(|(_, has_brace)| *has_brace) {
            result.mark_unparseable("brace expansion in shell interpreter argument");
            return;
        }
        let seg: Vec<String> = seg_items.into_iter().map(|(s, _)| s).collect();
        // Check for `-c` / `-lc` / `-xc` / `-c --` / `-euo pipefail -c` / `fish -c'...'` script argument.
        match find_shell_c_arg(&prog, &seg) {
            Err(reason) => {
                result.mark_unparseable(reason);
                return;
            }
            Ok(Some(script_arg)) => {
                let mut sub_cwd = cmd_cwd.clone();
                let mut sub_env = Arc::clone(&cmd_env);
                let mut sub_stack = dir_stack.clone();
                parse_script_into(
                    script_arg,
                    &mut sub_cwd,
                    &mut sub_env,
                    &mut sub_stack,
                    depth + 1,
                    result,
                    budget,
                );
                return;
            }
            Ok(None) => {}
        }
        // If a shell interpreter reads from a here-string (`bash <<< 'rm -rf /'`), parse the body.
        if !cmd.herestrings.is_empty() {
            for hs in &cmd.herestrings {
                if result.unparseable {
                    return;
                }
                if hs.has_dynamic_var {
                    result.mark_unparseable("dynamic variable expansion in shell here-string");
                    return;
                }
                let mut sub_cwd = cmd_cwd.clone();
                let mut sub_env = Arc::clone(&cmd_env);
                let mut sub_stack = dir_stack.clone();
                parse_script_into(
                    &hs.unquoted,
                    &mut sub_cwd,
                    &mut sub_env,
                    &mut sub_stack,
                    depth + 1,
                    result,
                    budget,
                );
            }
            return;
        }
        // If a shell interpreter reads from a heredoc (`bash <<EOF ... EOF`), parse the heredoc body.
        if !cmd.heredoc_ids.is_empty() {
            for &hd_id in &cmd.heredoc_ids {
                if result.unparseable {
                    return;
                }
                let hd = &heredocs[hd_id];
                if !hd.quoted && heredoc_has_dynamic_vars(&hd.body) {
                    result.mark_unparseable("dynamic variable expansion in shell heredoc");
                    return;
                }
                let body_to_parse = if hd.quoted {
                    hd.body.clone()
                } else {
                    unescape_unquoted_heredoc(&hd.body)
                };
                let mut sub_cwd = cmd_cwd.clone();
                let mut sub_env = Arc::clone(&cmd_env);
                let mut sub_stack = dir_stack.clone();
                parse_script_into(
                    &body_to_parse,
                    &mut sub_cwd,
                    &mut sub_env,
                    &mut sub_stack,
                    depth + 1,
                    result,
                    budget,
                );
            }
            return;
        }
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cmd_cwd,
                env: cmd_env,
                allow_process_env: budget.allow_process_env,
            },
        );
        return;
    }

    // 9. Unwrap `eval` (including `eval -- '...'`).
    if prog == "eval" && seg_items.len() > 1 {
        if seg_items.iter().any(|(_, has_brace)| *has_brace) {
            result.mark_unparseable("brace expansion in eval argument");
            return;
        }
        let seg: Vec<String> = seg_items.into_iter().map(|(s, _)| s).collect();
        let start = if seg.get(1).map(String::as_str) == Some("--") {
            2
        } else {
            1
        };
        if start < seg.len() {
            let joined = seg[start..].join(" ");
            let mut sub_cwd = cmd_cwd.clone();
            let mut sub_env = Arc::clone(&cmd_env);
            let mut sub_stack = dir_stack.clone();
            parse_script_into(
                &joined,
                &mut sub_cwd,
                &mut sub_env,
                &mut sub_stack,
                depth + 1,
                result,
                budget,
            );
        }
        return;
    }

    let seg: Vec<String> = seg_items.into_iter().map(|(s, _)| s).collect();
    push_command(
        result,
        budget,
        ParsedCommand {
            seg,
            assigns,
            cwd: cmd_cwd,
            env: cmd_env,
            allow_process_env: budget.allow_process_env,
        },
    );
}

fn record_prefix_assign(
    assigns: &mut BTreeMap<String, String>,
    assign_bytes: &mut usize,
    name: &str,
    val: &str,
    result: &mut ParseResult,
) -> bool {
    let key_exists = assigns.contains_key(name);
    if !key_exists && assigns.len() >= MAX_PREFIX_ASSIGNS {
        result.mark_unparseable("prefix assignment count limit exceeded");
        return false;
    }
    let old_val_bytes = assigns.get(name).map_or(0, String::len);
    let added_key_bytes = if key_exists { 0 } else { name.len() };
    let next_bytes = assign_bytes
        .saturating_sub(old_val_bytes)
        .saturating_add(added_key_bytes)
        .saturating_add(val.len());
    if next_bytes > MAX_PREFIX_ASSIGN_BYTES {
        result.mark_unparseable("prefix assignment byte size limit exceeded");
        return false;
    }
    *assign_bytes = next_bytes;
    assigns.insert(name.to_string(), val.to_string());
    true
}

/// If `seg` is `cd`/`pushd`/`popd` directly or wrapped only by `command [-p] [--]` / `builtin [--]`,
/// return the index starting at `cd`/`pushd`/`popd`.
fn unwrap_dir_builtin_index(seg: &[(String, bool)]) -> Option<usize> {
    let mut idx = 0;
    while idx < seg.len() {
        if seg[idx].1 {
            return None;
        }
        let head = path::basename(&seg[idx].0);
        match head.as_str() {
            "cd" | "pushd" | "popd" => return Some(idx),
            "command" => {
                idx += 1;
                while idx < seg.len() && seg[idx].0.starts_with('-') {
                    if seg[idx].1 {
                        return None;
                    }
                    let flag = seg[idx].0.as_str();
                    if flag == "--" {
                        idx += 1;
                        break;
                    }
                    // Only `-p` is a valid executing flag for `command`; unknown flags fall through to fail closed.
                    let short = flag.strip_prefix('-').unwrap_or("");
                    if short.is_empty() || !short.chars().all(|c| c == 'p') {
                        return None;
                    }
                    idx += 1;
                }
            }
            "builtin" => {
                idx += 1;
                if idx < seg.len() && seg[idx].0 == "--" {
                    if seg[idx].1 {
                        return None;
                    }
                    idx += 1;
                } else if idx < seg.len() && seg[idx].0.starts_with('-') {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

fn set_cwd_from_target(
    raw_target: &str,
    cwd: &mut Option<Arc<str>>,
    env: &Env,
    result: &mut ParseResult,
    allow_process_env: bool,
) {
    match expand_path_with_limit(Some(raw_target), env, MAX_CWD_BYTES, allow_process_env) {
        VarExpandResult::LimitExceeded => {
            *cwd = None;
            result.mark_unparseable("working directory path exceeds MAX_CWD_BYTES");
        }
        VarExpandResult::Unknown => {
            *cwd = None;
        }
        VarExpandResult::Ok(expanded) => {
            let resolved = if path::is_abs(&expanded) {
                path::normpath(&expanded)
            } else if let Some(base) = cwd.as_deref() {
                path::normpath(&path::join(base, &expanded))
            } else {
                *cwd = None;
                return;
            };
            if resolved.len() > MAX_CWD_BYTES {
                *cwd = None;
                result.mark_unparseable("working directory path exceeds MAX_CWD_BYTES");
            } else {
                *cwd = Some(Arc::from(resolved));
            }
        }
    }
}

fn update_cwd(
    seg: &[String],
    cwd: &mut Option<Arc<str>>,
    env: &Env,
    dir_stack: &mut Vec<Option<Arc<str>>>,
    result: &mut ParseResult,
    allow_process_env: bool,
) {
    let cmd = seg[0].as_str();
    match cmd {
        "cd" | "pushd" => {
            if cmd == "pushd" {
                dir_stack.push(cwd.clone());
            }
            let mut target: Option<&str> = None;
            let mut after_dd = false;
            for arg in seg.iter().skip(1) {
                if !after_dd && arg == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && (arg == "-L" || arg == "-P" || arg == "-e" || arg == "-@") {
                    continue;
                }
                target = Some(arg.as_str());
                break;
            }
            match target {
                None => {
                    // Bare `cd`: resolve to `HOME` (or `None` if unset/unknown/empty).
                    match lookup_var("HOME", env, allow_process_env).filter(|h| !h.is_empty()) {
                        Some(h) if h.len() > MAX_CWD_BYTES => {
                            *cwd = None;
                            result.mark_unparseable("HOME working directory exceeds MAX_CWD_BYTES");
                        }
                        Some(h) => {
                            let norm = path::normpath(&h);
                            if norm.len() > MAX_CWD_BYTES {
                                *cwd = None;
                                result.mark_unparseable(
                                    "HOME working directory exceeds MAX_CWD_BYTES",
                                );
                            } else {
                                *cwd = Some(Arc::from(norm));
                            }
                        }
                        None => {
                            *cwd = None;
                        }
                    }
                }
                Some("-") => {
                    // `cd -` depends on runtime OLDPWD -> unknown.
                    *cwd = None;
                }
                Some(raw_target) => {
                    set_cwd_from_target(raw_target, cwd, env, result, allow_process_env);
                }
            }
        }
        "popd" => {
            *cwd = dir_stack.pop().flatten();
        }
        _ => {}
    }
}

/// Remove and return `seg[0]`, failing closed if the consumed wrapper argument had brace expansion.
fn take_wrapper_arg(seg: &mut Vec<(String, bool)>, result: &mut ParseResult) -> Option<String> {
    if seg.is_empty() {
        return None;
    }
    let (val, has_brace) = seg.remove(0);
    if has_brace {
        result.mark_unparseable("brace expansion in wrapper argument");
        return None;
    }
    Some(val)
}

/// Unwrap known command wrappers by command basename.
/// Returns `false` if unwrapping failed (e.g. unparseable wrapper args or depth limit exceeded).
fn unwrap_wrappers(
    seg: &mut Vec<(String, bool)>,
    assigns: &mut BTreeMap<String, String>,
    assign_bytes: &mut usize,
    cmd_env: &mut Env,
    cmd_cwd: &mut Option<Arc<str>>,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) -> bool {
    let mut iterations = 0usize;
    while !seg.is_empty() {
        if result.unparseable {
            return false;
        }
        // Also strip inline `NAME=VALUE` / `NAME+=VALUE` assignments revealed after a wrapper.
        if let Some((name, val, is_append)) = split_assignment(&seg[0].0) {
            iterations += 1;
            if iterations > MAX_WRAPPER_DEPTH {
                result.mark_unparseable("maximum wrapper depth exceeded");
                return false;
            }
            if seg[0].1 {
                result.mark_unparseable("brace expansion in wrapper assignment");
                return false;
            }
            let name_owned = name.to_string();
            let val_owned = val.to_string();
            if !record_prefix_assign(assigns, assign_bytes, &name_owned, &val_owned, result) {
                return false;
            }
            let expanded = eval_assignment_value(
                &name_owned,
                &val_owned,
                is_append,
                cmd_env,
                budget.allow_process_env,
            );
            if !env_set(cmd_env, name_owned, expanded, result, budget) {
                return false;
            }
            seg.remove(0);
            continue;
        }

        if seg[0].1 {
            result.mark_unparseable("brace expansion in command head");
            return false;
        }

        let head = path::basename(&seg[0].0);
        match head.as_str() {
            "sudo" | "doas" => {
                let is_doas = head == "doas";
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if !parse_sudo_doas_opt(
                        &opt,
                        is_doas,
                        seg,
                        cmd_cwd,
                        cmd_env,
                        result,
                        budget.allow_process_env,
                    ) {
                        return false;
                    }
                }
            }
            "env" => {
                seg.remove(0);
                let mut env_steps = 0usize;
                while !seg.is_empty() {
                    env_steps += 1;
                    if env_steps > MAX_WRAPPER_DEPTH {
                        result.mark_unparseable("maximum env option depth exceeded");
                        return false;
                    }
                    if seg[0].0 == "--" {
                        if take_wrapper_arg(seg, result).is_none() {
                            return false;
                        }
                        break;
                    }
                    if seg[0].0.starts_with('-') {
                        let Some(first) = take_wrapper_arg(seg, result) else {
                            return false;
                        };
                        if let Some(rest) = first.strip_prefix("--split-string=") {
                            if !split_env_s_arg(rest, seg, result) {
                                return false;
                            }
                            continue;
                        }
                        if first == "--split-string" {
                            let Some(val) = take_wrapper_arg(seg, result) else {
                                result.mark_unparseable("missing env --split-string argument");
                                return false;
                            };
                            if !split_env_s_arg(&val, seg, result) {
                                return false;
                            }
                            continue;
                        }
                        if let Some(dir) = first.strip_prefix("--chdir=") {
                            apply_chdir(dir, cmd_cwd, cmd_env, result, budget.allow_process_env);
                            if result.unparseable {
                                return false;
                            }
                            continue;
                        }
                        if first == "--chdir" {
                            let Some(dir) = take_wrapper_arg(seg, result) else {
                                result.mark_unparseable("missing env --chdir argument");
                                return false;
                            };
                            apply_chdir(&dir, cmd_cwd, cmd_env, result, budget.allow_process_env);
                            if result.unparseable {
                                return false;
                            }
                            continue;
                        }
                        if let Some(var) = first.strip_prefix("--unset=") {
                            if !env_remove(cmd_env, var, result, budget) {
                                return false;
                            }
                            continue;
                        }
                        if first == "--unset" {
                            let Some(var) = take_wrapper_arg(seg, result) else {
                                result.mark_unparseable("missing env --unset argument");
                                return false;
                            };
                            if !env_remove(cmd_env, &var, result, budget) {
                                return false;
                            }
                            continue;
                        }
                        if first == "--argv0" {
                            if take_wrapper_arg(seg, result).is_none() {
                                result.mark_unparseable("missing env --argv0 argument");
                                return false;
                            }
                            continue;
                        }
                        if first.starts_with("--argv0=") {
                            continue;
                        }
                        if first == "--ignore-environment" || first == "-" {
                            env_clear(cmd_env, budget);
                            continue;
                        }
                        if matches!(
                            first.as_str(),
                            "--null"
                                | "--debug"
                                | "--list-signal-handling"
                                | "--block-signal"
                                | "--default-signal"
                                | "--ignore-signal"
                                | "--help"
                                | "--version"
                        ) || first.starts_with("--block-signal=")
                            || first.starts_with("--default-signal=")
                            || first.starts_with("--ignore-signal=")
                        {
                            continue;
                        }
                        if first.starts_with("--") {
                            result.mark_unparseable(format!("unknown env option '{first}'"));
                            return false;
                        }
                        if let Some(short) = first.strip_prefix('-') {
                            let mut chars = short.chars();
                            while let Some(c) = chars.next() {
                                match c {
                                    'i' => env_clear(cmd_env, budget),
                                    '0' | 'v' => {}
                                    'S' => {
                                        let rest: String = chars.as_str().to_string();
                                        let split_src = if !rest.is_empty() {
                                            Some(rest)
                                        } else {
                                            take_wrapper_arg(seg, result)
                                        };
                                        let Some(val) = split_src else {
                                            result.mark_unparseable("missing env -S argument");
                                            return false;
                                        };
                                        if !split_env_s_arg(&val, seg, result) {
                                            return false;
                                        }
                                        break;
                                    }
                                    'C' => {
                                        let rest = chars.as_str();
                                        if !rest.is_empty() {
                                            apply_chdir(
                                                rest,
                                                cmd_cwd,
                                                cmd_env,
                                                result,
                                                budget.allow_process_env,
                                            );
                                        } else {
                                            let Some(dir) = take_wrapper_arg(seg, result) else {
                                                result.mark_unparseable("missing env -C argument");
                                                return false;
                                            };
                                            apply_chdir(
                                                &dir,
                                                cmd_cwd,
                                                cmd_env,
                                                result,
                                                budget.allow_process_env,
                                            );
                                        }
                                        if result.unparseable {
                                            return false;
                                        }
                                        break;
                                    }
                                    'u' => {
                                        let rest = chars.as_str();
                                        if !rest.is_empty() {
                                            if !env_remove(cmd_env, rest, result, budget) {
                                                return false;
                                            }
                                        } else {
                                            let Some(var) = take_wrapper_arg(seg, result) else {
                                                result.mark_unparseable("missing env -u argument");
                                                return false;
                                            };
                                            if !env_remove(cmd_env, &var, result, budget) {
                                                return false;
                                            }
                                        }
                                        break;
                                    }
                                    'a' => {
                                        let rest = chars.as_str();
                                        if rest.is_empty()
                                            && take_wrapper_arg(seg, result).is_none()
                                        {
                                            result.mark_unparseable("missing env -a argument");
                                            return false;
                                        }
                                        break;
                                    }
                                    _ => {
                                        result.mark_unparseable(format!(
                                            "unknown env short option '-{c}'"
                                        ));
                                        return false;
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    if let Some((name, val, is_append)) = split_assignment(&seg[0].0) {
                        if seg[0].1 {
                            result.mark_unparseable("brace expansion in env assignment");
                            return false;
                        }
                        let name_owned = name.to_string();
                        let val_owned = val.to_string();
                        if !record_prefix_assign(
                            assigns,
                            assign_bytes,
                            &name_owned,
                            &val_owned,
                            result,
                        ) {
                            return false;
                        }
                        let expanded = eval_assignment_value(
                            &name_owned,
                            &val_owned,
                            is_append,
                            cmd_env,
                            budget.allow_process_env,
                        );
                        if !env_set(cmd_env, name_owned, expanded, result, budget) {
                            return false;
                        }
                        seg.remove(0);
                        continue;
                    }
                    break;
                }
            }
            "command" => {
                // Validate options first; if `-v` or `-V` is passed, `command` only queries and does not execute.
                let mut is_query = false;
                for (arg, has_brace) in seg.iter().skip(1) {
                    if arg == "--" || !arg.starts_with('-') {
                        break;
                    }
                    if *has_brace {
                        result.mark_unparseable("brace expansion in command option");
                        return false;
                    }
                    let short = arg.strip_prefix('-').unwrap_or("");
                    if short.is_empty() || !short.chars().all(|c| matches!(c, 'p' | 'v' | 'V')) {
                        result.mark_unparseable(format!("unknown command option '{arg}'"));
                        return false;
                    }
                    if short.contains('v') || short.contains('V') {
                        is_query = true;
                    }
                }
                if is_query {
                    return true;
                }
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                }
            }
            "exec" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if opt.starts_with("--") || opt == "-" {
                        result.mark_unparseable(format!("unknown exec option '{opt}'"));
                        return false;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    let mut chars = short.chars();
                    while let Some(c) = chars.next() {
                        match c {
                            'c' | 'l' => {}
                            'a' => {
                                if chars.as_str().is_empty()
                                    && take_wrapper_arg(seg, result).is_none()
                                {
                                    result.mark_unparseable("missing exec -a argument");
                                    return false;
                                }
                                break;
                            }
                            _ => {
                                result.mark_unparseable(format!("unknown exec option '-{c}'"));
                                return false;
                            }
                        }
                    }
                }
            }
            "time" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if let Some((name, _)) = long.split_once('=') {
                            if !matches!(name, "format" | "output") {
                                result.mark_unparseable(format!("unknown time option '{opt}'"));
                                return false;
                            }
                        } else if matches!(long, "format" | "output") {
                            if take_wrapper_arg(seg, result).is_none() {
                                result
                                    .mark_unparseable(format!("missing argument for time '{opt}'"));
                                return false;
                            }
                        } else if !matches!(
                            long,
                            "portability" | "verbose" | "append" | "quiet" | "help" | "version"
                        ) {
                            result.mark_unparseable(format!("unknown time option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() {
                        result.mark_unparseable("unknown time option '-'");
                        return false;
                    }
                    let mut chars = short.chars();
                    while let Some(c) = chars.next() {
                        match c {
                            'p' | 'v' | 'a' | 'q' => {}
                            'f' | 'o' => {
                                if chars.as_str().is_empty()
                                    && take_wrapper_arg(seg, result).is_none()
                                {
                                    result
                                        .mark_unparseable(format!("missing time '-{c}' argument"));
                                    return false;
                                }
                                break;
                            }
                            _ => {
                                result.mark_unparseable(format!("unknown time option '-{c}'"));
                                return false;
                            }
                        }
                    }
                }
                if seg.first().is_some_and(|(s, _)| s == "{") {
                    result.mark_unparseable("command grouping '{' after time wrapper");
                    return false;
                }
            }
            "setsid" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if !matches!(long, "ctty" | "fork" | "wait" | "help" | "version") {
                            result.mark_unparseable(format!("unknown setsid option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() || !short.chars().all(|c| matches!(c, 'c' | 'f' | 'w')) {
                        result.mark_unparseable(format!("unknown setsid option '{opt}'"));
                        return false;
                    }
                }
            }
            "nohup" | "builtin" | "rtk" => {
                seg.remove(0);
                if let Some((first, _)) = seg.first() {
                    if first == "--" {
                        if take_wrapper_arg(seg, result).is_none() {
                            return false;
                        }
                    } else if first.starts_with('-') {
                        result.mark_unparseable(format!("unknown {head} option '{first}'"));
                        return false;
                    }
                }
            }
            "nice" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if long == "adjustment" {
                            if take_wrapper_arg(seg, result).is_none() {
                                result.mark_unparseable("missing nice --adjustment argument");
                                return false;
                            }
                        } else if !long.starts_with("adjustment=")
                            && !matches!(long, "help" | "version")
                        {
                            result.mark_unparseable(format!("unknown nice option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() {
                        result.mark_unparseable("unknown nice option '-'");
                        return false;
                    }
                    if short.chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    if let Some(rest) = short.strip_prefix('n') {
                        if rest.is_empty() && take_wrapper_arg(seg, result).is_none() {
                            result.mark_unparseable("missing nice -n argument");
                            return false;
                        }
                        continue;
                    }
                    result.mark_unparseable(format!("unknown nice option '{opt}'"));
                    return false;
                }
            }
            "timeout" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if let Some((name, _)) = long.split_once('=') {
                            if !matches!(name, "signal" | "kill-after") {
                                result.mark_unparseable(format!("unknown timeout option '{opt}'"));
                                return false;
                            }
                        } else if matches!(long, "signal" | "kill-after") {
                            if take_wrapper_arg(seg, result).is_none() {
                                result.mark_unparseable(format!(
                                    "missing argument for timeout '{opt}'"
                                ));
                                return false;
                            }
                        } else if !matches!(
                            long,
                            "preserve-status"
                                | "foreground"
                                | "verbose"
                                | "no-create-group"
                                | "help"
                                | "version"
                        ) {
                            result.mark_unparseable(format!("unknown timeout option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() {
                        result.mark_unparseable("unknown timeout option '-'");
                        return false;
                    }
                    let mut chars = short.chars();
                    while let Some(c) = chars.next() {
                        match c {
                            'v' => {}
                            's' | 'k' => {
                                if chars.as_str().is_empty()
                                    && take_wrapper_arg(seg, result).is_none()
                                {
                                    result.mark_unparseable(format!(
                                        "missing timeout '-{c}' argument"
                                    ));
                                    return false;
                                }
                                break;
                            }
                            _ => {
                                result.mark_unparseable(format!("unknown timeout option '-{c}'"));
                                return false;
                            }
                        }
                    }
                }
                // Consume the required duration positional argument; fail closed if missing or invalid.
                let Some(dur) = take_wrapper_arg(seg, result) else {
                    result.mark_unparseable("missing timeout duration");
                    return false;
                };
                if !is_timeout_duration(&dur) {
                    result.mark_unparseable(format!("invalid timeout duration '{dur}'"));
                    return false;
                }
            }
            "stdbuf" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if let Some((name, _)) = long.split_once('=') {
                            if !matches!(name, "input" | "output" | "error") {
                                result.mark_unparseable(format!("unknown stdbuf option '{opt}'"));
                                return false;
                            }
                        } else if matches!(long, "input" | "output" | "error") {
                            if take_wrapper_arg(seg, result).is_none() {
                                result.mark_unparseable(format!(
                                    "missing argument for stdbuf '{opt}'"
                                ));
                                return false;
                            }
                        } else if !matches!(long, "help" | "version") {
                            result.mark_unparseable(format!("unknown stdbuf option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() {
                        result.mark_unparseable("unknown stdbuf option '-'");
                        return false;
                    }
                    let mut chars = short.chars();
                    if let Some(c) = chars.next() {
                        match c {
                            'i' | 'o' | 'e' => {
                                if chars.as_str().is_empty()
                                    && take_wrapper_arg(seg, result).is_none()
                                {
                                    result.mark_unparseable(format!(
                                        "missing stdbuf '-{c}' argument"
                                    ));
                                    return false;
                                }
                            }
                            _ => {
                                result.mark_unparseable(format!("unknown stdbuf option '-{c}'"));
                                return false;
                            }
                        }
                    }
                }
            }
            "ionice" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if let Some((name, _)) = long.split_once('=') {
                            if !matches!(name, "class" | "classdata") {
                                result.mark_unparseable(format!("unknown ionice option '{opt}'"));
                                return false;
                            }
                        } else if matches!(long, "class" | "classdata") {
                            if take_wrapper_arg(seg, result).is_none() {
                                result.mark_unparseable(format!(
                                    "missing argument for ionice '{opt}'"
                                ));
                                return false;
                            }
                        } else if !matches!(long, "ignore" | "help" | "version") {
                            result.mark_unparseable(format!("unknown ionice option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() {
                        result.mark_unparseable("unknown ionice option '-'");
                        return false;
                    }
                    let mut chars = short.chars();
                    while let Some(c) = chars.next() {
                        match c {
                            't' => {}
                            'c' | 'n' => {
                                if chars.as_str().is_empty()
                                    && take_wrapper_arg(seg, result).is_none()
                                {
                                    result.mark_unparseable(format!(
                                        "missing ionice '-{c}' argument"
                                    ));
                                    return false;
                                }
                                break;
                            }
                            _ => {
                                result.mark_unparseable(format!("unknown ionice option '-{c}'"));
                                return false;
                            }
                        }
                    }
                }
            }
            "chrt" => {
                seg.remove(0);
                let mut has_pid = false;
                while !seg.is_empty() && seg[0].0.starts_with('-') {
                    let Some(opt) = take_wrapper_arg(seg, result) else {
                        return false;
                    };
                    if opt == "--" {
                        break;
                    }
                    if let Some(long) = opt.strip_prefix("--") {
                        if long == "pid" {
                            has_pid = true;
                        } else if !matches!(
                            long,
                            "batch"
                                | "deadline"
                                | "fifo"
                                | "idle"
                                | "other"
                                | "rr"
                                | "reset-on-fork"
                                | "verbose"
                                | "all-tasks"
                                | "help"
                                | "version"
                        ) {
                            result.mark_unparseable(format!("unknown chrt option '{opt}'"));
                            return false;
                        }
                        continue;
                    }
                    let short = opt.strip_prefix('-').unwrap_or("");
                    if short.is_empty() {
                        result.mark_unparseable("unknown chrt option '-'");
                        return false;
                    }
                    for c in short.chars() {
                        match c {
                            'p' => has_pid = true,
                            'b' | 'd' | 'f' | 'i' | 'o' | 'r' | 'R' | 'v' | 'a' => {}
                            _ => {
                                result.mark_unparseable(format!("unknown chrt option '-{c}'"));
                                return false;
                            }
                        }
                    }
                }
                // Consume positional priority integer if not operating on a PID.
                if !has_pid {
                    let Some(prio) = take_wrapper_arg(seg, result) else {
                        result.mark_unparseable("missing chrt priority");
                        return false;
                    };
                    if prio.is_empty() || !prio.chars().all(|c| c.is_ascii_digit()) {
                        result.mark_unparseable(format!("invalid chrt priority '{prio}'"));
                        return false;
                    }
                }
            }
            kw if SHELL_KEYWORDS.contains(&kw) => {
                seg.remove(0);
            }
            _ => break,
        }
        iterations += 1;
        if iterations > MAX_WRAPPER_DEPTH {
            result.mark_unparseable("maximum wrapper depth exceeded");
            return false;
        }
    }
    true
}

fn split_env_s_arg(val: &str, seg: &mut Vec<(String, bool)>, result: &mut ParseResult) -> bool {
    if val.contains('\\') {
        result.mark_unparseable("backslash escape in env -S/--split-string argument");
        return false;
    }
    match shlex::split(val) {
        Ok(parts) => {
            let mut new_seg: Vec<(String, bool)> = parts.into_iter().map(|s| (s, false)).collect();
            new_seg.append(seg);
            *seg = new_seg;
            true
        }
        Err(_) => {
            result.mark_unparseable("invalid env -S/--split-string argument");
            false
        }
    }
}

fn apply_chdir(
    dir: &str,
    cmd_cwd: &mut Option<Arc<str>>,
    cmd_env: &Env,
    result: &mut ParseResult,
    allow_process_env: bool,
) {
    set_cwd_from_target(dir, cmd_cwd, cmd_env, result, allow_process_env);
}

/// Validate and consume one `sudo`/`doas` option token (and its following arg if needed).
/// Marks `result` unparseable and returns `false` on unknown options or missing arguments.
fn parse_sudo_doas_opt(
    opt: &str,
    is_doas: bool,
    seg: &mut Vec<(String, bool)>,
    cmd_cwd: &mut Option<Arc<str>>,
    cmd_env: &Env,
    result: &mut ParseResult,
    allow_process_env: bool,
) -> bool {
    if let Some(long) = opt.strip_prefix("--") {
        if is_doas {
            result.mark_unparseable(format!("unknown doas option '{opt}'"));
            return false;
        }
        if let Some((name, val)) = long.split_once('=') {
            if name == "chdir" {
                apply_chdir(val, cmd_cwd, cmd_env, result, allow_process_env);
                return !result.unparseable;
            }
            if matches!(
                name,
                "user"
                    | "group"
                    | "close-from"
                    | "host"
                    | "prompt"
                    | "chroot"
                    | "command-timeout"
                    | "other-user"
                    | "role"
                    | "type"
                    | "preserve-env"
            ) {
                return true;
            }
            result.mark_unparseable(format!("unknown sudo option '{opt}'"));
            return false;
        }
        if long == "chdir" {
            let Some(dir) = take_wrapper_arg(seg, result) else {
                result.mark_unparseable("missing argument for sudo '--chdir'");
                return false;
            };
            apply_chdir(&dir, cmd_cwd, cmd_env, result, allow_process_env);
            return !result.unparseable;
        }
        if matches!(
            long,
            "user"
                | "group"
                | "close-from"
                | "host"
                | "prompt"
                | "chroot"
                | "command-timeout"
                | "other-user"
                | "role"
                | "type"
        ) {
            if take_wrapper_arg(seg, result).is_none() {
                result.mark_unparseable(format!("missing argument for sudo '{opt}'"));
                return false;
            }
            return true;
        }
        if matches!(
            long,
            "askpass"
                | "background"
                | "bell"
                | "preserve-env"
                | "set-home"
                | "login"
                | "non-interactive"
                | "preserve-groups"
                | "shell"
                | "stdin"
                | "reset-timestamp"
                | "remove-timestamp"
                | "validate"
                | "list"
                | "edit"
                | "help"
                | "version"
        ) {
            return true;
        }
        result.mark_unparseable(format!("unknown sudo option '{opt}'"));
        return false;
    }

    let short = opt.strip_prefix('-').unwrap_or("");
    if short.is_empty() {
        result.mark_unparseable("unknown sudo/doas option '-'");
        return false;
    }
    let mut chars = short.chars();
    while let Some(c) = chars.next() {
        if is_doas {
            match c {
                'n' | 's' | 'L' => {}
                'u' | 'C' | 'a' => {
                    if chars.as_str().is_empty() && take_wrapper_arg(seg, result).is_none() {
                        result.mark_unparseable(format!("missing doas '-{c}' argument"));
                        return false;
                    }
                    break;
                }
                _ => {
                    result.mark_unparseable(format!("unknown doas option '-{c}'"));
                    return false;
                }
            }
        } else {
            match c {
                'A' | 'b' | 'B' | 'E' | 'H' | 'i' | 'k' | 'K' | 'l' | 'n' | 'P' | 's' | 'S'
                | 'v' | 'V' | 'e' | 'L' => {}
                'D' => {
                    let rest = chars.as_str();
                    if !rest.is_empty() {
                        apply_chdir(rest, cmd_cwd, cmd_env, result, allow_process_env);
                    } else {
                        let Some(dir) = take_wrapper_arg(seg, result) else {
                            result.mark_unparseable("missing sudo '-D' argument");
                            return false;
                        };
                        apply_chdir(&dir, cmd_cwd, cmd_env, result, allow_process_env);
                    }
                    if result.unparseable {
                        return false;
                    }
                    break;
                }
                'u' | 'g' | 'C' | 'h' | 'p' | 'R' | 'T' | 'U' | 'r' | 't' => {
                    if chars.as_str().is_empty() && take_wrapper_arg(seg, result).is_none() {
                        result.mark_unparseable(format!("missing sudo '-{c}' argument"));
                        return false;
                    }
                    break;
                }
                _ => {
                    result.mark_unparseable(format!("unknown sudo option '-{c}'"));
                    return false;
                }
            }
        }
    }
    true
}

/// Strictly validate GNU/POSIX `timeout` duration: decimal or scientific positive float
/// with optional `s`/`m`/`h`/`d` suffix (rejects hex like `0x10`, `inf`, `nan`, negatives).
fn is_timeout_duration(s: &str) -> bool {
    let trimmed = s
        .strip_suffix(|c| matches!(c, 's' | 'm' | 'h' | 'd'))
        .unwrap_or(s);
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    if bytes[i] == b'+' {
        i += 1;
    }
    let mut has_digits = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digits = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digits = true;
            i += 1;
        }
    }
    if !has_digits {
        return false;
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    if i != bytes.len() {
        return false;
    }
    trimmed
        .parse::<f64>()
        .is_ok_and(|v| v.is_finite() && v >= 0.0)
}

fn find_shell_c_arg<'a>(prog: &str, seg: &'a [String]) -> Result<Option<&'a str>, String> {
    let mut i = 1;
    let mut has_c = false;
    while i < seg.len() {
        let arg = seg[i].as_str();
        if arg == "--" || arg == "-" {
            i += 1;
            break;
        }
        if arg == "--command" {
            let script = seg
                .get(i + 1)
                .map(String::as_str)
                .ok_or_else(|| "missing shell --command argument".to_string())?;
            return Ok(Some(script));
        }
        if let Some(val) = arg.strip_prefix("--command=") {
            return Ok(Some(val));
        }
        if let Some(long) = arg.strip_prefix("--") {
            if matches!(long, "rcfile" | "init-file") {
                if i + 1 >= seg.len() {
                    return Err(format!("missing argument for shell option '{arg}'"));
                }
                i += 2;
                continue;
            }
            if long.starts_with("rcfile=") || long.starts_with("init-file=") {
                i += 1;
                continue;
            }
            if matches!(
                long,
                "login"
                    | "norc"
                    | "noprofile"
                    | "posix"
                    | "restricted"
                    | "verbose"
                    | "interactive"
                    | "private"
                    | "no-config"
                    | "debug"
                    | "no-execute"
                    | "help"
                    | "version"
            ) {
                i += 1;
                continue;
            }
            return Err(format!("unknown shell option '{arg}'"));
        }
        if let Some(short) = arg.strip_prefix('-').or_else(|| arg.strip_prefix('+')) {
            if short.is_empty() {
                return Err(format!("unknown shell option '{arg}'"));
            }
            let is_minus = arg.starts_with('-');
            let mut opt_args = 0usize;
            let mut chars = short.chars();
            while let Some(c) = chars.next() {
                match c {
                    'c' if is_minus => {
                        let rest = chars.as_str();
                        if !rest.is_empty() {
                            if prog == "fish" {
                                return Ok(Some(rest));
                            }
                            return Err(format!("ambiguous combined shell -c option '{arg}'"));
                        }
                        has_c = true;
                    }
                    'o' | 'O' => {
                        let rest = chars.as_str();
                        if !rest.is_empty() && prog == "zsh" {
                            // zsh consumes attached option name (`-oerrexit`) instead of eating the next argv.
                            break;
                        }
                        if !rest.is_empty()
                            && !rest.chars().all(|ch| matches!(ch, 'o' | 'O'))
                            && prog == "ksh"
                        {
                            // ksh93 also accepts attached `-o<optname>`.
                            break;
                        }
                        opt_args += 1;
                    }
                    'a' | 'b' | 'e' | 'f' | 'h' | 'i' | 'k' | 'l' | 'm' | 'n' | 'p' | 'r' | 's'
                    | 't' | 'u' | 'v' | 'x' | 'B' | 'C' | 'E' | 'H' | 'L' | 'N' | 'P' | 'T' => {}
                    _ => {
                        return Err(format!("unknown shell option '{arg}'"));
                    }
                }
            }
            i += 1 + opt_args;
            if i > seg.len() {
                return Err(format!("missing option argument for shell '{arg}'"));
            }
            continue;
        }
        break;
    }
    if has_c {
        let script = seg
            .get(i)
            .map(String::as_str)
            .ok_or_else(|| "missing shell -c script argument".to_string())?;
        Ok(Some(script))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd_names(res: &ParseResult) -> Vec<&str> {
        res.commands
            .iter()
            .filter_map(|c| c.seg.first().map(String::as_str))
            .collect()
    }

    #[test]
    fn test_h5_nested_subshells_not_arithmetic() {
        let res = parse_commands("( (rm -rf /) )", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);
        assert_eq!(res.commands[0].seg, vec!["rm", "-rf", "/"]);
    }

    #[test]
    fn test_h5_bitshift_in_arith_not_heredoc() {
        let res = parse_commands("echo $((a<<b))\nrm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo", "rm"]);
    }

    #[test]
    fn test_h5_even_backslashes_not_continuation() {
        let res = parse_commands("echo \\\\\nrm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo", "rm"]);
    }

    #[test]
    fn test_h5_shell_heredoc_and_unquoted_subst() {
        let res = parse_commands("bash <<EOF\nrm -rf /\nEOF", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);

        let res2 = parse_commands("cat <<EOF\n$(rm -rf /)\nEOF", Some("/"), None);
        assert!(!res2.unparseable, "reason: {:?}", res2.unparseable_reason);
        assert!(cmd_names(&res2).contains(&"rm"));
    }

    #[test]
    fn test_h5_comment_with_apostrophe() {
        let res = parse_commands("# don't\nrm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);
    }

    #[test]
    fn test_h5_herestring_not_heredoc() {
        let res = parse_commands("cat <<<x\nrm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["cat", "rm"]);
    }

    #[test]
    fn test_h5_quoted_double_paren_literal() {
        let res = parse_commands("echo '((' ; rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo", "rm"]);
    }

    #[test]
    fn test_h5_leading_redirections() {
        let res = parse_commands(">/dev/null rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);

        let res2 = parse_commands("2>&1 >/dev/null rm -rf /", Some("/"), None);
        assert!(!res2.unparseable, "reason: {:?}", res2.unparseable_reason);
        assert_eq!(cmd_names(&res2), vec!["rm"]);
    }

    #[test]
    fn test_h5_wrappers_by_basename() {
        let cases = [
            "/usr/bin/sudo rm -rf /",
            "sudo -uroot rm -rf /",
            "sudo --user root rm -rf /",
            "env -S 'rm -rf /'",
            "command -p rm -rf /",
            "exec -a x rm -rf /",
            "time -p rm -rf /",
            "setsid -f rm -rf /",
            "nohup rm -rf /",
            "nice -n 10 rm -rf /",
            "timeout 30s rm -rf /",
            "stdbuf -oL rm -rf /",
            "ionice -c 3 rm -rf /",
            "chrt -f 50 rm -rf /",
        ];
        for c in cases {
            let res = parse_commands(c, Some("/"), None);
            assert!(
                !res.unparseable,
                "case {c:?} was unparseable: {:?}",
                res.unparseable_reason
            );
            assert_eq!(cmd_names(&res), vec!["rm"], "failed for wrapper case: {c}");
        }
    }

    #[test]
    fn test_h2_unclosed_and_var_expansion_cap() {
        // Unclosed `$(` stops immediately and sets `unparseable`.
        let unclosed = "$(".repeat(100);
        let res = parse_commands(&unclosed, Some("/"), None);
        assert!(res.unparseable);

        // Exponential variable expansion is capped at MAX_VAR_EXPAND_BYTES.
        let mut script = String::from("A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
        for i in 0..20 {
            let prev = if i == 0 {
                "A".to_string()
            } else {
                format!("V{}", i - 1)
            };
            script.push_str(&format!("V{i}=${prev}${prev}\n"));
        }
        let (_, env, _) = parse_commands_with_env(&script, Some("/"), None);
        // Once expansion exceeds MAX_VAR_EXPAND_BYTES, variable is marked unknown (`None`).
        assert_eq!(env.get("V19"), Some(&None));
    }

    #[test]
    fn test_h4_recursion_depth_limit() {
        let mut nested = String::from("echo ok");
        for _ in 0..50 {
            nested = format!("$({nested})");
        }
        let res = parse_commands(&nested, Some("/"), None);
        assert!(res.unparseable);
    }

    #[test]
    fn test_m3_cwd_tracking_and_pipeline_isolation() {
        // FOO=1 cd /workspace/app && pwd
        let res = parse_commands("FOO=1 cd /workspace/app && pwd", Some("/"), None);
        let pwd = res.commands.iter().find(|c| c.seg[0] == "pwd").unwrap();
        assert_eq!(pwd.cwd.as_deref(), Some("/workspace/app"));

        // command cd /tmp/demo && pwd
        let res = parse_commands("command cd /tmp/demo && pwd", Some("/"), None);
        let pwd = res.commands.iter().find(|c| c.seg[0] == "pwd").unwrap();
        assert_eq!(pwd.cwd.as_deref(), Some("/tmp/demo"));

        // Pipeline subshell must NOT mutate parent cwd.
        let res = parse_commands("cd /tmp/demo | cat; pwd", Some("/workspace/app"), None);
        let pwd = res.commands.iter().find(|c| c.seg[0] == "pwd").unwrap();
        assert_eq!(pwd.cwd.as_deref(), Some("/workspace/app"));

        // pushd / popd
        let res = parse_commands(
            "pushd /tmp/demo && pwd; popd && pwd",
            Some("/workspace/app"),
            None,
        );
        let pwds: Vec<Option<&str>> = res
            .commands
            .iter()
            .filter(|c| c.seg[0] == "pwd")
            .map(|c| c.cwd.as_deref())
            .collect();
        assert_eq!(pwds, vec![Some("/tmp/demo"), Some("/workspace/app")]);

        // M3: backgrounded `cd /x &` runs in a subshell and must NOT mutate parent cwd.
        let res = parse_commands("cd /tmp/demo & pwd", Some("/workspace/app"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        let pwd = res.commands.iter().find(|c| c.seg[0] == "pwd").unwrap();
        assert_eq!(pwd.cwd.as_deref(), Some("/workspace/app"));
    }

    #[test]
    fn test_h2a_parse_budget_and_immediate_short_circuit() {
        // Nested `eval $(eval $(...))` terminates quickly and flags `unparseable` within budget.
        let mut nested = String::from("echo ok");
        for _ in 0..40 {
            nested = format!("eval $({nested})");
        }
        let start = std::time::Instant::now();
        let res = parse_commands(&nested, Some("/"), None);
        assert!(res.unparseable, "nested eval must hit depth/step budget");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "nested eval took too long: {:?}",
            start.elapsed()
        );
        assert!(res.commands.len() <= MAX_PARSE_COMMANDS);

        // Exceeding command count budget stops immediately and marks `unparseable`.
        let many_cmds = "true;".repeat(MAX_PARSE_COMMANDS + 200);
        let res = parse_commands(&many_cmds, Some("/"), None);
        assert!(res.unparseable);
        assert!(res.commands.len() <= MAX_PARSE_COMMANDS);

        // Short-circuit: once `unparseable` is set, later commands are not expanded.
        let script = format!("bash <<EOF\n$DYN\nEOF\n{}", "echo trailing;".repeat(50));
        let res = parse_commands(&script, Some("/"), None);
        assert!(res.unparseable);
        assert!(
            !res.commands
                .iter()
                .any(|c| c.seg.first().map(String::as_str) == Some("echo")),
            "parser must stop immediately once unparseable is set"
        );
    }

    #[test]
    fn test_h2b_env_memory_limit_1000_repeats() {
        // 1,000 repeats of `Cn=$B;x;` with a 64 KiB `B` must fail closed immediately once
        // env caps are exceeded, stay bounded in memory, and run fast.
        let big = "a".repeat(MAX_VAR_EXPAND_BYTES);
        let mut script = format!("B={big};");
        for i in 0..1000 {
            script.push_str(&format!("C{i}=$B;x;"));
        }
        let start = std::time::Instant::now();
        let (res, final_env, _) = parse_commands_with_env(&script, Some("/"), None);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "1000-repeat env test took too long: {:?}",
            start.elapsed()
        );
        assert!(res.unparseable, "exceeding env byte cap must fail closed");
        assert!(
            res.commands.len() < 1000,
            "parser must stop immediately once env cap is exceeded, got {}",
            res.commands.len()
        );
        // Count unique Arc<EnvMap> pointers and sum their byte sizes to prove memory is bounded.
        let mut seen = std::collections::HashSet::new();
        let mut unique_bytes = 0usize;
        for cmd in &res.commands {
            let ptr = Arc::as_ptr(&cmd.env) as usize;
            if seen.insert(ptr) {
                assert!(cmd.env.len() <= MAX_ENV_VARS);
                let sz = env_map_bytes(&cmd.env);
                assert!(sz <= MAX_TOTAL_ENV_BYTES);
                unique_bytes += sz;
            }
        }
        assert!(
            unique_bytes <= MAX_ENV_SNAPSHOT_BYTES + MAX_TOTAL_ENV_BYTES,
            "unique env snapshot bytes exceeded bound: {unique_bytes}"
        );
        assert!(env_map_bytes(&final_env) <= MAX_TOTAL_ENV_BYTES);
    }

    #[test]
    fn test_h5_remaining_edge_cases() {
        // 1. `bash -c -- 'rm -rf /'` and `eval -- 'rm -rf /'`
        for cmd in ["bash -c -- 'rm -rf /'", "eval -- 'rm -rf /'"] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["rm"], "{cmd}");
        }

        // 2. `bash <<< 'rm -rf /'` (here-string to shell interpreter)
        for cmd in ["bash <<< 'rm -rf /'", "sh <<< 'rm -rf /'"] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["rm"], "{cmd}");
        }

        // 3. `echo <(true)#; rm -rf /` (`#` attached to `)` is not a comment)
        let res = parse_commands("echo <(true)#; rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert!(cmd_names(&res).contains(&"rm"));

        // 4. CR handling: `echo \<CR><LF>rm -rf /` is NOT a line continuation
        let res = parse_commands("echo \\\r\nrm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo", "rm"]);

        // 5. CR handling: `EOF<CR>` does NOT match heredoc delimiter `EOF`
        let res = parse_commands("cat <<EOF\nhello\nEOF\r\n", Some("/"), None);
        assert!(res.unparseable, "EOF\\r must not terminate heredoc EOF");

        // 6. Unquoted shell heredoc escaped backticks: `\`rm -rf /\``
        let res = parse_commands("bash <<EOF\n\\`rm -rf /\\`\nEOF", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert!(cmd_names(&res).contains(&"rm"));

        // 7. `A+=x rm -rf /` (append assignment prefix)
        let res = parse_commands("A+=x rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);

        // 8. `{fd}>/dev/null rm -rf /` (brace fd redirection prefix)
        let res = parse_commands("{fd}>/dev/null rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);

        // 9. ANSI-C `$'\x72\x6d'` (hex, octal, unicode decoded; non-ASCII fails closed)
        for cmd in [
            "$'\\x72\\x6d' -rf /",
            "$'\\162\\155' -rf /",
            "$'\\u0072\\u006d' -rf /",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["rm"], "{cmd}");
        }
        let res = parse_commands("$'\\x80' -rf /", Some("/"), None);
        assert!(res.unparseable, "non-ASCII ANSI-C escape must fail closed");

        // 10. Brace expansion in command head `{rm,-rf,/}` flags `unparseable`
        let res = parse_commands("{rm,-rf,/}", Some("/"), None);
        assert!(
            res.unparseable,
            "brace expansion in command head must fail closed"
        );
        let res = parse_commands("sudo {rm,-rf,/}", Some("/"), None);
        assert!(
            res.unparseable,
            "wrapped brace expansion in command head must fail closed"
        );
        // Brace expansion in arguments remains parseable.
        let res = parse_commands("echo {a,b}", Some("/"), None);
        assert!(!res.unparseable);
        assert_eq!(cmd_names(&res), vec!["echo"]);

        // 11. Wrappers: `bash -euo pipefail -c '...'`, `timeout 1e1 rm`, `env -vS '...'`, `env -a x rm`
        for cmd in [
            "bash -euo pipefail -c 'rm -rf /'",
            "bash +o errexit -c 'rm -rf /'",
            "timeout 1e1 rm -rf /",
            "timeout 1.5s rm -rf /",
            "timeout 0.5m rm -rf /",
            "env -vS 'rm -rf /'",
            "env -a x rm -rf /",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["rm"], "{cmd}");
        }

        // 12. Exceeding max wrapper depth (64) sets `unparseable = true`
        let deep_wrappers = format!("{}rm -rf /", "sudo ".repeat(MAX_WRAPPER_DEPTH + 1));
        let res = parse_commands(&deep_wrappers, Some("/"), None);
        assert!(
            res.unparseable,
            "exceeding max wrapper depth must set unparseable"
        );
    }

    #[test]
    fn test_sec_h1_unquoted_cr_fails_closed() {
        for cmd in [
            "echo \r#; rm -rf /",
            "cat <<EOF\r\nhello\nEOF",
            "echo foo\rbar",
            "echo $(echo \r)",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "unquoted CR must fail closed for {cmd:?}, got {res:?}"
            );
        }
        // Quoted CR remains allowed.
        let res = parse_commands("echo 'a\rb' \"c\rd\"; rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo", "rm"]);
    }

    #[test]
    fn test_sec_h2_comment_after_rparen_arith_and_redir() {
        // `(true)#'\nrm -rf /\n#'` must treat `#'` as a comment and extract `rm`.
        let res = parse_commands("(true)#'\nrm -rf /\n#'", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["true", "rm"]);

        // `((1))#'\nrm -rf /\n#'`
        let res = parse_commands("((1))#'\nrm -rf /\n#'", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);

        // Redirection `>&-#'\nrm -rf /\n#'`
        let res = parse_commands("echo ok >&-#'\nrm -rf /\n#'", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo", "rm"]);

        // Process substitution `)` still clears `at_word_start`: `#` is NOT a comment.
        let res = parse_commands("echo <(true)#; rm -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert!(cmd_names(&res).contains(&"rm"));
    }

    #[test]
    fn test_sec_h3_env_caps_fail_closed() {
        // Exceeding MAX_ENV_VARS fails closed immediately.
        let mut many_vars = String::new();
        for i in 0..=(MAX_ENV_VARS + 5) {
            many_vars.push_str(&format!("V{i}=1;"));
        }
        many_vars.push_str("echo trailing");
        let res = parse_commands(&many_vars, Some("/"), None);
        assert!(res.unparseable, "exceeding MAX_ENV_VARS must fail closed");
        assert!(
            !cmd_names(&res).contains(&"echo"),
            "must stop immediately on env var cap"
        );

        // Exceeding MAX_TOTAL_ENV_BYTES fails closed immediately.
        let chunk = "x".repeat(MAX_VAR_EXPAND_BYTES);
        let mut big_env = String::new();
        for i in 0..6 {
            big_env.push_str(&format!("B{i}={chunk};"));
        }
        big_env.push_str("echo trailing");
        let res = parse_commands(&big_env, Some("/"), None);
        assert!(
            res.unparseable,
            "exceeding MAX_TOTAL_ENV_BYTES must fail closed"
        );
        assert!(!cmd_names(&res).contains(&"echo"));

        // Exceeding MAX_ENV_SNAPSHOT_BYTES fails closed immediately.
        let med = "y".repeat(32_768);
        let mut snap = format!("M={med};");
        for i in 0..200 {
            snap.push_str(&format!("X={i};echo ok;"));
        }
        let res = parse_commands(&snap, Some("/"), None);
        assert!(
            res.unparseable,
            "exceeding MAX_ENV_SNAPSHOT_BYTES must fail closed"
        );
        assert!(res.commands.len() < 200);
    }

    #[test]
    fn test_sec_h4_cwd_cap_and_arc_str() {
        // 1,000 repeats of `cd $B` with 64 KiB `B` must fail closed immediately without allocating >4 KiB cwd.
        let big = format!("/{}", "a".repeat(MAX_VAR_EXPAND_BYTES - 1));
        let mut script = format!("B={big};");
        for _ in 0..1000 {
            script.push_str("cd $B;");
        }
        let start = std::time::Instant::now();
        let res = parse_commands(&script, Some("/"), None);
        assert!(res.unparseable, "oversized cwd must fail closed");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "1000-repeat cd $B took too long: {:?}",
            start.elapsed()
        );
        assert!(
            res.commands.len() <= 1,
            "must stop immediately on oversized cwd"
        );

        // Repeated commands share Arc<str> cwd in O(1).
        let res = parse_commands("cd /workspace/app; echo a; echo b", Some("/"), None);
        assert!(!res.unparseable);
        let c1 = res.commands[1].cwd.as_ref().unwrap();
        let c2 = res.commands[2].cwd.as_ref().unwrap();
        assert!(Arc::ptr_eq(c1, c2));
    }

    #[test]
    fn test_sec_h5_unquoted_heredoc_backslash_continuation() {
        let res = parse_commands("cat <<EOF\nEO\\\nF\nrm -rf /\nEOF", Some("/"), None);
        assert!(
            res.unparseable,
            "backslash line continuation in unquoted heredoc must fail closed"
        );

        // Quoted heredoc allows literal trailing backslash.
        let res_q = parse_commands("cat <<'EOF'\nEO\\\nF\nEOF", Some("/"), None);
        assert!(!res_q.unparseable, "reason: {:?}", res_q.unparseable_reason);
    }

    #[test]
    fn test_sec_h6_dquote_param_expand_single_quote_fails_closed() {
        // Complex `${...}` containing quotes fails closed under H2/H3.
        let res = parse_commands("echo \"${x:-'}\"; rm -rf /; echo \"'}\"", Some("/"), None);
        assert!(res.unparseable, "quote inside ${{...}} must fail closed");
    }

    #[test]
    fn test_sec_h7_ansi_c_nul_and_locale_string() {
        for cmd in [
            "$'rm\\x00z' -rf /",
            "$'rm\\0z' -rf /",
            "$'rm\\000z' -rf /",
            "$'rm\\u0000z' -rf /",
            "$'rm\\c@z' -rf /",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "ANSI-C NUL byte must fail closed for {cmd:?}"
            );
        }

        // Locale string `$"rm" -rf /` must extract `rm`, NOT `$rm`.
        let res = parse_commands("$\"rm\" -rf /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["rm"]);
        assert_eq!(res.commands[0].seg, vec!["rm", "-rf", "/"]);
    }

    #[test]
    fn test_sec_h8_wrappers_fail_closed_unknown_opts_duration_braces() {
        let fail_cases = [
            "env --split='rm -rf /'",
            "env -Z rm -rf /",
            "sudo --unknown-flag rm -rf /",
            "sudo -Z rm -rf /",
            "timeout 0x10 rm -rf /",
            "timeout inf rm -rf /",
            "timeout --bogus 10 rm -rf /",
            "command -x rm -rf /",
            "exec --unknown rm -rf /",
            "setsid --unknown rm -rf /",
            "time --unknown rm -rf /",
            "nohup --unknown rm -rf /",
            "nice --unknown rm -rf /",
            "stdbuf --unknown rm -rf /",
            "ionice --unknown rm -rf /",
            "chrt --unknown 50 rm -rf /",
            "chrt -f notanumber rm -rf /",
            "bash --unknown -c 'rm -rf /'",
            "bash -z -c 'rm -rf /'",
            "sudo -u {root,rm} -rf /",
            "bash {-c,'rm -rf /'}",
        ];
        for cmd in fail_cases {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "wrapper/shell case must fail closed: {cmd:?}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_sec_medium_fixes() {
        // M1: `fish -c'rm -rf /'` and `bash -oo pipefail errexit -c 'rm -rf /'`
        for cmd in [
            "fish -c'rm -rf /'",
            "bash -oo pipefail errexit -c 'rm -rf /'",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["rm"], "{cmd}");
        }

        // M2: prefix assignment count and byte caps
        let mut many_prefix = String::new();
        for i in 0..=(MAX_PREFIX_ASSIGNS + 2) {
            many_prefix.push_str(&format!("A{i}=1 "));
        }
        many_prefix.push_str("echo hi");
        let res = parse_commands(&many_prefix, Some("/"), None);
        assert!(
            res.unparseable,
            "exceeding MAX_PREFIX_ASSIGNS must fail closed"
        );

        let big_prefix = format!("A={} echo hi", "x".repeat(MAX_PREFIX_ASSIGN_BYTES + 16));
        let res = parse_commands(&big_prefix, Some("/"), None);
        assert!(
            res.unparseable,
            "exceeding MAX_PREFIX_ASSIGN_BYTES must fail closed"
        );

        // M3: thousands of `(` hit MAX_PARSE_STEPS immediately in O(budget) time.
        let parens = "(".repeat(5000);
        let start = std::time::Instant::now();
        let res = parse_commands(&parens, Some("/"), None);
        assert!(res.unparseable);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(250),
            "(( lookahead took too long: {:?}",
            start.elapsed()
        );

        // M4: dynamic here-string to shell interpreter fails closed.
        for cmd in ["bash <<< \"$X\"", "bash <<< $X", "sh <<< \"echo ${Y}\""] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "dynamic shell here-string must fail closed: {cmd:?}"
            );
        }
        // Single-quoted here-string with `$X` is literal to outer shell -> parseable.
        let res = parse_commands("bash <<< 'echo $X'", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo"]);
    }

    #[test]
    fn test_audit_h1_h4_cmd_subst_comment_and_case() {
        // H1: line continuation before comment containing `)` inside `$(...)`.
        let res = parse_commands("echo \"$(echo a \\\n# )\nrm -rf /\n)\"", Some("/"), None);
        assert!(
            res.unparseable || cmd_names(&res).contains(&"rm"),
            "H1 must either fail closed or extract rm: {res:?}"
        );

        // H1: `>&-` operator before comment containing `)` inside `$(...)`.
        let res_fd = parse_commands("echo \"$(echo a>&-# )\nrm -rf /\n)\"", Some("/"), None);
        assert!(
            res_fd.unparseable || cmd_names(&res_fd).contains(&"rm"),
            "H1 >&- before comment must fail closed or extract rm: {res_fd:?}"
        );

        // H4: `case` keyword inside `$(...)`.
        let res_case = parse_commands("echo \"$(case x in x) rm -rf /;; esac)\"", Some("/"), None);
        assert!(
            res_case.unparseable || cmd_names(&res_case).contains(&"rm"),
            "H4 case inside $(...) must fail closed or extract rm: {res_case:?}"
        );

        // Safe comment without `)` inside `$(...)` remains parseable.
        let res_ok = parse_commands("echo \"$(# safe comment\necho ok)\"", Some("/"), None);
        assert!(
            !res_ok.unparseable,
            "reason: {:?}",
            res_ok.unparseable_reason
        );
        assert_eq!(cmd_names(&res_ok), vec!["echo", "echo"]);
    }

    #[test]
    fn test_audit_h2_h3_complex_param_expand_fails_closed() {
        for cmd in [
            "echo \"${x#'\"'}\" ; rm -rf / ; echo }'\"'\\",
            "echo ${x:-{} ; rm -rf / ; echo }",
            "echo ${x:-$(rm -rf /)}",
            "echo \"${x:-`rm -rf /`}\"",
            "echo \"${x:-\"a\"}\"",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "H2/H3 complex param expansion must fail closed: {cmd:?}"
            );
        }

        // Simple forms remain parseable.
        for cmd in [
            "echo ${VAR}",
            "echo ${#VAR}",
            "echo ${VAR:-default}",
            "echo \"${VAR:=default}\"",
            "echo ${VAR:+alt}",
            "echo ${VAR:?msg}",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd:?}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["echo"]);
        }
    }

    #[test]
    fn test_audit_h5_arith_quotes_and_substs_fail_closed() {
        for cmd in [
            "echo $(( '$(rm -rf /)' ))",
            "(( $(( $(rm -rf /) + $(true) )) ))",
            "echo $(( \"$(rm -rf /)\" ))",
            "echo $(( `rm -rf /` ))",
            "(( '1' + 2 ))",
            "(( $(rm -rf /) ))",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "H5 quotes/substs in arithmetic must fail closed: {cmd:?}"
            );
        }

        // Simple arithmetic without quotes or substitutions remains parseable.
        let res = parse_commands("(( a = 1 + 2 )); echo $(( a + 3 ))", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(cmd_names(&res), vec!["echo"]);
    }

    #[test]
    fn test_audit_h6_braces_only_split_at_cmd_start() {
        let res = parse_commands("rm -rf } /", Some("/"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(res.commands.len(), 1);
        assert_eq!(res.commands[0].seg, vec!["rm", "-rf", "}", "/"]);

        let res_open = parse_commands("rm -rf { /", Some("/"), None);
        assert!(
            !res_open.unparseable,
            "reason: {:?}",
            res_open.unparseable_reason
        );
        assert_eq!(res_open.commands.len(), 1);
        assert_eq!(res_open.commands[0].seg, vec!["rm", "-rf", "{", "/"]);

        // Command-position grouping `{ ...; }` still splits commands cleanly.
        let res_grp = parse_commands("{ echo a; rm -rf /; }", Some("/"), None);
        assert!(
            !res_grp.unparseable,
            "reason: {:?}",
            res_grp.unparseable_reason
        );
        assert_eq!(cmd_names(&res_grp), vec!["echo", "rm"]);
    }

    #[test]
    fn test_audit_h7_env_split_string_backslash_fails_closed() {
        for cmd in [
            "env -S 'rm\\_ -rf\\_ /'",
            "env -S 'rm\\_-rf\\_/'",
            "env --split-string='rm\\_-rf\\_/'",
            "env --split-string 'rm\\_-rf\\_/'",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "H7 backslash in env -S must fail closed: {cmd:?}"
            );
        }
    }

    #[test]
    fn test_audit_m1_fish_combined_c_and_zsh_attached_o() {
        let res_fish = parse_commands("fish -lchalt a", Some("/"), None);
        assert!(
            res_fish.unparseable || cmd_names(&res_fish) == vec!["halt"],
            "M1 fish -lchalt a must extract halt or fail closed: {res_fish:?}"
        );
        assert_eq!(cmd_names(&res_fish), vec!["halt"]);

        let res_zsh = parse_commands("zsh -oerrexit -c 'rm -rf /'", Some("/"), None);
        assert!(
            !res_zsh.unparseable,
            "reason: {:?}",
            res_zsh.unparseable_reason
        );
        assert_eq!(cmd_names(&res_zsh), vec!["rm"]);
        assert_eq!(res_zsh.commands[0].seg, vec!["rm", "-rf", "/"]);
    }

    #[test]
    fn test_audit_m2_sudo_chdir_tracks_cwd() {
        let res = parse_commands("sudo -D /etc rm -rf passwd", Some("/workspace"), None);
        assert!(!res.unparseable, "reason: {:?}", res.unparseable_reason);
        assert_eq!(res.commands.len(), 1);
        assert_eq!(res.commands[0].seg, vec!["rm", "-rf", "passwd"]);
        assert_eq!(res.commands[0].cwd.as_deref(), Some("/etc"));

        let res_long = parse_commands(
            "sudo --chdir=/var/log rm -rf syslog",
            Some("/workspace"),
            None,
        );
        assert!(
            !res_long.unparseable,
            "reason: {:?}",
            res_long.unparseable_reason
        );
        assert_eq!(res_long.commands[0].cwd.as_deref(), Some("/var/log"));

        let res_rel = parse_commands("sudo --chdir sub rm -rf file", Some("/workspace"), None);
        assert!(
            !res_rel.unparseable,
            "reason: {:?}",
            res_rel.unparseable_reason
        );
        assert_eq!(res_rel.commands[0].cwd.as_deref(), Some("/workspace/sub"));

        // Dynamic sudo -D sets cwd = None.
        let res_dyn = parse_commands("sudo -D $UNKNOWN_DIR rm -rf file", Some("/workspace"), None);
        assert!(
            !res_dyn.unparseable,
            "reason: {:?}",
            res_dyn.unparseable_reason
        );
        assert_eq!(res_dyn.commands[0].cwd, None);
    }

    #[test]
    fn test_final_line_continuation_fail_closed() {
        // 1a. `\<LF>` inside `$(...)` (including split `case` keyword and after `case`).
        // 1b. `\<LF>` inside arithmetic `((...))` and `$((...))`.
        // 1c. `\<LF>` immediately after `$` in double quotes (and unquoted).
        for cmd in [
            "echo \"$(case\\\n x in x) halt;; esac)\"",
            "echo \"$(c\\\nase x in x) halt;; esac)\"",
            "echo $(( $\\\n(halt) ))",
            "(( $\\\n(halt) ))",
            "echo \"$\\\n(halt)\"",
            "echo $\\\n(halt)",
            "echo \"$(echo \"$\\\n(halt)\")\"",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "line continuation case must fail closed: {cmd:?}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_final_param_expand_strict_allowlist() {
        // Disallowed `${...}` forms must fail closed.
        for cmd in [
            "echo ${ halt; }",
            "echo ${|halt;}",
            "echo ${x:-<(halt)}",
            "echo ${x:->(halt)}",
            "echo ${x:-a;halt}",
            "echo ${x:-a|halt}",
            "echo ${x:-a&halt}",
            "echo \"${x:-a\nhalt}\"",
            "echo ${x:-$y}",
            "echo ${x[0]}",
            "echo ${x/a/b}",
            "echo ${!x}",
            "echo ${}",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable,
                "disallowed param expansion must fail closed: {cmd:?}, got {res:?}"
            );
        }

        // Allowed simple forms remain parseable.
        for cmd in [
            "echo ${VAR}",
            "echo ${#VAR}",
            "echo ${#}",
            "echo ${1}",
            "echo ${@}",
            "echo ${?:-0}",
            "echo ${VAR:-/usr/local/bin:a_b.c,+@%=-}",
            "echo ${VAR-default}",
            "echo ${VAR=default}",
            "echo ${VAR+alt}",
            "echo ${VAR?err}",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(!res.unparseable, "{cmd:?}: {:?}", res.unparseable_reason);
            assert_eq!(cmd_names(&res), vec!["echo"], "{cmd:?}");
        }
    }

    #[test]
    fn test_final_brace_grouping_after_time_coproc_function_for() {
        for cmd in [
            "time { halt; }",
            "time -p { halt; }",
            "coproc { halt; }",
            "coproc myproc { halt; }",
            "function f { halt; }; f",
            "for ((;;)) { halt; }",
        ] {
            let res = parse_commands(cmd, Some("/"), None);
            assert!(
                res.unparseable || cmd_names(&res).contains(&"halt"),
                "brace grouping case must extract halt or fail closed: {cmd:?}, got {res:?}"
            );
        }

        // Exotic `time` option followed by `{` fails closed.
        let res_time_opt = parse_commands("time -f fmt { halt; }", Some("/"), None);
        assert!(
            res_time_opt.unparseable || cmd_names(&res_time_opt).contains(&"halt"),
            "time -f fmt {{ halt; }} must extract halt or fail closed: {res_time_opt:?}"
        );
    }
}
