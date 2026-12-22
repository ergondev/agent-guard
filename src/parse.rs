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
    pub cwd: Option<String>,
    pub env: Env,
}

/// Alias for [`ParsedCommand`].
pub type Item = ParsedCommand;

/// Structured result returned by the hardened shell parser.
///
/// Policy evaluators should inspect `unparseable` and fail closed (deny or ask)
/// whenever a command cannot be safely parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseResult {
    pub commands: Vec<ParsedCommand>,
    pub unparseable: bool,
    pub unparseable_reason: Option<String>,
}

impl ParseResult {
    fn new() -> Self {
        Self {
            commands: Vec::new(),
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
    env_exhausted: bool,
    empty_env: Env,
}

impl ParseBudget {
    fn new() -> Self {
        Self {
            commands: 0,
            max_commands: MAX_PARSE_COMMANDS,
            steps: 0,
            max_steps: MAX_PARSE_STEPS,
            env_snapshot_bytes: 0,
            max_env_snapshot_bytes: MAX_ENV_SNAPSHOT_BYTES,
            env_exhausted: false,
            empty_env: Arc::new(EnvMap::new()),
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

fn env_set(env: &mut Env, key: String, mut val: Option<String>, budget: &mut ParseBudget) {
    if budget.env_exhausted {
        *env = Arc::clone(&budget.empty_env);
        return;
    }

    let existing_val_bytes = env
        .get(&key)
        .map(|v| v.as_deref().map_or(0, str::len))
        .unwrap_or(0);
    let key_exists = env.contains_key(&key);

    if !key_exists && env.len() >= MAX_ENV_VARS {
        // Variable count cap reached: avoid unbounded key growth.
        return;
    }

    let current_bytes = env_map_bytes(env);
    let new_val_bytes = val.as_deref().map_or(0, str::len);
    let added_key_bytes = if key_exists { 0 } else { key.len() };
    let projected_bytes = current_bytes
        .saturating_sub(existing_val_bytes)
        .saturating_add(added_key_bytes)
        .saturating_add(new_val_bytes);

    if projected_bytes > MAX_TOTAL_ENV_BYTES {
        // Downgrade oversized entry to unknown (`None`) so total env bytes stay capped.
        val = None;
    }

    let clone_cost = if Arc::strong_count(env) > 1 {
        current_bytes
            .saturating_add(env.len().saturating_mul(64))
            .max(64)
    } else {
        0
    };
    let delta_cost = added_key_bytes.saturating_add(val.as_deref().map_or(0, str::len));
    let next_snapshot_bytes = budget
        .env_snapshot_bytes
        .saturating_add(clone_cost)
        .saturating_add(delta_cost);

    if next_snapshot_bytes > budget.max_env_snapshot_bytes {
        budget.env_exhausted = true;
        *env = Arc::clone(&budget.empty_env);
        return;
    }

    budget.env_snapshot_bytes = next_snapshot_bytes;
    Arc::make_mut(env).insert(key, val);
}

fn env_remove(env: &mut Env, key: &str, budget: &mut ParseBudget) {
    if budget.env_exhausted {
        *env = Arc::clone(&budget.empty_env);
        return;
    }
    if !env.contains_key(key) {
        return;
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
        budget.env_exhausted = true;
        *env = Arc::clone(&budget.empty_env);
        return;
    }
    budget.env_snapshot_bytes = next_snapshot_bytes;
    Arc::make_mut(env).remove(key);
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
    LBrace,
    RBrace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RedirectOp {
    /// Standard redirect expecting a following target word (`<`, `>`, `>>`, `>|`, `<>`, `&>`, `&>>`).
    NeedsWord,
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
    substitutions: Vec<String>,
}

#[derive(Clone, Debug)]
enum Token {
    Word(WordTok),
    Op(Op),
    Redirect(RedirectOp),
    ProcSubst(String),
    ArithCmd { substitutions: Vec<String> },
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
                b' ' | b'\t' | b'\r' => {
                    self.pos += 1;
                    self.at_word_start = true;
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
                        self.tokens.push(Token::Redirect(RedirectOp::NeedsWord));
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
                        if let Some((end_pos, subs)) = self.try_scan_arith_command(self.pos + 2)? {
                            self.pos = end_pos;
                            self.tokens.push(Token::ArithCmd {
                                substitutions: subs,
                            });
                            self.at_word_start = false;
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
                    self.at_word_start = false;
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
                        if !word.quoted && word.substitutions.is_empty() && word.raw == "{" {
                            self.tokens.push(Token::Op(Op::LBrace));
                            self.at_word_start = true;
                        } else if !word.quoted && word.substitutions.is_empty() && word.raw == "}" {
                            self.tokens.push(Token::Op(Op::RBrace));
                            self.at_word_start = true;
                        } else {
                            self.tokens.push(Token::Word(word));
                            self.at_word_start = false;
                        }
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
                self.at_word_start = false;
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
                        b' ' | b'\t'
                            | b'\r'
                            | b'\n'
                            | b';'
                            | b'|'
                            | b'&'
                            | b'('
                            | b')'
                            | b'<'
                            | b'>'
                    )
                ) {
                    self.pos = i;
                    self.tokens.push(Token::Redirect(RedirectOp::SelfContained));
                    self.at_word_start = false;
                    return Ok(());
                }
            }
            self.tokens.push(Token::Redirect(RedirectOp::NeedsWord));
            self.at_word_start = true;
            return Ok(());
        }

        // Standard 2-char redirects (`>>`, `>|`, `<>`) or 1-char (`<`, `>`).
        if (b == b'>' && matches!(b1, Some(b'>' | b'|'))) || (b == b'<' && b1 == Some(b'>')) {
            self.pos += 2;
        } else {
            self.pos += 1;
        }
        self.tokens.push(Token::Redirect(RedirectOp::NeedsWord));
        self.at_word_start = true;
        Ok(())
    }

    fn consume_pending_heredocs(&mut self) -> Result<(), String> {
        let pending = std::mem::take(&mut self.pending_heredocs);
        for hd in pending {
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
    /// Returns `Ok(Some((end_pos, substitutions)))` if it closes with `))`,
    /// `Ok(None)` if it is actually nested subshells `((cmd); ...)`,
    /// or `Err(...)` on unclosed syntax / depth overflow.
    fn try_scan_arith_command(
        &mut self,
        start: usize,
    ) -> Result<Option<(usize, Vec<String>)>, String> {
        let mut p = start;
        let mut paren_depth: usize = 0;
        let mut subs = Vec::new();
        while p < self.bytes.len() {
            match self.bytes[p] {
                b'\\' => {
                    p += 2;
                }
                b'\'' => {
                    p += 1;
                    while p < self.bytes.len() && self.bytes[p] != b'\'' {
                        p += 1;
                    }
                    if p >= self.bytes.len() {
                        return Err("unclosed single quote in arithmetic command".into());
                    }
                    p += 1;
                }
                b'"' => {
                    p += 1;
                    while p < self.bytes.len() && self.bytes[p] != b'"' {
                        if self.bytes[p] == b'\\' {
                            p += 2;
                        } else if self.bytes[p] == b'$' && self.bytes.get(p + 1) == Some(&b'(') {
                            let (next_p, body) = scan_dollar_paren_slice(
                                self.src,
                                p,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            if let Some(s) = body {
                                subs.push(s);
                            }
                            p = next_p;
                        } else if self.bytes[p] == b'`' {
                            let (next_p, body) = scan_backtick_slice(
                                self.src,
                                p + 1,
                                true,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            subs.push(body);
                            p = next_p;
                        } else {
                            p += 1;
                        }
                    }
                    if p >= self.bytes.len() {
                        return Err("unclosed double quote in arithmetic command".into());
                    }
                    p += 1;
                }
                b'$' if self.bytes.get(p + 1) == Some(&b'(') => {
                    let (next_p, body) =
                        scan_dollar_paren_slice(self.src, p, self.base_depth + 1, self.budget)?;
                    if let Some(s) = body {
                        subs.push(s);
                    }
                    p = next_p;
                }
                b'`' => {
                    let (next_p, body) = scan_backtick_slice(
                        self.src,
                        p + 1,
                        false,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                    subs.push(body);
                    p = next_p;
                }
                b'(' => {
                    paren_depth += 1;
                    p += 1;
                }
                b')' => {
                    if paren_depth == 0 {
                        if self.bytes.get(p + 1) == Some(&b')') {
                            return Ok(Some((p + 2, subs)));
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
        let mut brace_has_sep: Vec<bool> = Vec::new();
        let mut substitutions = Vec::new();

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' => {
                    break;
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
                        } else if db == b'$' && self.peek_at(1) == Some(b'(') {
                            let (next_p, body, extra_subs) = scan_dollar_paren_full(
                                self.src,
                                self.pos,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            unquoted.push_str(&self.src[self.pos..next_p]);
                            if let Some(s) = body {
                                substitutions.push(s);
                            }
                            substitutions.extend(extra_subs);
                            self.pos = next_p;
                        } else if db == b'$' && self.peek_at(1) == Some(b'{') {
                            let (next_p, extra_subs) = scan_param_expand_slice(
                                self.src,
                                self.pos + 2,
                                self.base_depth + 1,
                                self.budget,
                            )?;
                            unquoted.push_str(&self.src[self.pos..next_p]);
                            substitutions.extend(extra_subs);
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
                                    if val > 0x7f {
                                        return Err("non-ASCII ANSI-C hex escape".into());
                                    }
                                    unquoted.push(val as u8 as char);
                                }
                                'u' => {
                                    let val = self.read_hex_digits(4)?;
                                    let ch = char::from_u32(val)
                                        .ok_or("invalid ANSI-C \\u unicode escape")?;
                                    unquoted.push(ch);
                                }
                                'U' => {
                                    let val = self.read_hex_digits(8)?;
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
                                    unquoted.push((ctrl.to_ascii_uppercase() ^ 0x40) as char);
                                }
                                other => {
                                    unquoted.push('\\');
                                    unquoted.push(other);
                                }
                            }
                        } else {
                            let ch = self.next_char();
                            unquoted.push(ch);
                        }
                    }
                    if self.pos >= self.bytes.len() {
                        return Err("unclosed ANSI-C quote".into());
                    }
                    self.pos += 1;
                }
                b'$' if self.peek_at(1) == Some(b'(') => {
                    let (next_p, body, extra_subs) = scan_dollar_paren_full(
                        self.src,
                        self.pos,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    if let Some(s) = body {
                        substitutions.push(s);
                    }
                    substitutions.extend(extra_subs);
                    self.pos = next_p;
                }
                b'$' if self.peek_at(1) == Some(b'{') => {
                    let (next_p, extra_subs) = scan_param_expand_slice(
                        self.src,
                        self.pos + 2,
                        self.base_depth + 1,
                        self.budget,
                    )?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    substitutions.extend(extra_subs);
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

/// Scan `$(...)` or `$((...))` starting at `$`.
/// Returns `(next_pos, Option<cmd_subst_body>, extra_substs_from_arith)`.
fn scan_dollar_paren_full(
    src: &str,
    dollar_pos: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, Option<String>, Vec<String>), String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    if bytes.get(dollar_pos + 2) == Some(&b'(') {
        // Arithmetic expansion `$(( ... ))` (note: `<<` inside is bitshift, not heredoc!).
        let (end_pos, subs) = scan_arith_expand(src, dollar_pos + 3, depth, budget)?;
        Ok((end_pos, None, subs))
    } else {
        // Command substitution `$( ... )`.
        let (end_pos, body) = scan_cmd_subst_body(src, dollar_pos + 2, depth, budget)?;
        Ok((end_pos, Some(body), Vec::new()))
    }
}

fn scan_dollar_paren_slice(
    src: &str,
    dollar_pos: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, Option<String>), String> {
    let (next_p, body, mut extra) = scan_dollar_paren_full(src, dollar_pos, depth, budget)?;
    Ok((next_p, body.or_else(|| extra.pop())))
}

/// Scan `$(( ... ))` starting right after `$((`.
fn scan_arith_expand(
    src: &str,
    start: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, Vec<String>), String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    let mut p = start;
    let mut paren_depth: usize = 0;
    let mut subs = Vec::new();
    while p < bytes.len() {
        match bytes[p] {
            b'\\' => {
                p += 2;
            }
            b'\'' => {
                p += 1;
                while p < bytes.len() && bytes[p] != b'\'' {
                    p += 1;
                }
                if p >= bytes.len() {
                    return Err("unclosed single quote in arithmetic expansion".into());
                }
                p += 1;
            }
            b'"' => {
                p += 1;
                while p < bytes.len() && bytes[p] != b'"' {
                    if bytes[p] == b'\\' {
                        p += 2;
                    } else if bytes[p] == b'$' && bytes.get(p + 1) == Some(&b'(') {
                        let (next_p, body, extra) =
                            scan_dollar_paren_full(src, p, depth + 1, budget)?;
                        if let Some(s) = body {
                            subs.push(s);
                        }
                        subs.extend(extra);
                        p = next_p;
                    } else if bytes[p] == b'`' {
                        let (next_p, body) =
                            scan_backtick_slice(src, p + 1, true, depth + 1, budget)?;
                        subs.push(body);
                        p = next_p;
                    } else {
                        p += 1;
                    }
                }
                if p >= bytes.len() {
                    return Err("unclosed double quote in arithmetic expansion".into());
                }
                p += 1;
            }
            b'$' if bytes.get(p + 1) == Some(&b'(') => {
                let (next_p, body, extra) = scan_dollar_paren_full(src, p, depth + 1, budget)?;
                if let Some(s) = body {
                    subs.push(s);
                }
                subs.extend(extra);
                p = next_p;
            }
            b'`' => {
                let (next_p, body) = scan_backtick_slice(src, p + 1, false, depth + 1, budget)?;
                subs.push(body);
                p = next_p;
            }
            b'(' => {
                paren_depth += 1;
                p += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    if bytes.get(p + 1) == Some(&b')') {
                        return Ok((p + 2, subs));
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
    let mut paren_depth: usize = 1;
    let mut at_word_start = true;
    while p < bytes.len() {
        let b = bytes[p];
        match b {
            b'\\' => {
                p += 2;
                at_word_start = false;
            }
            b'#' if at_word_start => {
                while p < bytes.len() && bytes[p] != b'\n' {
                    p += 1;
                }
                at_word_start = true;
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
                        p += 2;
                    } else if bytes[p] == b'$' && bytes.get(p + 1) == Some(&b'(') {
                        let (next_p, _, _) = scan_dollar_paren_full(src, p, depth + 1, budget)?;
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
                let (next_p, _, _) = scan_dollar_paren_full(src, p, depth + 1, budget)?;
                p = next_p;
                at_word_start = false;
            }
            b'`' => {
                let (next_p, _) = scan_backtick_slice(src, p + 1, false, depth + 1, budget)?;
                p = next_p;
                at_word_start = false;
            }
            b'(' => {
                paren_depth += 1;
                p += 1;
                at_word_start = true;
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Ok((p + 1, src[start..p].to_string()));
                }
                p += 1;
                at_word_start = false;
            }
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' => {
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

/// Scan `${ ... }` starting right after `${`.
fn scan_param_expand_slice(
    src: &str,
    start: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<(usize, Vec<String>), String> {
    budget.step_err()?;
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    let mut p = start;
    let mut brace_depth: usize = 1;
    let mut subs = Vec::new();
    while p < bytes.len() {
        match bytes[p] {
            b'\\' => {
                p += 2;
            }
            b'\'' => {
                p += 1;
                while p < bytes.len() && bytes[p] != b'\'' {
                    p += 1;
                }
                if p >= bytes.len() {
                    return Err("unclosed single quote inside parameter expansion".into());
                }
                p += 1;
            }
            b'"' => {
                p += 1;
                while p < bytes.len() && bytes[p] != b'"' {
                    if bytes[p] == b'\\' {
                        p += 2;
                    } else if bytes[p] == b'$' && bytes.get(p + 1) == Some(&b'(') {
                        let (next_p, body, extra) =
                            scan_dollar_paren_full(src, p, depth + 1, budget)?;
                        if let Some(s) = body {
                            subs.push(s);
                        }
                        subs.extend(extra);
                        p = next_p;
                    } else if bytes[p] == b'`' {
                        let (next_p, body) =
                            scan_backtick_slice(src, p + 1, true, depth + 1, budget)?;
                        subs.push(body);
                        p = next_p;
                    } else {
                        p += 1;
                    }
                }
                if p >= bytes.len() {
                    return Err("unclosed double quote inside parameter expansion".into());
                }
                p += 1;
            }
            b'$' if bytes.get(p + 1) == Some(&b'(') => {
                let (next_p, body, extra) = scan_dollar_paren_full(src, p, depth + 1, budget)?;
                if let Some(s) = body {
                    subs.push(s);
                }
                subs.extend(extra);
                p = next_p;
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                let (next_p, extra) = scan_param_expand_slice(src, p + 2, depth + 1, budget)?;
                subs.extend(extra);
                p = next_p;
            }
            b'`' => {
                let (next_p, body) = scan_backtick_slice(src, p + 1, false, depth + 1, budget)?;
                subs.push(body);
                p = next_p;
            }
            b'{' => {
                brace_depth += 1;
                p += 1;
            }
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return Ok((p + 1, subs));
                }
                p += 1;
            }
            _ => {
                p += 1;
            }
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
                let (next_p, cmd, extra) = scan_dollar_paren_full(body, p, depth + 1, budget)?;
                if let Some(s) = cmd {
                    subs.push(s);
                }
                subs.extend(extra);
                p = next_p;
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                let (next_p, extra) = scan_param_expand_slice(body, p + 2, depth + 1, budget)?;
                subs.extend(extra);
                p = next_p;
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

/// Expand leading `~` and `$VAR` / `${VAR}` references using `env` and process environment.
///
/// Enforces [`MAX_VAR_EXPAND_BYTES`]: if expansion exceeds the limit, returns `None`.
/// Also returns `None` if any referenced variable is unknown or dynamic command substitution remains.
pub fn expand_path(p: Option<&str>, env: &Env) -> Option<String> {
    let raw = p?;
    let expanded = expand_vars_bounded(raw, env)?;
    let with_home = if expanded.starts_with('~') {
        path::expanduser(&expanded)
    } else {
        expanded
    };
    if with_home.len() > MAX_VAR_EXPAND_BYTES {
        return None;
    }
    if with_home.contains('$') || with_home.contains('`') {
        return None;
    }
    Some(with_home)
}

/// Expand `$VAR` and `${VAR}` references in `s`, enforcing [`MAX_VAR_EXPAND_BYTES`].
/// Returns `None` if any referenced variable is unknown or if the expanded result exceeds the cap.
fn expand_vars_bounded(s: &str, env: &Env) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len().min(MAX_VAR_EXPAND_BYTES));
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
                    let val = lookup_var(name, env)?;
                    if out.len().saturating_add(val.len()) > MAX_VAR_EXPAND_BYTES {
                        return None;
                    }
                    out.push_str(&val);
                    p = end + 1;
                    continue;
                }
                // Complex `${...}` expression -> unknown.
                return None;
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
                let val = lookup_var(name, env)?;
                if out.len().saturating_add(val.len()) > MAX_VAR_EXPAND_BYTES {
                    return None;
                }
                out.push_str(&val);
                p = end;
                continue;
            }
            if matches!(bytes.get(p + 1), Some(b'(')) {
                return None;
            }
        }
        let ch = s[p..].chars().next().expect("valid UTF-8");
        if out.len().saturating_add(ch.len_utf8()) > MAX_VAR_EXPAND_BYTES {
            return None;
        }
        out.push(ch);
        p += ch.len_utf8();
    }
    Some(out)
}

fn lookup_var(name: &str, env: &Env) -> Option<String> {
    match env.get(name) {
        Some(v) => v.clone(),
        None => std::env::var(name).ok(),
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
    budget: &ParseBudget,
) -> Option<String> {
    if budget.env_exhausted {
        return None;
    }
    let expanded = expand_vars_bounded(val, env)?;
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
        None => match std::env::var(name) {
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
    }
}

/// Parse a shell script into structured [`ParseResult`] with full security hardening.
pub fn parse_commands(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
) -> ParseResult {
    let (res, _, _) = parse_commands_with_env(script, initial_cwd, initial_env);
    res
}

/// Parse a shell script and also return the final tracked environment and working directory.
pub fn parse_commands_with_env(
    script: &str,
    initial_cwd: Option<&str>,
    initial_env: Option<Env>,
) -> (ParseResult, Env, Option<String>) {
    let mut env = initial_env.unwrap_or_else(|| Arc::new(EnvMap::new()));
    let mut cwd = initial_cwd.map(path::normpath);
    let mut dir_stack: Vec<Option<String>> = Vec::new();
    let mut result = ParseResult::new();
    let mut budget = ParseBudget::new();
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
    cwd: Option<String>,
    dir_stack: Vec<Option<String>>,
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

fn parse_script_into(
    script: &str,
    cwd: &mut Option<String>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<String>>,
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
                current.words.push(w.clone());
            }
            Token::Redirect(RedirectOp::SelfContained) => {}
            Token::Redirect(RedirectOp::NeedsWord) => {
                // Consume the redirect target word (if present), still inspecting its substitutions.
                if let Some(Token::Word(target)) = tokens.get(i + 1) {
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
            Token::ArithCmd { substitutions } => {
                current.extra_substs.extend(substitutions.iter().cloned());
            }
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
            Token::Op(
                Op::Semi | Op::DoubleSemi | Op::AndIf | Op::OrIf | Op::LBrace | Op::RBrace,
            )
            | Token::Newline => {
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
    cwd: &mut Option<String>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<String>>,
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
    cwd: &mut Option<String>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<String>>,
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

    let brace_words: Vec<String> = cmd
        .words
        .iter()
        .filter(|w| w.has_brace_expansion)
        .map(|w| w.unquoted.clone())
        .collect();
    let mut seg: Vec<String> = cmd.words.into_iter().map(|w| w.unquoted).collect();

    // Strip leading shell keywords (`if`, `then`, `do`, `!`, etc.).
    while let Some(first) = seg.first() {
        if SHELL_KEYWORDS.contains(&first.as_str()) {
            seg.remove(0);
        } else {
            break;
        }
    }

    if seg.is_empty() {
        return;
    }

    // 4. Collect leading `NAME=VALUE` and `NAME+=VALUE` assignments.
    let mut assigns: BTreeMap<String, String> = BTreeMap::new();
    let mut assign_vals: Vec<(String, Option<String>)> = Vec::new();
    while let Some(first) = seg.first() {
        if let Some((name, val, is_append)) = split_assignment(first) {
            let expanded = eval_assignment_value(name, val, is_append, env, budget);
            assigns.insert(name.to_string(), val.to_string());
            assign_vals.push((name.to_string(), expanded));
            seg.remove(0);
        } else {
            break;
        }
    }

    // Pure variable assignment command (`FOO=bar` / `FOO+=bar`): persist into `env` via copy-on-write.
    if seg.is_empty() {
        for (k, v) in assign_vals {
            env_set(env, k, v, budget);
        }
        return;
    }

    // Reject unquoted brace expansion in the command head (e.g. `{rm,-rf,/}`).
    if brace_words.iter().any(|bw| bw == &seg[0]) {
        result.mark_unparseable("brace expansion in command head");
        return;
    }

    // Build command-scoped environment if there were inline assignments.
    let mut cmd_env = Arc::clone(env);
    if !assign_vals.is_empty() {
        for (k, v) in assign_vals {
            env_set(&mut cmd_env, k, v, budget);
        }
    }

    // 5. Handle `export`, `local`, `readonly`, `declare`, `typeset`, `unset` builtins.
    let head0 = path::basename(&seg[0]);
    if matches!(
        head0.as_str(),
        "export" | "local" | "readonly" | "declare" | "typeset"
    ) {
        for arg in seg.iter().skip(1) {
            if arg.starts_with('-') {
                continue;
            }
            if let Some((name, val, is_append)) = split_assignment(arg) {
                let expanded = eval_assignment_value(name, val, is_append, &cmd_env, budget);
                env_set(env, name.to_string(), expanded, budget);
            }
        }
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cwd.clone(),
                env: Arc::clone(env),
            },
        );
        return;
    }
    if head0 == "unset" {
        for arg in seg.iter().skip(1) {
            if !arg.starts_with('-') && is_valid_ident(arg) {
                env_remove(env, arg, budget);
            }
        }
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cwd.clone(),
                env: Arc::clone(env),
            },
        );
        return;
    }

    // 6. Track `cd` / `pushd` / `popd` even after prefix assignments or `command`/`builtin`.
    if let Some(dir_cmd) = unwrap_dir_builtin(&seg) {
        update_cwd(dir_cmd, cwd, &cmd_env, dir_stack);
        push_command(
            result,
            budget,
            ParsedCommand {
                seg: dir_cmd.to_vec(),
                assigns,
                cwd: cwd.clone(),
                env: cmd_env,
            },
        );
        return;
    }

    // 7. Unwrap command wrappers by basename (`sudo`, `env`, `command`, `exec`, `time`, etc.).
    let mut cmd_cwd = cwd.clone();
    if !unwrap_wrappers(
        &mut seg,
        &mut assigns,
        &mut cmd_env,
        &mut cmd_cwd,
        result,
        budget,
    ) {
        return;
    }
    if seg.is_empty() || result.unparseable {
        return;
    }

    // Re-check brace expansion on the unwrapped command head (e.g. `sudo {rm,-rf,/}`).
    if brace_words.iter().any(|bw| bw == &seg[0]) {
        result.mark_unparseable("brace expansion in command head");
        return;
    }

    // Re-check `cd` / `pushd` / `popd` if revealed after unwrapping (e.g., `command -p cd /x`).
    if matches!(seg[0].as_str(), "cd" | "pushd" | "popd") {
        update_cwd(&seg, cwd, &cmd_env, dir_stack);
        push_command(
            result,
            budget,
            ParsedCommand {
                seg,
                assigns,
                cwd: cwd.clone(),
                env: cmd_env,
            },
        );
        return;
    }

    // 8. Unwrap shell interpreters (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`).
    let prog = path::basename(&seg[0]);
    if SHELL_INTERPRETERS.contains(&prog.as_str()) {
        // Check for `-c` / `-lc` / `-xc` / `-c --` / `-euo pipefail -c` script argument.
        if let Some(script_arg) = find_shell_c_arg(&seg) {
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
        // If a shell interpreter reads from a here-string (`bash <<< 'rm -rf /'`), parse the body.
        if !cmd.herestrings.is_empty() {
            for hs in &cmd.herestrings {
                if result.unparseable {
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
    }

    // 9. Unwrap `eval` (including `eval -- '...'`).
    if prog == "eval" && seg.len() > 1 {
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

    push_command(
        result,
        budget,
        ParsedCommand {
            seg,
            assigns,
            cwd: cmd_cwd,
            env: cmd_env,
        },
    );
}

/// If `seg` is `cd`/`pushd`/`popd` directly or wrapped only by `command [-p] [--]` / `builtin [--]`,
/// return the slice starting at `cd`/`pushd`/`popd`.
fn unwrap_dir_builtin(seg: &[String]) -> Option<&[String]> {
    let mut idx = 0;
    while idx < seg.len() {
        let head = path::basename(&seg[idx]);
        match head.as_str() {
            "cd" | "pushd" | "popd" => return Some(&seg[idx..]),
            "command" => {
                idx += 1;
                while idx < seg.len() && seg[idx].starts_with('-') {
                    let flag = seg[idx].as_str();
                    if flag == "--" {
                        idx += 1;
                        break;
                    }
                    // `-v` / `-V` only query, do not execute.
                    if flag.contains('v') || flag.contains('V') {
                        return None;
                    }
                    idx += 1;
                }
            }
            "builtin" => {
                idx += 1;
                if idx < seg.len() && seg[idx] == "--" {
                    idx += 1;
                }
            }
            _ => return None,
        }
    }
    None
}

fn update_cwd(
    seg: &[String],
    cwd: &mut Option<String>,
    env: &Env,
    dir_stack: &mut Vec<Option<String>>,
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
                    let home = lookup_var("HOME", env).filter(|h| !h.is_empty());
                    *cwd = home.map(|h| path::normpath(&h));
                }
                Some("-") => {
                    // `cd -` depends on runtime OLDPWD -> unknown.
                    *cwd = None;
                }
                Some(raw_target) => {
                    let Some(expanded) = expand_path(Some(raw_target), env) else {
                        *cwd = None;
                        return;
                    };
                    if path::is_abs(&expanded) {
                        *cwd = Some(path::normpath(&expanded));
                    } else if let Some(base) = cwd.as_deref() {
                        *cwd = Some(path::normpath(&path::join(base, &expanded)));
                    } else {
                        *cwd = None;
                    }
                }
            }
        }
        "popd" => {
            *cwd = dir_stack.pop().flatten();
        }
        _ => {}
    }
}

/// Unwrap known command wrappers by command basename.
/// Returns `false` if unwrapping failed (e.g. unparseable wrapper args or depth limit exceeded).
fn unwrap_wrappers(
    seg: &mut Vec<String>,
    assigns: &mut BTreeMap<String, String>,
    cmd_env: &mut Env,
    cmd_cwd: &mut Option<String>,
    result: &mut ParseResult,
    budget: &mut ParseBudget,
) -> bool {
    let mut iterations = 0usize;
    while !seg.is_empty() {
        // Also strip inline `NAME=VALUE` / `NAME+=VALUE` assignments revealed after a wrapper.
        if let Some((name, val, is_append)) = split_assignment(&seg[0]) {
            iterations += 1;
            if iterations > MAX_WRAPPER_DEPTH {
                result.mark_unparseable("maximum wrapper depth exceeded");
                return false;
            }
            let expanded = eval_assignment_value(name, val, is_append, cmd_env, budget);
            assigns.insert(name.to_string(), val.to_string());
            env_set(cmd_env, name.to_string(), expanded, budget);
            seg.remove(0);
            continue;
        }

        let head = path::basename(&seg[0]);
        match head.as_str() {
            "sudo" | "doas" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if sudo_opt_takes_next_arg(&opt) && !seg.is_empty() {
                        seg.remove(0);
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
                    let first = seg[0].clone();
                    if first == "--" {
                        seg.remove(0);
                        break;
                    }
                    if let Some(rest) = first.strip_prefix("--split-string=") {
                        seg.remove(0);
                        match shlex::split(rest) {
                            Ok(mut parts) => {
                                parts.append(seg);
                                *seg = parts;
                            }
                            Err(_) => {
                                result.mark_unparseable("invalid env --split-string argument");
                                return false;
                            }
                        }
                        continue;
                    }
                    if first == "--split-string" {
                        seg.remove(0);
                        let Some(val) = (!seg.is_empty()).then(|| seg.remove(0)) else {
                            break;
                        };
                        match shlex::split(&val) {
                            Ok(mut parts) => {
                                parts.append(seg);
                                *seg = parts;
                            }
                            Err(_) => {
                                result.mark_unparseable("invalid env --split-string argument");
                                return false;
                            }
                        }
                        continue;
                    }
                    if let Some(dir) = first.strip_prefix("--chdir=") {
                        seg.remove(0);
                        apply_chdir(dir, cmd_cwd, cmd_env);
                        continue;
                    }
                    if first == "--chdir" {
                        seg.remove(0);
                        if !seg.is_empty() {
                            let dir = seg.remove(0);
                            apply_chdir(&dir, cmd_cwd, cmd_env);
                        }
                        continue;
                    }
                    if let Some(var) = first.strip_prefix("--unset=") {
                        seg.remove(0);
                        env_remove(cmd_env, var, budget);
                        continue;
                    }
                    if first == "--unset" {
                        seg.remove(0);
                        if !seg.is_empty() {
                            let var = seg.remove(0);
                            env_remove(cmd_env, &var, budget);
                        }
                        continue;
                    }
                    if first == "--argv0" {
                        seg.remove(0);
                        if !seg.is_empty() {
                            seg.remove(0);
                        }
                        continue;
                    }
                    if first.starts_with("--argv0=") {
                        seg.remove(0);
                        continue;
                    }
                    if first == "--ignore-environment" || first == "-" {
                        seg.remove(0);
                        env_clear(cmd_env, budget);
                        continue;
                    }
                    if first.starts_with("--") {
                        seg.remove(0);
                        continue;
                    }
                    if let Some(short) = first.strip_prefix('-') {
                        seg.remove(0);
                        let mut chars = short.chars();
                        while let Some(c) = chars.next() {
                            match c {
                                'i' => env_clear(cmd_env, budget),
                                'S' => {
                                    let rest: String = chars.as_str().to_string();
                                    let split_src = if !rest.is_empty() {
                                        Some(rest)
                                    } else if !seg.is_empty() {
                                        Some(seg.remove(0))
                                    } else {
                                        None
                                    };
                                    if let Some(val) = split_src {
                                        match shlex::split(&val) {
                                            Ok(mut parts) => {
                                                parts.append(seg);
                                                *seg = parts;
                                            }
                                            Err(_) => {
                                                result.mark_unparseable("invalid env -S argument");
                                                return false;
                                            }
                                        }
                                    }
                                    break;
                                }
                                'C' => {
                                    let rest = chars.as_str();
                                    if !rest.is_empty() {
                                        apply_chdir(rest, cmd_cwd, cmd_env);
                                    } else if !seg.is_empty() {
                                        let dir = seg.remove(0);
                                        apply_chdir(&dir, cmd_cwd, cmd_env);
                                    }
                                    break;
                                }
                                'u' => {
                                    let rest = chars.as_str();
                                    if !rest.is_empty() {
                                        env_remove(cmd_env, rest, budget);
                                    } else if !seg.is_empty() {
                                        let var = seg.remove(0);
                                        env_remove(cmd_env, &var, budget);
                                    }
                                    break;
                                }
                                'a' => {
                                    let rest = chars.as_str();
                                    if rest.is_empty() && !seg.is_empty() {
                                        seg.remove(0);
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                        continue;
                    }
                    if let Some((name, val, is_append)) = split_assignment(&first) {
                        let expanded = eval_assignment_value(name, val, is_append, cmd_env, budget);
                        assigns.insert(name.to_string(), val.to_string());
                        env_set(cmd_env, name.to_string(), expanded, budget);
                        seg.remove(0);
                        continue;
                    }
                    break;
                }
            }
            "command" => {
                // If `-v` or `-V` is passed, `command` only queries the path and does not execute.
                let mut is_query = false;
                for arg in seg.iter().skip(1) {
                    if arg == "--" || !arg.starts_with('-') {
                        break;
                    }
                    if arg.contains('v') || arg.contains('V') {
                        is_query = true;
                        break;
                    }
                }
                if is_query {
                    return true;
                }
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                }
            }
            "exec" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if opt == "-a" && !seg.is_empty() {
                        seg.remove(0);
                    }
                }
            }
            "time" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if matches!(opt.as_str(), "-f" | "--format" | "-o" | "--output")
                        && !seg.is_empty()
                    {
                        seg.remove(0);
                    }
                }
            }
            "setsid" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                }
            }
            "nohup" | "builtin" | "rtk" => {
                seg.remove(0);
                if seg.first().map(String::as_str) == Some("--") {
                    seg.remove(0);
                }
            }
            "nice" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if matches!(opt.as_str(), "-n" | "--adjustment") && !seg.is_empty() {
                        seg.remove(0);
                    }
                }
            }
            "timeout" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if matches!(opt.as_str(), "-s" | "--signal" | "-k" | "--kill-after")
                        && !seg.is_empty()
                    {
                        seg.remove(0);
                    }
                }
                // Consume the required duration positional argument.
                if !seg.is_empty() && is_timeout_duration(&seg[0]) {
                    seg.remove(0);
                }
            }
            "stdbuf" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if matches!(
                        opt.as_str(),
                        "-i" | "-o" | "-e" | "--input" | "--output" | "--error"
                    ) && !seg.is_empty()
                    {
                        seg.remove(0);
                    }
                }
            }
            "ionice" => {
                seg.remove(0);
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if matches!(opt.as_str(), "-c" | "-n" | "--class" | "--classdata")
                        && !seg.is_empty()
                    {
                        seg.remove(0);
                    }
                }
            }
            "chrt" => {
                seg.remove(0);
                let mut has_pid = false;
                while !seg.is_empty() && seg[0].starts_with('-') {
                    let opt = seg.remove(0);
                    if opt == "--" {
                        break;
                    }
                    if matches!(opt.as_str(), "-p" | "--pid") {
                        has_pid = true;
                    }
                }
                // Consume positional priority integer if not operating on a PID.
                if !has_pid && !seg.is_empty() && seg[0].chars().all(|c| c.is_ascii_digit()) {
                    seg.remove(0);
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

fn apply_chdir(dir: &str, cmd_cwd: &mut Option<String>, cmd_env: &Env) {
    let Some(expanded) = expand_path(Some(dir), cmd_env) else {
        *cmd_cwd = None;
        return;
    };
    if path::is_abs(&expanded) {
        *cmd_cwd = Some(path::normpath(&expanded));
    } else if let Some(base) = cmd_cwd.as_deref() {
        *cmd_cwd = Some(path::normpath(&path::join(base, &expanded)));
    } else {
        *cmd_cwd = None;
    }
}

/// Return `true` if a `sudo`/`doas` option consumes the *following* argv element.
/// Attached short options (`-uroot`) and `=` long options (`--user=root`) return `false`.
fn sudo_opt_takes_next_arg(opt: &str) -> bool {
    if let Some(long) = opt.strip_prefix("--") {
        if long.contains('=') {
            return false;
        }
        return matches!(
            long,
            "user"
                | "group"
                | "close-from"
                | "chdir"
                | "host"
                | "prompt"
                | "chroot"
                | "command-timeout"
                | "other-user"
                | "role"
                | "type"
        );
    }
    // Short options: only consume the next arg if the *last* flag char takes a value
    // AND no value was attached after it (e.g. `-u` or `-Eu` -> true; `-uroot` -> false).
    if let Some(short) = opt.strip_prefix('-') {
        let chars: Vec<char> = short.chars().collect();
        if chars.is_empty() {
            return false;
        }
        // If any earlier char in the cluster is a value-taking flag, the rest of the token is its attached value.
        for &c in &chars[..chars.len() - 1] {
            if matches!(
                c,
                'u' | 'g' | 'C' | 'D' | 'h' | 'p' | 'R' | 'T' | 'U' | 'r' | 't'
            ) {
                return false;
            }
        }
        return matches!(
            chars[chars.len() - 1],
            'u' | 'g' | 'C' | 'D' | 'h' | 'p' | 'R' | 'T' | 'U' | 'r' | 't'
        );
    }
    false
}

fn is_timeout_duration(s: &str) -> bool {
    let trimmed = s
        .strip_suffix(|c| matches!(c, 's' | 'm' | 'h' | 'd'))
        .unwrap_or(s);
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    trimmed
        .parse::<f64>()
        .is_ok_and(|v| v.is_finite() && v >= 0.0)
}

fn find_shell_c_arg(seg: &[String]) -> Option<&str> {
    let mut i = 1;
    let mut has_c = false;
    while i < seg.len() {
        let arg = seg[i].as_str();
        if arg == "--" || arg == "-" {
            i += 1;
            break;
        }
        if arg == "--command" {
            return seg.get(i + 1).map(String::as_str);
        }
        if let Some(val) = arg.strip_prefix("--command=") {
            return Some(val);
        }
        if arg.starts_with("--") {
            if matches!(arg, "--rcfile" | "--init-file") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(short) = arg.strip_prefix('-').or_else(|| arg.strip_prefix('+'))
            && !short.is_empty()
            && short.chars().all(|c| c.is_ascii_alphabetic())
        {
            let is_minus = arg.starts_with('-');
            if is_minus && short.contains('c') {
                has_c = true;
            }
            let takes_opt_arg = short.chars().any(|c| c == 'o' || c == 'O');
            i += if takes_opt_arg { 2 } else { 1 };
            continue;
        }
        break;
    }
    if has_c {
        seg.get(i).map(String::as_str)
    } else {
        None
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
        // 1,000 repeats of `Cn=$B;x;` with a 64 KiB `B` must stay bounded in memory and fast.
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
        assert_eq!(res.commands.len(), 1000);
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
}
