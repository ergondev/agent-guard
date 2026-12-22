//! Hardened shell command parser: single-pass quote-aware incremental lexer,
//! recursion and expansion caps, heredoc/here-string handling, wrapper/subshell
//! unwrapping, copy-on-write variable tracking, and accurate `cwd` tracking.

use crate::path;
use crate::shlex;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Maximum recursion depth across nested parsing (`$(...)`, `bash -c`, `eval`, heredocs).
pub const MAX_PARSE_DEPTH: usize = 32;

/// Maximum byte length allowed for any single variable expansion.
pub const MAX_VAR_EXPAND_BYTES: usize = 65_536;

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
    /// Standard redirect expecting a following target word (`<`, `>`, `>>`, `>|`, `<>`, `&>`, `&>>`, `<<<`).
    NeedsWord,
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

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    base_depth: usize,
    tokens: Vec<Token>,
    heredocs: Vec<HereDocBody>,
    pending_heredocs: Vec<PendingHereDoc>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str, base_depth: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            base_depth,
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
                }
                b'\n' => {
                    self.pos += 1;
                    self.tokens.push(Token::Newline);
                    if !self.pending_heredocs.is_empty() {
                        self.consume_pending_heredocs()?;
                    }
                }
                b'#' => {
                    // Comment runs strictly to the next newline (apostrophes do not affect it).
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                b'\\' if self.peek_at(1) == Some(b'\n') => {
                    // Unquoted line continuation.
                    self.pos += 2;
                }
                b'\\' if self.peek_at(1) == Some(b'\r') && self.peek_at(2) == Some(b'\n') => {
                    self.pos += 3;
                }
                b';' => {
                    if self.peek_at(1) == Some(b';') {
                        self.pos += 2;
                        self.tokens.push(Token::Op(Op::DoubleSemi));
                    } else {
                        self.pos += 1;
                        self.tokens.push(Token::Op(Op::Semi));
                    }
                }
                b'|' => {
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
                }
                b'&' => {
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
                }
                b'(' => {
                    if self.peek_at(1) == Some(b'(') {
                        // Only contiguous `((` can be an arithmetic command; verify it closes with `))`.
                        if let Some((end_pos, subs)) = self.try_scan_arith_command(self.pos + 2)? {
                            self.pos = end_pos;
                            self.tokens.push(Token::ArithCmd {
                                substitutions: subs,
                            });
                        } else {
                            // Nested subshells `((cmd); ...)`: emit single `(`.
                            self.pos += 1;
                            self.tokens.push(Token::Op(Op::LParen));
                        }
                    } else {
                        self.pos += 1;
                        self.tokens.push(Token::Op(Op::LParen));
                    }
                }
                b')' => {
                    self.pos += 1;
                    self.tokens.push(Token::Op(Op::RParen));
                }
                b'<' | b'>' => {
                    self.lex_redirect()?;
                }
                _ => {
                    // Check for fd-prefixed redirection like `2>&1`, `0<file`, `3>>log`.
                    if b.is_ascii_digit() && self.is_fd_redirect_start() {
                        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                            self.pos += 1;
                        }
                        self.lex_redirect()?;
                    } else {
                        let word = self.lex_word()?;
                        if !word.quoted && word.substitutions.is_empty() && word.raw == "{" {
                            self.tokens.push(Token::Op(Op::LBrace));
                        } else if !word.quoted && word.substitutions.is_empty() && word.raw == "}" {
                            self.tokens.push(Token::Op(Op::RBrace));
                        } else {
                            self.tokens.push(Token::Word(word));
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

    fn lex_redirect(&mut self) -> Result<(), String> {
        let b = self.bytes[self.pos];
        let b1 = self.peek_at(1);
        let b2 = self.peek_at(2);

        // Process substitution `<(...)` or `>(...)`.
        if b1 == Some(b'(') {
            self.pos += 2;
            let body = self.scan_balanced_paren(self.base_depth + 1)?;
            self.tokens.push(Token::ProcSubst(body));
            return Ok(());
        }

        if b == b'<' && b1 == Some(b'<') && b2 == Some(b'<') {
            // Here-string `<<<`: NOT a heredoc.
            self.pos += 3;
            self.tokens.push(Token::Redirect(RedirectOp::NeedsWord));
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
            return Ok(());
        }

        if (b == b'>' || b == b'<') && b1 == Some(b'&') {
            self.pos += 2;
            // Consume attached fd target (`2>&1`, `2>&-`) immediately so it isn't parsed as a command word.
            if self.peek() == Some(b'-') {
                self.pos += 1;
                self.tokens.push(Token::Redirect(RedirectOp::SelfContained));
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
                    return Ok(());
                }
            }
            self.tokens.push(Token::Redirect(RedirectOp::NeedsWord));
            return Ok(());
        }

        // Standard 2-char redirects (`>>`, `>|`, `<>`) or 1-char (`<`, `>`).
        if (b == b'>' && matches!(b1, Some(b'>' | b'|'))) || (b == b'<' && b1 == Some(b'>')) {
            self.pos += 2;
        } else {
            self.pos += 1;
        }
        self.tokens.push(Token::Redirect(RedirectOp::NeedsWord));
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
                let raw_line = &self.src[line_start..line_end];
                let trimmed_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                let check_line = if hd.strip_tabs {
                    trimmed_cr.trim_start_matches('\t')
                } else {
                    trimmed_cr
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
    fn try_scan_arith_command(&self, start: usize) -> Result<Option<(usize, Vec<String>)>, String> {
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
                            let (next_p, body) =
                                scan_dollar_paren_slice(self.src, p, self.base_depth + 1)?;
                            if let Some(s) = body {
                                subs.push(s);
                            }
                            p = next_p;
                        } else if self.bytes[p] == b'`' {
                            let (next_p, body) =
                                scan_backtick_slice(self.src, p + 1, true, self.base_depth + 1)?;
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
                    let (next_p, body) = scan_dollar_paren_slice(self.src, p, self.base_depth + 1)?;
                    if let Some(s) = body {
                        subs.push(s);
                    }
                    p = next_p;
                }
                b'`' => {
                    let (next_p, body) =
                        scan_backtick_slice(self.src, p + 1, false, self.base_depth + 1)?;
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
                    if self.peek_at(1) == Some(b'\r') && self.peek_at(2) == Some(b'\n') {
                        self.pos += 3;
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
                            if self.peek_at(1) == Some(b'\r') && self.peek_at(2) == Some(b'\n') {
                                self.pos += 3;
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
                            let (next_p, body, extra_subs) =
                                scan_dollar_paren_full(self.src, self.pos, self.base_depth + 1)?;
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
                                'n' => unquoted.push('\n'),
                                't' => unquoted.push('\t'),
                                'r' => unquoted.push('\r'),
                                '\\' => unquoted.push('\\'),
                                '\'' => unquoted.push('\''),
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
                    let (next_p, body, extra_subs) =
                        scan_dollar_paren_full(self.src, self.pos, self.base_depth + 1)?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    if let Some(s) = body {
                        substitutions.push(s);
                    }
                    substitutions.extend(extra_subs);
                    self.pos = next_p;
                }
                b'$' if self.peek_at(1) == Some(b'{') => {
                    let (next_p, extra_subs) =
                        scan_param_expand_slice(self.src, self.pos + 2, self.base_depth + 1)?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    substitutions.extend(extra_subs);
                    self.pos = next_p;
                }
                b'`' => {
                    let (next_p, body) =
                        scan_backtick_slice(self.src, self.pos + 1, false, self.base_depth + 1)?;
                    unquoted.push_str(&self.src[self.pos..next_p]);
                    substitutions.push(body);
                    self.pos = next_p;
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
            substitutions,
        })
    }

    fn next_char(&mut self) -> char {
        let ch = self.src[self.pos..].chars().next().expect("valid UTF-8");
        self.pos += ch.len_utf8();
        ch
    }

    fn scan_balanced_paren(&mut self, depth: usize) -> Result<String, String> {
        let (end_pos, body) = scan_cmd_subst_body(self.src, self.pos, depth)?;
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
) -> Result<(usize, Option<String>, Vec<String>), String> {
    if depth > MAX_PARSE_DEPTH {
        return Err("maximum parse depth exceeded".into());
    }
    let bytes = src.as_bytes();
    if bytes.get(dollar_pos + 2) == Some(&b'(') {
        // Arithmetic expansion `$(( ... ))` (note: `<<` inside is bitshift, not heredoc!).
        let (end_pos, subs) = scan_arith_expand(src, dollar_pos + 3, depth)?;
        Ok((end_pos, None, subs))
    } else {
        // Command substitution `$( ... )`.
        let (end_pos, body) = scan_cmd_subst_body(src, dollar_pos + 2, depth)?;
        Ok((end_pos, Some(body), Vec::new()))
    }
}

fn scan_dollar_paren_slice(
    src: &str,
    dollar_pos: usize,
    depth: usize,
) -> Result<(usize, Option<String>), String> {
    let (next_p, body, mut extra) = scan_dollar_paren_full(src, dollar_pos, depth)?;
    Ok((next_p, body.or_else(|| extra.pop())))
}

/// Scan `$(( ... ))` starting right after `$((`.
fn scan_arith_expand(
    src: &str,
    start: usize,
    depth: usize,
) -> Result<(usize, Vec<String>), String> {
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
                        let (next_p, body, extra) = scan_dollar_paren_full(src, p, depth + 1)?;
                        if let Some(s) = body {
                            subs.push(s);
                        }
                        subs.extend(extra);
                        p = next_p;
                    } else if bytes[p] == b'`' {
                        let (next_p, body) = scan_backtick_slice(src, p + 1, true, depth + 1)?;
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
                let (next_p, body, extra) = scan_dollar_paren_full(src, p, depth + 1)?;
                if let Some(s) = body {
                    subs.push(s);
                }
                subs.extend(extra);
                p = next_p;
            }
            b'`' => {
                let (next_p, body) = scan_backtick_slice(src, p + 1, false, depth + 1)?;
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
fn scan_cmd_subst_body(src: &str, start: usize, depth: usize) -> Result<(usize, String), String> {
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
                        let (next_p, _, _) = scan_dollar_paren_full(src, p, depth + 1)?;
                        p = next_p;
                    } else if bytes[p] == b'`' {
                        let (next_p, _) = scan_backtick_slice(src, p + 1, true, depth + 1)?;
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
                let (next_p, _, _) = scan_dollar_paren_full(src, p, depth + 1)?;
                p = next_p;
                at_word_start = false;
            }
            b'`' => {
                let (next_p, _) = scan_backtick_slice(src, p + 1, false, depth + 1)?;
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
                at_word_start = true;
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
) -> Result<(usize, Vec<String>), String> {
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
                        let (next_p, body, extra) = scan_dollar_paren_full(src, p, depth + 1)?;
                        if let Some(s) = body {
                            subs.push(s);
                        }
                        subs.extend(extra);
                        p = next_p;
                    } else if bytes[p] == b'`' {
                        let (next_p, body) = scan_backtick_slice(src, p + 1, true, depth + 1)?;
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
                let (next_p, body, extra) = scan_dollar_paren_full(src, p, depth + 1)?;
                if let Some(s) = body {
                    subs.push(s);
                }
                subs.extend(extra);
                p = next_p;
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                let (next_p, extra) = scan_param_expand_slice(src, p + 2, depth + 1)?;
                subs.extend(extra);
                p = next_p;
            }
            b'`' => {
                let (next_p, body) = scan_backtick_slice(src, p + 1, false, depth + 1)?;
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
) -> Result<(usize, String), String> {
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
fn extract_heredoc_substitutions(body: &str, depth: usize) -> Result<Vec<String>, String> {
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
                let (next_p, cmd, extra) = scan_dollar_paren_full(body, p, depth + 1)?;
                if let Some(s) = cmd {
                    subs.push(s);
                }
                subs.extend(extra);
                p = next_p;
            }
            b'$' if bytes.get(p + 1) == Some(&b'{') => {
                let (next_p, extra) = scan_param_expand_slice(body, p + 2, depth + 1)?;
                subs.extend(extra);
                p = next_p;
            }
            b'`' => {
                let (next_p, cmd) = scan_backtick_slice(body, p + 1, false, depth + 1)?;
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

fn split_assignment(word: &str) -> Option<(&str, &str)> {
    let (name, val) = word.split_once('=')?;
    if is_valid_ident(name) {
        Some((name, val))
    } else {
        None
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
    parse_script_into(script, &mut cwd, &mut env, &mut dir_stack, 0, &mut result);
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
    proc_substs: Vec<String>,
    extra_substs: Vec<String>,
}

impl SimpleCmdBuf {
    fn new() -> Self {
        Self {
            words: Vec::new(),
            heredoc_ids: Vec::new(),
            proc_substs: Vec::new(),
            extra_substs: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.words.is_empty()
            && self.heredoc_ids.is_empty()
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
) {
    if depth > MAX_PARSE_DEPTH {
        result.mark_unparseable("maximum parse recursion depth exceeded");
        return;
    }

    let lexed = match Lexer::new(script, depth).lex_all() {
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
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                );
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
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                );
                if let Some(frame) = frames.pop() {
                    *env = frame.env;
                    *cwd = frame.cwd;
                    *dir_stack = frame.dir_stack;
                } else {
                    result.mark_unparseable("unmatched closing parenthesis");
                    return;
                }
            }
            Token::Op(
                Op::Semi
                | Op::DoubleSemi
                | Op::AndIf
                | Op::OrIf
                | Op::Amp
                | Op::LBrace
                | Op::RBrace,
            )
            | Token::Newline => {
                flush_pipeline(
                    &mut pipeline_cmds,
                    &mut current,
                    &mut in_pipeline,
                    &heredocs,
                    cwd,
                    env,
                    dir_stack,
                    depth,
                    result,
                );
            }
        }
        i += 1;
    }

    flush_pipeline(
        &mut pipeline_cmds,
        &mut current,
        &mut in_pipeline,
        &heredocs,
        cwd,
        env,
        dir_stack,
        depth,
        result,
    );

    if !frames.is_empty() {
        result.mark_unparseable("unclosed subshell '('");
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_pipeline(
    pipeline_cmds: &mut Vec<SimpleCmdBuf>,
    current: &mut SimpleCmdBuf,
    in_pipeline: &mut bool,
    heredocs: &[HereDocBody],
    cwd: &mut Option<String>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<String>>,
    depth: usize,
    result: &mut ParseResult,
) {
    if !current.is_empty() {
        pipeline_cmds.push(std::mem::replace(current, SimpleCmdBuf::new()));
    }
    if pipeline_cmds.is_empty() {
        *in_pipeline = false;
        return;
    }

    let is_multi_stage = *in_pipeline || pipeline_cmds.len() > 1;
    for cmd in pipeline_cmds.drain(..) {
        if is_multi_stage {
            // Each pipeline stage executes in its own subshell and cannot mutate parent cwd/env.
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
            );
        } else {
            process_simple_cmd(cmd, heredocs, cwd, env, dir_stack, depth, result);
        }
    }
    *in_pipeline = false;
}

fn process_simple_cmd(
    cmd: SimpleCmdBuf,
    heredocs: &[HereDocBody],
    cwd: &mut Option<String>,
    env: &mut Env,
    dir_stack: &mut Vec<Option<String>>,
    depth: usize,
    result: &mut ParseResult,
) {
    // 1. Parse command substitutions from redirect targets, arithmetic commands, and process substitutions.
    for sub in &cmd.extra_substs {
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
        );
    }
    for proc_sub in &cmd.proc_substs {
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
        );
    }

    // 2. Parse command substitutions embedded inside word tokens.
    for word in &cmd.words {
        for sub in &word.substitutions {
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
            );
        }
    }

    // 3. Inspect unquoted heredoc bodies for `$(...)` and backticks.
    for &hd_id in &cmd.heredoc_ids {
        let hd = &heredocs[hd_id];
        if !hd.quoted {
            match extract_heredoc_substitutions(&hd.body, depth + 1) {
                Ok(subs) => {
                    for sub in subs {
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
                        );
                    }
                }
                Err(reason) => {
                    result.mark_unparseable(reason);
                }
            }
        }
    }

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

    // 4. Collect leading `NAME=VALUE` assignments.
    let mut assigns: BTreeMap<String, String> = BTreeMap::new();
    let mut assign_vals: Vec<(String, Option<String>)> = Vec::new();
    while let Some(first) = seg.first() {
        if let Some((name, val)) = split_assignment(first) {
            let expanded = expand_vars_bounded(val, env);
            assigns.insert(name.to_string(), val.to_string());
            assign_vals.push((name.to_string(), expanded));
            seg.remove(0);
        } else {
            break;
        }
    }

    // Pure variable assignment command (`FOO=bar`): persist into `env` via copy-on-write.
    if seg.is_empty() {
        let map = Arc::make_mut(env);
        for (k, v) in assign_vals {
            map.insert(k, v);
        }
        return;
    }

    // Build command-scoped environment if there were inline assignments.
    let mut cmd_env = Arc::clone(env);
    if !assign_vals.is_empty() {
        let map = Arc::make_mut(&mut cmd_env);
        for (k, v) in assign_vals {
            map.insert(k, v);
        }
    }

    // 5. Handle `export`, `local`, `readonly`, `declare`, `typeset`, `unset` builtins.
    let head0 = path::basename(&seg[0]);
    if matches!(
        head0.as_str(),
        "export" | "local" | "readonly" | "declare" | "typeset"
    ) {
        let map = Arc::make_mut(env);
        for arg in seg.iter().skip(1) {
            if arg.starts_with('-') {
                continue;
            }
            if let Some((name, val)) = split_assignment(arg) {
                let expanded = expand_vars_bounded(val, &cmd_env);
                map.insert(name.to_string(), expanded);
            }
        }
        result.commands.push(ParsedCommand {
            seg,
            assigns,
            cwd: cwd.clone(),
            env: Arc::clone(env),
        });
        return;
    }
    if head0 == "unset" {
        let map = Arc::make_mut(env);
        for arg in seg.iter().skip(1) {
            if !arg.starts_with('-') && is_valid_ident(arg) {
                map.remove(arg);
            }
        }
        result.commands.push(ParsedCommand {
            seg,
            assigns,
            cwd: cwd.clone(),
            env: Arc::clone(env),
        });
        return;
    }

    // 6. Track `cd` / `pushd` / `popd` even after prefix assignments or `command`/`builtin`.
    if let Some(dir_cmd) = unwrap_dir_builtin(&seg) {
        update_cwd(dir_cmd, cwd, &cmd_env, dir_stack);
        result.commands.push(ParsedCommand {
            seg: dir_cmd.to_vec(),
            assigns,
            cwd: cwd.clone(),
            env: cmd_env,
        });
        return;
    }

    // 7. Unwrap command wrappers by basename (`sudo`, `env`, `command`, `exec`, `time`, etc.).
    let mut cmd_cwd = cwd.clone();
    if !unwrap_wrappers(&mut seg, &mut assigns, &mut cmd_env, &mut cmd_cwd, result) {
        return;
    }
    if seg.is_empty() {
        return;
    }

    // Re-check `cd` / `pushd` / `popd` if revealed after unwrapping (e.g., `command -p cd /x`).
    if matches!(seg[0].as_str(), "cd" | "pushd" | "popd") {
        update_cwd(&seg, cwd, &cmd_env, dir_stack);
        result.commands.push(ParsedCommand {
            seg,
            assigns,
            cwd: cwd.clone(),
            env: cmd_env,
        });
        return;
    }

    // 8. Unwrap shell interpreters (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`).
    let prog = path::basename(&seg[0]);
    if SHELL_INTERPRETERS.contains(&prog.as_str()) {
        // Check for `-c` / `-lc` / `-xc` script argument.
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
            );
            return;
        }
        // If a shell interpreter reads from a heredoc (`bash <<EOF ... EOF`), parse the heredoc body.
        if !cmd.heredoc_ids.is_empty() {
            for &hd_id in &cmd.heredoc_ids {
                let hd = &heredocs[hd_id];
                if !hd.quoted && heredoc_has_dynamic_vars(&hd.body) {
                    result.mark_unparseable("dynamic variable expansion in shell heredoc");
                }
                let mut sub_cwd = cmd_cwd.clone();
                let mut sub_env = Arc::clone(&cmd_env);
                let mut sub_stack = dir_stack.clone();
                parse_script_into(
                    &hd.body,
                    &mut sub_cwd,
                    &mut sub_env,
                    &mut sub_stack,
                    depth + 1,
                    result,
                );
            }
            return;
        }
    }

    // 9. Unwrap `eval`.
    if prog == "eval" && seg.len() > 1 {
        let joined = seg[1..].join(" ");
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
        );
        return;
    }

    result.commands.push(ParsedCommand {
        seg,
        assigns,
        cwd: cmd_cwd,
        env: cmd_env,
    });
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
/// Returns `false` if the wrapper itself should not be unwrapped (e.g. `command -v`).
fn unwrap_wrappers(
    seg: &mut Vec<String>,
    assigns: &mut BTreeMap<String, String>,
    cmd_env: &mut Env,
    cmd_cwd: &mut Option<String>,
    result: &mut ParseResult,
) -> bool {
    let mut iterations = 0usize;
    while !seg.is_empty() && iterations < 64 {
        iterations += 1;
        // Also strip inline `NAME=VALUE` assignments revealed after a wrapper (e.g. `sudo FOO=1 rm`).
        if let Some((name, val)) = split_assignment(&seg[0]) {
            let expanded = expand_vars_bounded(val, cmd_env);
            assigns.insert(name.to_string(), val.to_string());
            Arc::make_mut(cmd_env).insert(name.to_string(), expanded);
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
                while !seg.is_empty() {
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
                        break;
                    }
                    if first == "-S" || first == "--split-string" {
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
                                result.mark_unparseable("invalid env -S argument");
                                return false;
                            }
                        }
                        break;
                    }
                    if let Some(rest) = first.strip_prefix("-S")
                        && !rest.is_empty()
                    {
                        seg.remove(0);
                        match shlex::split(rest) {
                            Ok(mut parts) => {
                                parts.append(seg);
                                *seg = parts;
                            }
                            Err(_) => {
                                result.mark_unparseable("invalid env -S argument");
                                return false;
                            }
                        }
                        break;
                    }
                    if let Some(dir) = first.strip_prefix("--chdir=") {
                        seg.remove(0);
                        apply_chdir(dir, cmd_cwd, cmd_env);
                        continue;
                    }
                    if first == "-C" || first == "--chdir" {
                        seg.remove(0);
                        if !seg.is_empty() {
                            let dir = seg.remove(0);
                            apply_chdir(&dir, cmd_cwd, cmd_env);
                        }
                        continue;
                    }
                    if first == "-u" || first == "--unset" {
                        seg.remove(0);
                        if !seg.is_empty() {
                            let var = seg.remove(0);
                            Arc::make_mut(cmd_env).remove(&var);
                        }
                        continue;
                    }
                    if let Some(var) = first.strip_prefix("--unset=") {
                        seg.remove(0);
                        Arc::make_mut(cmd_env).remove(var);
                        continue;
                    }
                    if first == "-i" || first == "--ignore-environment" || first == "-" {
                        seg.remove(0);
                        Arc::make_mut(cmd_env).clear();
                        continue;
                    }
                    if first.starts_with('-') {
                        seg.remove(0);
                        continue;
                    }
                    if let Some((name, val)) = split_assignment(&first) {
                        let expanded = expand_vars_bounded(val, cmd_env);
                        assigns.insert(name.to_string(), val.to_string());
                        Arc::make_mut(cmd_env).insert(name.to_string(), expanded);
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
    !trimmed.is_empty()
        && trimmed.chars().all(|c| c.is_ascii_digit() || c == '.')
        && trimmed.chars().any(|c| c.is_ascii_digit())
}

fn find_shell_c_arg(seg: &[String]) -> Option<&str> {
    let mut i = 1;
    while i < seg.len() {
        let arg = seg[i].as_str();
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') {
            break;
        }
        if let Some(short) = arg.strip_prefix('-')
            && !short.starts_with('-')
            && short.chars().all(|c| c.is_ascii_alphabetic())
            && short.contains('c')
        {
            return seg.get(i + 1).map(String::as_str);
        }
        if arg == "--command" {
            return seg.get(i + 1).map(String::as_str);
        }
        i += 1;
    }
    None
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
    }
}
