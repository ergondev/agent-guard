//! POSIX shell lexer, splitter, and quoter.

use std::fmt;

/// Error returned when shell lexing encounters an unterminated quote or trailing escape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShlexError;

impl fmt::Display for ShlexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unterminated quote or trailing escape")
    }
}

impl std::error::Error for ShlexError {}

const WS: &str = " \t\r\n";
const PUNCT: &str = "();<>|&";

#[derive(PartialEq, Clone, Copy)]
enum St {
    Start,
    Word,
    Punct,
    Quote(char),
    Escape,
    End,
}

/// Tokenise `text` in POSIX mode with optional punctuation characters.
/// Returns `Err(ShlexError)` on unterminated quotes or trailing escapes.
fn lex(text: &str, punct: &str, ws: &str) -> Result<Vec<String>, ShlexError> {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0usize;
    let mut pushback: Vec<char> = Vec::new();
    let mut out = Vec::new();
    let mut state = St::Start;
    loop {
        let mut token = String::new();
        let mut quoted = false;
        let mut escapedstate = St::Start;
        let mut escaped_from = ' ';
        loop {
            let nextchar: Option<char> = if !punct.is_empty() && !pushback.is_empty() {
                pushback.pop()
            } else if pos < chars.len() {
                pos += 1;
                Some(chars[pos - 1])
            } else {
                None
            };
            match state {
                St::End => {
                    break;
                }
                St::Start => {
                    let Some(c) = nextchar else {
                        state = St::End;
                        break;
                    };
                    if ws.contains(c) {
                        if !token.is_empty() || quoted {
                            break;
                        }
                        continue;
                    } else if c == '\\' {
                        escapedstate = St::Word;
                        escaped_from = 'a';
                        state = St::Escape;
                    } else if punct.contains(c) {
                        token = c.to_string();
                        state = St::Punct;
                    } else if c == '\'' || c == '"' {
                        state = St::Quote(c);
                    } else {
                        token = c.to_string();
                        state = St::Word;
                    }
                }
                St::Quote(q) => {
                    quoted = true;
                    let Some(c) = nextchar else {
                        return Err(ShlexError);
                    };
                    if c == q {
                        state = St::Word;
                    } else if c == '\\' && q == '"' {
                        escapedstate = St::Quote(q);
                        escaped_from = q;
                        state = St::Escape;
                    } else {
                        token.push(c);
                    }
                }
                St::Escape => {
                    let Some(c) = nextchar else {
                        return Err(ShlexError);
                    };
                    if (escaped_from == '"' || escaped_from == '\'')
                        && c != '\\'
                        && c != escaped_from
                    {
                        token.push('\\');
                    }
                    token.push(c);
                    state = escapedstate;
                }
                St::Word | St::Punct => {
                    let Some(c) = nextchar else {
                        state = St::End;
                        break;
                    };
                    if ws.contains(c) {
                        state = St::Start;
                        if !token.is_empty() || quoted {
                            break;
                        }
                        continue;
                    } else if state == St::Punct {
                        if punct.contains(c) {
                            token.push(c);
                        } else {
                            pushback.push(c);
                            state = St::Start;
                            break;
                        }
                    } else if c == '\'' || c == '"' {
                        state = St::Quote(c);
                    } else if c == '\\' {
                        escapedstate = St::Word;
                        escaped_from = 'a';
                        state = St::Escape;
                    } else if !punct.contains(c) {
                        token.push(c);
                    } else {
                        pushback.push(c);
                        state = St::Start;
                        if !token.is_empty() || quoted {
                            break;
                        }
                        continue;
                    }
                }
            }
        }
        if token.is_empty() && !quoted {
            return Ok(out);
        }
        out.push(token);
        if state == St::End {
            return Ok(out);
        }
    }
}

/// Split a shell command string into words using POSIX quoting rules.
pub fn split(s: &str) -> Result<Vec<String>, ShlexError> {
    lex(s, "", WS)
}

/// Tokenise a shell command string, separating shell punctuation operators (`();<>|&`).
pub fn tokens(s: &str) -> Result<Vec<String>, ShlexError> {
    lex(s, PUNCT, WS)
}

/// Tokenise a shell command string with custom punctuation and whitespace sets.
pub fn tokens_with(s: &str, punct: &str, ws: &str) -> Result<Vec<String>, ShlexError> {
    lex(s, punct, ws)
}

/// Return a shell-escaped version of `s`.
pub fn quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    let safe = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c));
    if safe {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// Quote and join command arguments into a shell command string.
pub fn join(parts: &[String]) -> String {
    parts.iter().map(|p| quote(p)).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn test_split_basic_and_quotes() {
        assert_eq!(
            split("echo 'hello world' \"foo\\nbar\""),
            Ok(vec_s(&["echo", "hello world", "foo\\nbar"]))
        );
        assert_eq!(split(r#"echo "a\"b\\c""#), Ok(vec_s(&["echo", r#"a"b\c"#])));
        assert_eq!(split("a\\ b c"), Ok(vec_s(&["a b", "c"])));
        assert_eq!(split("'' \"\""), Ok(vec_s(&["", ""])));
        assert_eq!(split("   "), Ok(Vec::<String>::new()));
    }

    #[test]
    fn test_split_errors() {
        assert_eq!(split("echo 'unterminated"), Err(ShlexError));
        assert_eq!(split("echo \"unterminated"), Err(ShlexError));
        assert_eq!(split("echo trailing\\"), Err(ShlexError));
    }

    #[test]
    fn test_tokens_punctuation() {
        assert_eq!(
            tokens("echo hi&&ls -la|wc -l;true"),
            Ok(vec_s(&[
                "echo", "hi", "&&", "ls", "-la", "|", "wc", "-l", ";", "true"
            ]))
        );
        assert_eq!(
            tokens("echo 'a&&b' && echo ok"),
            Ok(vec_s(&["echo", "a&&b", "&&", "echo", "ok"]))
        );
    }

    #[test]
    fn test_quote_and_join() {
        assert_eq!(quote(""), "''");
        assert_eq!(quote("simple/path_1.txt"), "simple/path_1.txt");
        assert_eq!(quote("hello world"), "'hello world'");
        assert_eq!(quote("it's"), "'it'\"'\"'s'");
        let joined = join(&[
            "git".into(),
            "commit".into(),
            "-m".into(),
            "fix: it's ok".into(),
        ]);
        assert_eq!(
            split(&joined),
            Ok(vec_s(&["git", "commit", "-m", "fix: it's ok"]))
        );
    }
}
