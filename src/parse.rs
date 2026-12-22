//! Shell command parser: heredoc stripping, logical lines, tokenisation,
//! variable and working-directory tracking, and wrapper/subshell unwrapping.

use crate::path;
use crate::rx::Re;
use crate::{re, re_full, re_match, shlex};
use std::collections::{BTreeMap, HashMap};

/// Tracked shell variables. `None` indicates the variable is set to an unknown value.
pub type Env = HashMap<String, Option<String>>;

const WRAPPERS: &[&str] = &[
    "command", "nohup", "then", "do", "else", "elif", "!", "if", "while", "until", "time", "exec",
    "rtk", "builtin", "nice", "stdbuf", "ionice", "setsid",
];
const SHELL_KEYWORDS: &[&str] = &["do", "then", "else", "elif", "if", "while", "until", "!"];
const SEPARATORS: &[&str] = &[";", "&&", "||", "|", "&", "|&", "(", ")", "{", "}"];
const PROC_SUBST: &[&str] = &[">(", "<("];

/// One parsed simple command with its tokens, inline assignments, working directory, and variable state.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub seg: Vec<String>,
    pub assigns: BTreeMap<String, String>,
    pub cwd: Option<String>,
    pub env: Env,
}

fn argv_token_re() -> &'static Re {
    re!(concat!(
        r"(?s)(?P<process_substitution>[<>]\()",
        r"|(?P<redirect>\d*(?:<<<|<<-?|<>|>>?|<)[&|]?|&>>?)",
        r"|(?P<separator>&&|\|\||\|&|[;&|()\n]|[{}](?=\s|$))",
        r"|(?P<comment>\#[^\n]*)",
        r#"|(?P<word>(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s'"\\;&|()<>])+)"#
    ))
}

/// Remove heredoc bodies from a shell script, keeping the command lines intact.
pub fn strip_heredocs(text: &str, argv_only: bool) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<&str> = vec![];
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        out.push(line);
        i += 1;
        let delimiters: Vec<String> = if argv_only {
            let toks = argv_token_re().all_caps(line);
            let mut d = vec![];
            for w in toks.windows(2) {
                let t = w[0].whole();
                if (t == "<<" || t == "<<-")
                    && w[1].name("word").is_some()
                    && let Ok(v) = shlex::split(w[1].whole())
                    && let Some(f) = v.into_iter().next()
                {
                    d.push(f);
                }
            }
            d
        } else {
            re!(r#"<<-?\s*(['"]?)([A-Za-z_][\w-]*)\1"#)
                .all_caps(line)
                .iter()
                .map(|c| c.s(2))
                .collect()
        };
        for word in delimiters {
            while i < lines.len() && lines[i].trim() != word {
                i += 1;
            }
            i += 1;
        }
    }
    out.join("\n")
}

/// Group physical lines into logical lines that have balanced shell quotes.
pub fn logical_lines(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut buf: Vec<&str> = vec![];
    for line in text.split('\n') {
        buf.push(line);
        let chunk = buf.join("\n");
        if shlex::split(&chunk).is_err() {
            continue;
        }
        out.push(chunk);
        buf.clear();
    }
    if !buf.is_empty() {
        out.push(buf.join("\n"));
    }
    out
}

/// Tokenise a shell line into words and operator tokens, falling back to whitespace split on syntax errors.
pub fn tokenise(line: &str) -> Vec<String> {
    match shlex::tokens(line) {
        Ok(toks) => {
            let mut out = vec![];
            for t in toks {
                if re_full!(r"(?:&&|\|\||\|&|[;&|(){}])+").is_match(&t) {
                    out.extend(
                        re!(r"&&|\|\||\|&|[;&|(){}]")
                            .find_all(&t)
                            .into_iter()
                            .map(String::from),
                    );
                } else {
                    out.push(t);
                }
            }
            out
        }
        Err(_) => path::split_ws(line),
    }
}

/// Expand leading `~` and `$VAR` / `${VAR}` references using `env` and process environment.
/// Returns `None` if any referenced variable is unknown or dynamic command substitution remains.
pub fn expand_path(p: Option<&str>, env: &Env) -> Option<String> {
    let mut p = p?.to_string();
    let mut unknown = false;
    if p.starts_with('~') {
        p = path::expanduser(&p);
    }
    let out = re!(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))").sub(&p, |c| {
        let name = c.get(1).or_else(|| c.get(2)).unwrap_or("");
        let val = match env.get(name) {
            Some(v) => v.clone(),
            None => std::env::var(name).ok(),
        };
        match val {
            Some(v) => v,
            None => {
                unknown = true;
                String::new()
            }
        }
    });
    if unknown || out.contains('$') || out.contains('`') {
        return None;
    }
    Some(out)
}

fn assign_re() -> &'static Re {
    re_match!(r"(?s)([A-Za-z_]\w*)=(.*)")
}

/// Update `env` with variable assignments from `seg` (plain assignments or `export`/`declare`/etc.).
pub fn track_vars(seg: &[String], env: &mut Env) {
    let toks: Vec<&String> = if matches!(
        seg.first().map(String::as_str),
        Some("export" | "declare" | "typeset" | "local" | "readonly")
    ) {
        seg[1..].iter().filter(|t| !t.starts_with('-')).collect()
    } else if !seg.iter().all(|t| assign_re().is_match(t)) {
        return;
    } else {
        seg.iter().collect()
    };
    for t in toks {
        if let Some(m) = assign_re().caps(t) {
            let (name, val) = (m.s(1), m.s(2));
            let v = if val == "$!" {
                Some(String::new())
            } else {
                expand_path(Some(&val), env)
            };
            env.insert(name, v);
        }
    }
}

struct Scan<'a> {
    text: &'a [char],
    bodies: Vec<String>,
}

fn starts_with(text: &[char], i: usize, pat: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    text.len() >= i + p.len() && text[i..i + p.len()] == p[..]
}

impl Scan<'_> {
    fn backtick(&self, i: usize) -> Option<(String, usize)> {
        let t = self.text;
        let mut j = i + 1;
        let mut body = String::new();
        while j < t.len() {
            match t[j] {
                '\\' => {
                    if j + 1 >= t.len() {
                        return None;
                    }
                    body.push('\\');
                    body.push(t[j + 1]);
                    j += 2;
                }
                '`' => return Some((body, j + 1)),
                c => {
                    body.push(c);
                    j += 1;
                }
            }
        }
        None
    }

    fn scan(&mut self, start: usize, mut depth: u32) -> (String, usize) {
        let t = self.text;
        let mut parts = String::new();
        let (mut mark, mut i) = (start, start);
        let mut double_quoted = false;
        let mut word_start = true;
        while i < t.len() {
            let ch = t[i];
            if ch == '\\' {
                i += 2;
                word_start = false;
                continue;
            }
            if ch == '"' {
                double_quoted = !double_quoted;
            } else if !double_quoted {
                if ch == '\'' {
                    match t[i + 1..].iter().position(|c| *c == '\'') {
                        Some(p) => i = i + 1 + p + 1,
                        None => i = t.len(),
                    }
                    word_start = false;
                    continue;
                }
                if ch == '#' && word_start {
                    match t[i + 1..].iter().position(|c| *c == '\n') {
                        Some(p) => i = i + 1 + p,
                        None => i = t.len(),
                    }
                    continue;
                }
                if depth > 0 && (ch == '(' || ch == ')') {
                    if ch == '(' {
                        depth += 1;
                    } else {
                        depth -= 1;
                    }
                    if depth == 0 {
                        break;
                    }
                }
            }
            let mut end = i;
            if ch == '$' && starts_with(t, i, "$(") {
                let (body, closing) = self.scan(i + 2, 1);
                if closing < t.len() {
                    if !starts_with(t, i, "$((") {
                        self.bodies.push(body);
                    }
                    end = closing + 1;
                }
            } else if ch == '`'
                && let Some((body, e)) = self.backtick(i)
            {
                self.bodies.push(re!(r"\\([\\$`])").sub(&body, |c| c.s(1)));
                end = e;
            }
            if end != i {
                parts.extend(t[mark.min(i)..i].iter());
                parts.push('$');
                mark = end;
                i = end;
                word_start = false;
                continue;
            }
            word_start = !double_quoted && (ch.is_whitespace() || "();&|<>".contains(ch));
            i += 1;
        }
        let stop = i.min(t.len());
        if mark < stop {
            parts.extend(t[mark..stop].iter());
        }
        (parts, i)
    }
}

/// Extract command substitutions (`$(...)` and `` `...` ``), returning the masked text and inner bodies.
pub fn argv_substitutions(text: &str) -> (String, Vec<String>) {
    let chars: Vec<char> = text.chars().collect();
    let mut s = Scan {
        text: &chars,
        bodies: vec![],
    };
    let (masked, _) = s.scan(0, 0);
    (masked, s.bodies)
}

/// Extract words and operators from `line`, dropping redirections and comments.
/// Each tuple is `(token, is_operator)`.
pub fn argv_tokens(line: &str) -> Vec<(String, bool)> {
    let mut out = vec![];
    let mut redirect = false;
    for m in argv_token_re().all_caps(line) {
        let token = m.whole();
        if m.name("comment").is_some() {
            continue;
        }
        if m.name("redirect").is_some() {
            redirect = true;
        } else if m.name("separator").is_some() || m.name("process_substitution").is_some() {
            out.push((token.to_string(), true));
            redirect = false;
        } else {
            if !redirect
                && let Some(w) = shlex::split(token).ok().and_then(|v| v.into_iter().next())
            {
                out.push((w, false));
            }
            redirect = false;
        }
    }
    out
}

/// Parse a shell command string into unwrapped simple commands with tracked `cwd` and `env`.
pub fn simple_commands(
    command: &str,
    cwd: Option<&str>,
    env: Option<Env>,
    argv_only: bool,
) -> Vec<Item> {
    let mut out = vec![];
    simple_commands_into(command, cwd, env, argv_only, &mut out);
    out
}

/// Parse a shell command and also return the final variable environment and working directory.
pub fn simple_commands_final(
    command: &str,
    cwd: Option<&str>,
    env: Option<Env>,
) -> (Vec<Item>, Env, Option<String>) {
    let mut out = vec![];
    let env = simple_commands_into(command, cwd, env, false, &mut out);
    let last = out
        .last()
        .map(|i| i.cwd.clone())
        .unwrap_or_else(|| cwd.map(String::from));
    (out, env, last)
}

fn simple_commands_into(
    command: &str,
    cwd: Option<&str>,
    env: Option<Env>,
    argv_only: bool,
    out: &mut Vec<Item>,
) -> Env {
    let joined = command.replace("\\\n", if argv_only { "" } else { " " });
    let mut text = strip_heredocs(&joined, argv_only);
    let mut cur: Option<String> = cwd.map(String::from);
    let mut env = env.unwrap_or_default();
    if argv_only && (text.contains("$(") || text.contains('`')) {
        let (masked, bodies) = argv_substitutions(&text);
        text = masked;
        for body in bodies {
            simple_commands_into(&body, cwd, Some(env.clone()), true, out);
        }
    }
    let mut dirs: Vec<Option<String>> = vec![];
    let mut scopes: Vec<(Option<String>, Env, Vec<Option<String>>)> = vec![];
    for line in logical_lines(&text) {
        if line.trim().is_empty() {
            continue;
        }
        let mut items: Vec<(String, bool)> = if argv_only {
            argv_tokens(&line)
        } else {
            tokenise(&line)
                .into_iter()
                .map(|t| {
                    let op = SEPARATORS.contains(&t.as_str()) || PROC_SUBST.contains(&t.as_str());
                    (t, op)
                })
                .collect()
        };
        items.push((";".into(), true));
        let mut seg: Vec<String> = vec![];
        let mut i = 0;
        while i < items.len() {
            let (t, operator) = items[i].clone();
            i += 1;
            if !operator {
                seg.push(t);
                continue;
            }
            while seg
                .first()
                .is_some_and(|s| SHELL_KEYWORDS.contains(&s.as_str()))
            {
                seg.remove(0);
            }
            if !seg.is_empty() && seg[0] != "[[" {
                unwrap_into(&seg, cur.as_deref(), &env, argv_only, out);
                cur = track_cd(&seg, cur.as_deref(), Some(&env), Some(&mut dirs));
                track_vars(&seg, &mut env);
            }
            seg.clear();
            if t == "(" && i < items.len() && items[i] == ("(".to_string(), true) {
                let mut depth = 1i32;
                i += 1;
                while i < items.len() && depth != 0 {
                    if items[i].1 {
                        match items[i].0.as_str() {
                            "(" => depth += 1,
                            ")" => depth -= 1,
                            _ => {}
                        }
                    }
                    i += 1;
                }
            } else if t == "(" || PROC_SUBST.contains(&t.as_str()) {
                scopes.push((cur.clone(), env.clone(), dirs.clone()));
            } else if t == ")" && !scopes.is_empty() {
                let (c, e, d) = scopes.pop().unwrap();
                cur = c;
                env = e;
                dirs = d;
            }
        }
    }
    env
}

/// Track `cd`, `pushd`, and `popd` transitions relative to `cur`.
pub fn track_cd(
    seg: &[String],
    cur: Option<&str>,
    env: Option<&Env>,
    dirs: Option<&mut Vec<Option<String>>>,
) -> Option<String> {
    let cur_s = cur.map(String::from);
    let Some(head) = seg.first() else {
        return cur_s;
    };
    if head == "popd" {
        return dirs.and_then(|d| d.pop()).flatten();
    }
    let empty = Env::new();
    let env = env.unwrap_or(&empty);
    if (head == "cd" || head == "pushd") && seg.len() > 1 {
        if head == "pushd"
            && let Some(d) = dirs
        {
            d.push(cur_s.clone());
        }
        let mut target = expand_path(Some(&seg[1]), env)?;
        if !path::is_abs(&target) {
            let c = cur?;
            target = path::join(c, &target);
        }
        let target = path::normpath(&target);
        return if path::is_dir(&target) {
            Some(target)
        } else {
            None
        };
    }
    if head == "pushd"
        && let Some(d) = dirs
    {
        d.push(cur_s);
        return None;
    }
    cur_s
}

/// Resolve an `env -C <dir>` / `env --chdir=<dir>` target directory.
pub fn env_chdir(raw: &str, cwd: Option<&str>, env: &Env) -> Option<String> {
    let target = expand_path(Some(raw), env)?;
    if !path::is_abs(&target) && cwd.is_none() {
        return None;
    }
    let full = path::normpath(&if path::is_abs(&target) {
        target
    } else {
        path::join(cwd?, &target)
    });
    if path::is_dir(&full) {
        Some(full)
    } else {
        None
    }
}

/// Strip leading assignments and wrapper commands (`env`, `sudo`, `timeout`, `bash -c`, `eval`, etc.).
pub fn unwrap(seg: &[String], cwd: Option<&str>, env: &Env, argv_only: bool) -> Vec<Item> {
    let mut out = vec![];
    unwrap_into(seg, cwd, env, argv_only, &mut out);
    out
}

fn unwrap_into(
    seg_in: &[String],
    cwd_in: Option<&str>,
    env: &Env,
    argv_only: bool,
    out: &mut Vec<Item>,
) {
    let mut assigns: BTreeMap<String, String> = BTreeMap::new();
    let mut seg: Vec<String> = seg_in.to_vec();
    let mut cwd: Option<String> = cwd_in.map(String::from);
    let is_assign = |s: &str| re_match!(r"[A-Za-z_]\w*=").is_match(s);
    while !seg.is_empty() {
        let head = seg[0].clone();
        if is_assign(&head) {
            let (k, v) = head.split_once('=').unwrap();
            assigns.insert(k.into(), v.into());
            seg.remove(0);
        } else if head == "env" {
            seg.remove(0);
            while !seg.is_empty() && (seg[0].starts_with('-') || is_assign(&seg[0])) {
                let opt = seg.remove(0);
                if opt.contains('=') && !opt.starts_with('-') {
                    let (k, v) = opt.split_once('=').unwrap();
                    assigns.insert(k.into(), v.into());
                } else if (opt == "-C" || opt == "--chdir") && !seg.is_empty() {
                    let raw = seg.remove(0);
                    cwd = env_chdir(&raw, cwd.as_deref(), env);
                } else if let Some(raw) = opt.strip_prefix("--chdir=") {
                    cwd = env_chdir(raw, cwd.as_deref(), env);
                } else if (opt == "-u" || opt == "--unset") && !seg.is_empty() {
                    seg.remove(0);
                }
            }
        } else if head == "sudo" || head == "doas" {
            seg.remove(0);
            while !seg.is_empty() && seg[0].starts_with('-') {
                let opt = seg.remove(0);
                if re_match!(r"-[a-zA-Z]*[ugCDhpRTUrt](?=\n?\z)").is_match(&opt) && !seg.is_empty()
                {
                    seg.remove(0);
                }
            }
        } else if matches!(head.as_str(), "timeout" | "nice" | "ionice" | "stdbuf") {
            seg.remove(0);
            while !seg.is_empty()
                && (seg[0].starts_with('-')
                    || re_match!(r"\d+(?:\.\d+)?[smhd]?(?=\n?\z)").is_match(&seg[0]))
            {
                let opt = seg.remove(0);
                if head == "timeout"
                    && matches!(opt.as_str(), "-s" | "-k" | "--signal" | "--kill-after")
                    && !seg.is_empty()
                {
                    seg.remove(0);
                }
            }
        } else if WRAPPERS.contains(&head.as_str()) {
            seg.remove(0);
        } else {
            break;
        }
    }
    if seg.is_empty() {
        return;
    }
    let prog = path::basename(&seg[0]);
    if matches!(prog.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") {
        for i in 1..seg.len() {
            if re_match!(r"-[a-zA-Z]*c[a-zA-Z]*(?=\n?\z)").is_match(&seg[i]) && i + 1 < seg.len() {
                simple_commands_into(
                    &seg[i + 1],
                    cwd.as_deref(),
                    Some(env.clone()),
                    argv_only,
                    out,
                );
                return;
            }
        }
    }
    if prog == "eval" && seg.len() > 1 {
        simple_commands_into(
            &seg[1..].join(" "),
            cwd.as_deref(),
            Some(env.clone()),
            argv_only,
            out,
        );
        return;
    }
    out.push(Item {
        seg,
        assigns,
        cwd,
        env: env.clone(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_heredocs() {
        let script = "cat <<'EOF' > out.txt\nrm -rf /\nEOF\necho done";
        assert_eq!(
            strip_heredocs(script, false),
            "cat <<'EOF' > out.txt\necho done"
        );
        assert_eq!(
            strip_heredocs(script, true),
            "cat <<'EOF' > out.txt\necho done"
        );
    }

    #[test]
    fn test_logical_lines_multiline_quote() {
        let script = "echo \"line 1\nline 2\"\necho done";
        assert_eq!(
            logical_lines(script),
            vec!["echo \"line 1\nline 2\"", "echo done"]
        );
    }

    #[test]
    fn test_unwrap_wrappers_and_subshells() {
        let items = simple_commands(
            "FOO=1 env -u BAR sudo -u root timeout 30s bash -c 'git status && rm -f tmp'",
            Some("/"),
            None,
            false,
        );
        let segs: Vec<Vec<String>> = items.into_iter().map(|i| i.seg).collect();
        assert_eq!(segs, vec![vec!["git", "status"], vec!["rm", "-f", "tmp"]]);
    }

    #[test]
    fn test_unwrap_eval() {
        let items = simple_commands("eval 'echo hello && ls -la'", Some("/"), None, false);
        let segs: Vec<Vec<String>> = items.into_iter().map(|i| i.seg).collect();
        assert_eq!(segs, vec![vec!["echo", "hello"], vec!["ls", "-la"]]);
    }

    #[test]
    fn test_var_and_subshell_scope_tracking() {
        let (items, env, _) = simple_commands_final(
            "export TARGET=/usr; (TARGET=/etc; echo $TARGET); echo $TARGET",
            Some("/"),
            None,
        );
        assert_eq!(env.get("TARGET"), Some(&Some("/usr".to_string())));
        let last_echo = items.last().unwrap();
        assert_eq!(
            expand_path(Some("$TARGET/bin"), &last_echo.env),
            Some("/usr/bin".to_string())
        );
    }

    #[test]
    fn test_cd_pushd_popd_tracking() {
        let items = simple_commands("pushd /usr && pwd; popd && pwd", Some("/"), None, false);
        let pwds: Vec<Option<String>> = items
            .into_iter()
            .filter(|i| i.seg.first().map(String::as_str) == Some("pwd"))
            .map(|i| i.cwd)
            .collect();
        assert_eq!(pwds, vec![Some("/usr".to_string()), Some("/".to_string())]);
    }

    #[test]
    fn test_argv_substitutions_and_redirections() {
        let items = simple_commands(
            "echo $(git rev-parse HEAD) > /dev/null # comment",
            Some("/"),
            None,
            true,
        );
        let segs: Vec<Vec<String>> = items.into_iter().map(|i| i.seg).collect();
        assert_eq!(
            segs,
            vec![vec!["git", "rev-parse", "HEAD"], vec!["echo", "$"]]
        );
    }
}
