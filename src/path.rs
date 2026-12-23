//! Pure-Rust path normalisation, expansion, canonicalisation, and glob matching utilities.

use glob::{MatchOptions, Pattern, PatternError};
use std::path::{Path, PathBuf};

/// Return the current user's home directory from environment variables.
pub fn home() -> String {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default()
}

/// Look up a user's home directory from `/etc/passwd` on Unix without `unsafe`.
fn lookup_user_home(username: &str) -> Option<String> {
    if username.is_empty() || username.contains(':') || username.contains('\n') {
        return None;
    }
    let content = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let user = fields.next()?;
        if user == username {
            // fields: user:passwd:uid:gid:gecos:home:shell
            return fields.nth(4).map(String::from);
        }
    }
    None
}

/// Expand leading `~` and `~user` prefixes.
pub fn expanduser(p: &str) -> String {
    if !p.starts_with('~') {
        return p.to_string();
    }
    let i = p[1..].find('/').map(|x| x + 1).unwrap_or(p.len());
    let home_dir = if i == 1 {
        let h = home();
        if h.is_empty() {
            return p.to_string();
        }
        h
    } else {
        match lookup_user_home(&p[1..i]) {
            Some(h) if !h.is_empty() => h,
            _ => return p.to_string(),
        }
    };
    let out = format!("{}{}", home_dir.trim_end_matches('/'), &p[i..]);
    if out.is_empty() { "/".into() } else { out }
}

/// Return `true` if `p` is an absolute POSIX path.
pub fn is_abs(p: &str) -> bool {
    p.starts_with('/')
}

/// Join two POSIX path segments. If `b` is absolute, returns `b`.
pub fn join(a: &str, b: &str) -> String {
    if b.starts_with('/') {
        return b.to_string();
    }
    if a.is_empty() || a.ends_with('/') {
        return format!("{a}{b}");
    }
    format!("{a}/{b}")
}

/// Lexically normalise a POSIX path by collapsing all repeated slashes (including leading `//`)
/// and resolving `.` and `..` segments.
pub fn normpath(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let is_absolute = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c != ".." || (!is_absolute && out.is_empty()) || out.last().is_some_and(|l| *l == "..") {
            out.push(c);
        } else if !out.is_empty() {
            out.pop();
        }
    }
    let s = out.join("/");
    if is_absolute {
        format!("/{s}")
    } else if s.is_empty() {
        ".".into()
    } else {
        s
    }
}

/// Return the current working directory, falling back to `"/"`.
pub fn getcwd() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".into())
}

/// Return a normalised absolute path for `p`, resolving relative paths against `getcwd()`.
pub fn abspath(p: &str) -> String {
    let full = if is_abs(p) {
        p.to_string()
    } else {
        join(&getcwd(), p)
    };
    normpath(&full)
}

/// Return the final path component of `p`.
pub fn basename(p: &str) -> String {
    match p.rfind('/') {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

/// Return the directory portion of `p`.
pub fn dirname(p: &str) -> String {
    match p.rfind('/') {
        None => String::new(),
        Some(i) => {
            let head = &p[..i + 1];
            if head.chars().all(|c| c == '/') {
                "/".to_string()
            } else {
                head.trim_end_matches('/').to_string()
            }
        }
    }
}

/// Return `true` if `p` exists on disk and is a directory.
pub fn is_dir(p: &str) -> bool {
    Path::new(p).is_dir()
}

/// Return `true` if `p` exists on disk and is a regular file.
pub fn is_file(p: &str) -> bool {
    Path::new(p).is_file()
}

/// Return `true` if `p` exists on disk.
pub fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

/// Return `true` if `p` is a symbolic link.
pub fn is_symlink(p: &str) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Non-strict canonicalisation: resolves symlinks as far as they exist on disk (up to 40 hops),
/// and lexically normalises remaining non-existent components.
pub fn realpath(p: &str) -> String {
    let expanded = expanduser(p);
    let start = if is_abs(&expanded) {
        expanded
    } else {
        join(&getcwd(), &expanded)
    };
    let mut resolved = PathBuf::from("/");
    let mut pending: Vec<String> = start
        .split('/')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .rev()
        .collect();
    let mut hops = 0;
    while let Some(part) = pending.pop() {
        if part == "." {
            continue;
        }
        if part == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&part);
        match std::fs::read_link(&next) {
            Ok(target) => {
                hops += 1;
                if hops > 40 {
                    resolved = next;
                    continue;
                }
                let t = target.to_string_lossy().into_owned();
                if t.starts_with('/') {
                    resolved = PathBuf::from("/");
                }
                for s in t.split('/').filter(|s| !s.is_empty()).rev() {
                    pending.push(s.to_string());
                }
            }
            Err(_) => resolved = next,
        }
    }
    normpath(&resolved.to_string_lossy())
}

/// Normalise `path` and `pattern` (expanding `~`) and match `path` against the glob `pattern`
/// with `require_literal_separator: true`.
///
/// Returns `Err(PatternError)` if `pattern` is not a valid glob expression.
pub fn matches_glob(path: &str, pattern: &str) -> Result<bool, PatternError> {
    let norm_p = normpath(&expanduser(path));
    let norm_pat = normpath(&expanduser(pattern));
    let pat = Pattern::new(&norm_pat)?;
    let opts = MatchOptions {
        require_literal_separator: true,
        ..MatchOptions::default()
    };
    Ok(pat.matches_with(&norm_p, opts))
}

/// Canonicalise `p` if it exists, or canonicalise its longest existing ancestor
/// and resolve any symlinks (including dangling symlinks) before lexically
/// normalising remaining non-existent components.
pub fn canonicalise_with_existing_ancestor(p: &str) -> String {
    let expanded = expanduser(p);
    if !is_abs(&expanded) && !exists(&expanded) && !is_symlink(&expanded) {
        return normpath(&expanded);
    }
    if let Ok(canon) = std::fs::canonicalize(&expanded) {
        return normpath(&canon.to_string_lossy());
    }
    realpath(&expanded)
}

/// Resolve a path for containment checks: canonicalise with `realpath` when absolute or
/// existing on disk, falling back to lexical normalisation for relative non-existent paths.
fn resolve_for_check(p: &str) -> String {
    canonicalise_with_existing_ancestor(p)
}

/// Return `true` if `path` is equal to `root` or strictly inside `root`.
///
/// Uses canonicalised `realpath` for existing / symlinked / absolute paths so symlinks
/// escaping `root` cannot bypass containment checks, falling back to lexical normalisation
/// for non-existent paths.
pub fn is_under(path: &str, root: &str) -> bool {
    let p = resolve_for_check(path);
    let r = resolve_for_check(root);
    if r == "/" {
        return p.starts_with('/');
    }
    p == r || p.starts_with(&format!("{r}/"))
}

/// Split a string on Unicode whitespace.
pub fn split_ws(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normpath_collapses_repeated_slashes() {
        assert_eq!(normpath(""), ".");
        assert_eq!(normpath("/"), "/");
        assert_eq!(normpath("//"), "/");
        assert_eq!(normpath("//etc/passwd"), "/etc/passwd");
        assert_eq!(normpath("///a//b/./c/.."), "/a/b");
        assert_eq!(normpath("/../../a"), "/a");
        assert_eq!(normpath("a/b/../../c"), "c");
        assert_eq!(normpath("../a/../b"), "../b");
    }

    #[test]
    fn test_join_basename_dirname() {
        assert_eq!(join("/a/b", "c"), "/a/b/c");
        assert_eq!(join("/a/b/", "c"), "/a/b/c");
        assert_eq!(join("/a/b", "/c"), "/c");
        assert_eq!(join("", "c"), "c");
        assert_eq!(basename("/a/b/c.rs"), "c.rs");
        assert_eq!(basename("/a/b/"), "");
        assert_eq!(basename("file.txt"), "file.txt");
        assert_eq!(dirname("/a/b/c.rs"), "/a/b");
        assert_eq!(dirname("/a"), "/");
        assert_eq!(dirname("//a"), "/");
        assert_eq!(dirname("file.txt"), "");
    }

    #[test]
    fn test_expanduser() {
        assert_eq!(expanduser("/abs/path"), "/abs/path");
        let h = home();
        if !h.is_empty() {
            let trimmed = h.trim_end_matches('/');
            assert_eq!(
                expanduser("~"),
                if trimmed.is_empty() { "/" } else { trimmed }
            );
            assert_eq!(expanduser("~/project"), format!("{trimmed}/project"));
        }
        assert_eq!(
            expanduser("~nonexistent_user_xyz_999/a"),
            "~nonexistent_user_xyz_999/a"
        );
    }

    #[test]
    fn test_matches_glob_literal_separator_and_errors() {
        assert!(matches_glob("/workspace/app/src/main.rs", "/workspace/app/**/*.rs").unwrap());
        assert!(
            matches_glob("/workspace/app/a/../src/main.rs", "/workspace/app/src/*.rs").unwrap()
        );
        // Single `*` must NOT cross directory separators.
        assert!(
            !matches_glob("/workspace/app/src/sub/main.rs", "/workspace/app/src/*.rs").unwrap()
        );
        assert!(matches_glob("//etc/passwd", "/etc/passwd").unwrap());
        // Invalid glob returns Err instead of silently returning false.
        assert!(matches_glob("/workspace/app/file", "[invalid").is_err());
    }

    #[test]
    fn test_is_under_lexical_and_canonical() {
        assert!(is_under("/workspace/app/src/main.rs", "/workspace/app"));
        assert!(is_under("//workspace//app/src", "/workspace/app"));
        assert!(is_under("/workspace/app", "/workspace/app"));
        assert!(!is_under("/workspace/app-other", "/workspace/app"));
        assert!(is_under("/workspace/app", "/"));
    }

    #[cfg(unix)]
    #[test]
    fn test_is_under_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let base =
            std::env::temp_dir().join(format!("agent_guard_path_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("escape");
        symlink("/etc/passwd", &link).unwrap();

        assert!(!is_under(link.to_str().unwrap(), base.to_str().unwrap()));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_realpath_non_strict() {
        let resolved = realpath("/nonexistent_dir_abc/sub/../file.txt");
        assert_eq!(resolved, "/nonexistent_dir_abc/file.txt");
        assert_eq!(realpath("//etc//passwd"), "/etc/passwd");
    }
}
