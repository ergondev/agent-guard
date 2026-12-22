//! Pure-Rust path normalisation, expansion, and glob matching utilities.

use glob::Pattern;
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

/// Lexically normalise a POSIX path by collapsing redundant slashes and `.`/`..` segments.
pub fn normpath(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let initial = if p.starts_with('/') {
        if p.starts_with("//") && !p.starts_with("///") {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut out: Vec<&str> = vec![];
    for c in p.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c != ".." || (initial == 0 && out.is_empty()) || out.last().is_some_and(|l| *l == "..") {
            out.push(c);
        } else if !out.is_empty() {
            out.pop();
        }
    }
    let s = out.join("/");
    let r = format!("{}{}", "/".repeat(initial), s);
    if r.is_empty() { ".".into() } else { r }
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
                head.to_string()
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

/// Non-strict canonicalisation: resolves symlinks as far as they exist (up to 40 hops).
pub fn realpath(p: &str) -> String {
    let start = if is_abs(p) {
        p.to_string()
    } else {
        join(&getcwd(), p)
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
    resolved.to_string_lossy().into_owned()
}

/// Normalise `path` and `pattern` (expanding `~`) and match `path` against the glob `pattern`.
pub fn matches_glob(path: &str, pattern: &str) -> bool {
    let norm_p = normpath(&expanduser(path));
    let norm_pat = normpath(&expanduser(pattern));
    Pattern::new(&norm_pat)
        .map(|pat| pat.matches(&norm_p))
        .unwrap_or(false)
}

/// Return `true` if `path` is equal to `root` or strictly inside `root` after normalisation.
pub fn is_under(path: &str, root: &str) -> bool {
    let p = normpath(&expanduser(path));
    let r = normpath(&expanduser(root));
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
    fn test_normpath() {
        assert_eq!(normpath(""), ".");
        assert_eq!(normpath("/"), "/");
        assert_eq!(normpath("//"), "//");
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
    fn test_matches_glob_and_is_under() {
        assert!(matches_glob("/repo/src/main.rs", "/repo/**/*.rs"));
        assert!(matches_glob("/repo/a/../src/main.rs", "/repo/src/*.rs"));
        assert!(!matches_glob("/repo/src/main.py", "/repo/**/*.rs"));

        assert!(is_under("/a/b/c", "/a/b"));
        assert!(is_under("/a/b", "/a/b"));
        assert!(!is_under("/a/bc", "/a/b"));
        assert!(is_under("/a/b", "/"));
    }

    #[test]
    fn test_realpath_non_strict() {
        let resolved = realpath("/nonexistent_dir_abc/sub/../file.txt");
        assert_eq!(resolved, "/nonexistent_dir_abc/file.txt");
    }
}
