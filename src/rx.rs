//! Thin regex wrapper over `fancy-regex` supporting lookaround and backreferences.

use fancy_regex::{Captures, Regex};

/// Compiled regular expression wrapper.
pub struct Re(pub Regex);

/// Match capture group wrapper.
pub struct Caps<'t>(pub Captures<'t>);

impl Re {
    /// Compile a regular expression pattern, panicking if invalid.
    pub fn new(pat: &str) -> Re {
        Re(Regex::new(pat).unwrap_or_else(|e| panic!("bad regex {pat}: {e}")))
    }

    /// Compile a regular expression anchored at the start of the input.
    pub fn new_match(pat: &str) -> Re {
        Re::new(&format!(r"\A(?:{pat})"))
    }

    /// Compile a regular expression anchored to match the full input.
    pub fn new_full(pat: &str) -> Re {
        Re::new(&format!(r"\A(?:{pat})\z"))
    }

    /// Return `true` if the pattern matches anywhere in `s`.
    pub fn is_match(&self, s: &str) -> bool {
        self.0.is_match(s).unwrap_or(false)
    }

    /// Find the first match byte range `(start, end)` in `s`.
    pub fn find(&self, s: &str) -> Option<(usize, usize)> {
        self.0.find(s).ok().flatten().map(|m| (m.start(), m.end()))
    }

    /// Return the first match's capture groups in `s`.
    pub fn caps<'t>(&self, s: &'t str) -> Option<Caps<'t>> {
        self.0.captures(s).ok().flatten().map(Caps)
    }

    /// Return all non-overlapping matches' capture groups in `s`.
    pub fn all_caps<'t>(&self, s: &'t str) -> Vec<Caps<'t>> {
        self.0
            .captures_iter(s)
            .filter_map(|c| c.ok())
            .map(Caps)
            .collect()
    }

    /// Return all non-overlapping matched slices in `s`.
    pub fn find_all<'t>(&self, s: &'t str) -> Vec<&'t str> {
        self.0
            .find_iter(s)
            .filter_map(|m| m.ok())
            .map(|m| m.as_str())
            .collect()
    }

    /// Split `s` on matches of this pattern.
    pub fn split<'t>(&self, s: &'t str) -> Vec<&'t str> {
        let mut out = vec![];
        let mut last = 0;
        for m in self.0.find_iter(s).filter_map(|m| m.ok()) {
            out.push(&s[last..m.start()]);
            last = m.end();
        }
        out.push(&s[last..]);
        out
    }

    /// Replace all non-overlapping matches using a closure.
    pub fn sub<F: FnMut(&Caps) -> String>(&self, s: &str, mut f: F) -> String {
        let mut out = String::new();
        let mut last = 0;
        for c in self.0.captures_iter(s).filter_map(|c| c.ok()) {
            let m = c.get(0).unwrap();
            out.push_str(&s[last..m.start()]);
            out.push_str(&f(&Caps(c)));
            last = m.end();
        }
        out.push_str(&s[last..]);
        out
    }
}

impl<'t> Caps<'t> {
    /// Return the matched slice for capture group `i`.
    pub fn get(&self, i: usize) -> Option<&'t str> {
        self.0.get(i).map(|m| m.as_str())
    }

    /// Return the matched string for capture group `i`, or an empty string.
    pub fn s(&self, i: usize) -> String {
        self.get(i).unwrap_or("").to_string()
    }

    /// Return the matched slice for a named capture group.
    pub fn name(&self, n: &str) -> Option<&'t str> {
        self.0.name(n).map(|m| m.as_str())
    }

    /// Return the start byte offset of capture group `i`, or `0`.
    pub fn start(&self, i: usize) -> usize {
        self.0.get(i).map(|m| m.start()).unwrap_or(0)
    }

    /// Return the end byte offset of capture group `i`, or `0`.
    pub fn end(&self, i: usize) -> usize {
        self.0.get(i).map(|m| m.end()).unwrap_or(0)
    }

    /// Return the entire match slice (group 0).
    pub fn whole(&self) -> &'t str {
        self.get(0).unwrap_or("")
    }
}

/// Compile and cache a lazily initialised [`Re`].
#[macro_export]
macro_rules! re {
    ($pat:expr) => {{
        static R: std::sync::LazyLock<$crate::rx::Re> =
            std::sync::LazyLock::new(|| $crate::rx::Re::new($pat));
        &*R
    }};
}

/// Compile and cache a start-anchored [`Re`].
#[macro_export]
macro_rules! re_match {
    ($pat:expr) => {{
        static R: std::sync::LazyLock<$crate::rx::Re> =
            std::sync::LazyLock::new(|| $crate::rx::Re::new_match($pat));
        &*R
    }};
}

/// Compile and cache a full-match [`Re`].
#[macro_export]
macro_rules! re_full {
    ($pat:expr) => {{
        static R: std::sync::LazyLock<$crate::rx::Re> =
            std::sync::LazyLock::new(|| $crate::rx::Re::new_full($pat));
        &*R
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_matching_and_anchors() {
        assert!(re!(r"\d+").is_match("abc123def"));
        assert!(!re_match!(r"\d+").is_match("abc123"));
        assert!(re_match!(r"\d+").is_match("123abc"));
        assert!(!re_full!(r"\d+").is_match("123abc"));
        assert!(re_full!(r"\d+").is_match("123"));
    }

    #[test]
    fn test_lookaround_and_backreference() {
        let r = Re::new(r#"(['"])(\w+)\1"#);
        let c = r.caps("say 'hello'").unwrap();
        assert_eq!(c.get(2), Some("hello"));
        assert!(r.caps("say 'hello\"").is_none());

        let neg = Re::new(r"foo(?!bar)");
        assert!(neg.is_match("foobaz"));
        assert!(!neg.is_match("foobar"));
    }

    #[test]
    fn test_find_split_and_sub() {
        let r = Re::new(r",\s*");
        assert_eq!(r.find("a, b, c"), Some((1, 3)));
        assert_eq!(r.find_all("a, b, c"), vec![", ", ", "]);
        assert_eq!(r.split("a, b, c"), vec!["a", "b", "c"]);

        let var = Re::new(r"\$(\w+)");
        let replaced = var.sub("hi $name from $place", |c| c.s(1).to_uppercase());
        assert_eq!(replaced, "hi NAME from PLACE");
    }

    #[test]
    fn test_named_captures_and_offsets() {
        let r = Re::new(r"(?P<key>[a-z]+)=(?P<val>\d+)");
        let c = r.caps("  count=42 ").unwrap();
        assert_eq!(c.whole(), "count=42");
        assert_eq!(c.name("key"), Some("count"));
        assert_eq!(c.name("val"), Some("42"));
        assert_eq!(c.start(1), 2);
        assert_eq!(c.end(1), 7);
    }
}
