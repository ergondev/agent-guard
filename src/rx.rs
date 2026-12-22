//! Thin regex wrapper over `fancy-regex` supporting lookaround and backreferences.
//!
//! All iterator-based operations stop at the first [`fancy_regex::Error`] and propagate it
//! instead of filtering errors out, preventing infinite loops when `fancy-regex` returns an
//! error without advancing its internal cursor.

use fancy_regex::{Captures, Error, Regex};

/// Compiled regular expression wrapper.
#[derive(Debug)]
pub struct Re(pub Regex);

/// Match capture group wrapper.
pub struct Caps<'t>(pub Captures<'t>);

impl Re {
    /// Compile a regular expression pattern, returning an error if invalid.
    pub fn try_new(pat: &str) -> Result<Re, Box<Error>> {
        Regex::new(pat).map(Re).map_err(Box::new)
    }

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
    pub fn is_match(&self, s: &str) -> Result<bool, Box<Error>> {
        self.0.is_match(s).map_err(Box::new)
    }

    /// Find the first match byte range `(start, end)` in `s`.
    pub fn find(&self, s: &str) -> Result<Option<(usize, usize)>, Box<Error>> {
        Ok(self
            .0
            .find(s)
            .map_err(Box::new)?
            .map(|m| (m.start(), m.end())))
    }

    /// Return the first match's capture groups in `s`.
    pub fn caps<'t>(&self, s: &'t str) -> Result<Option<Caps<'t>>, Box<Error>> {
        Ok(self.0.captures(s).map_err(Box::new)?.map(Caps))
    }

    /// Return all non-overlapping matches' capture groups in `s`.
    /// Stops at the first regex runtime error and returns `Err`.
    pub fn all_caps<'t>(&self, s: &'t str) -> Result<Vec<Caps<'t>>, Box<Error>> {
        let mut out = Vec::new();
        for c in self.0.captures_iter(s) {
            out.push(Caps(c.map_err(Box::new)?));
        }
        Ok(out)
    }

    /// Return all non-overlapping matched slices in `s`.
    /// Stops at the first regex runtime error and returns `Err`.
    pub fn find_all<'t>(&self, s: &'t str) -> Result<Vec<&'t str>, Box<Error>> {
        let mut out = Vec::new();
        for m in self.0.find_iter(s) {
            out.push(m.map_err(Box::new)?.as_str());
        }
        Ok(out)
    }

    /// Split `s` on matches of this pattern.
    /// Stops at the first regex runtime error and returns `Err`.
    pub fn split<'t>(&self, s: &'t str) -> Result<Vec<&'t str>, Box<Error>> {
        let mut out = Vec::new();
        let mut last = 0;
        for m in self.0.find_iter(s) {
            let m = m.map_err(Box::new)?;
            out.push(&s[last..m.start()]);
            last = m.end();
        }
        out.push(&s[last..]);
        Ok(out)
    }

    /// Replace all non-overlapping matches using a closure.
    /// Stops at the first regex runtime error and returns `Err`.
    pub fn sub<F: FnMut(&Caps) -> String>(&self, s: &str, mut f: F) -> Result<String, Box<Error>> {
        let mut out = String::new();
        let mut last = 0;
        for c in self.0.captures_iter(s) {
            let c = c.map_err(Box::new)?;
            let m = c.get(0).expect("group 0 always exists on a match");
            out.push_str(&s[last..m.start()]);
            out.push_str(&f(&Caps(c)));
            last = m.end();
        }
        out.push_str(&s[last..]);
        Ok(out)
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
        assert!(re!(r"\d+").is_match("abc123def").unwrap());
        assert!(!re_match!(r"\d+").is_match("abc123").unwrap());
        assert!(re_match!(r"\d+").is_match("123abc").unwrap());
        assert!(!re_full!(r"\d+").is_match("123abc").unwrap());
        assert!(re_full!(r"\d+").is_match("123").unwrap());
    }

    #[test]
    fn test_lookaround_and_backreference() {
        let r = Re::new(r#"(['"])(\w+)\1"#);
        let c = r.caps("say 'hello'").unwrap().unwrap();
        assert_eq!(c.get(2), Some("hello"));
        assert!(r.caps("say 'hello\"").unwrap().is_none());

        let neg = Re::new(r"foo(?!bar)");
        assert!(neg.is_match("foobaz").unwrap());
        assert!(!neg.is_match("foobar").unwrap());
    }

    #[test]
    fn test_find_split_and_sub() {
        let r = Re::new(r",\s*");
        assert_eq!(r.find("a, b, c").unwrap(), Some((1, 3)));
        assert_eq!(r.find_all("a, b, c").unwrap(), vec![", ", ", "]);
        assert_eq!(r.split("a, b, c").unwrap(), vec!["a", "b", "c"]);

        let var = Re::new(r"\$(\w+)");
        let replaced = var
            .sub("hi $name from $place", |c| c.s(1).to_uppercase())
            .unwrap();
        assert_eq!(replaced, "hi NAME from PLACE");
    }

    #[test]
    fn test_named_captures_and_offsets() {
        let r = Re::new(r"(?P<key>[a-z]+)=(?P<val>\d+)");
        let c = r.caps("  count=42 ").unwrap().unwrap();
        assert_eq!(c.whole(), "count=42");
        assert_eq!(c.name("key"), Some("count"));
        assert_eq!(c.name("val"), Some("42"));
        assert_eq!(c.start(1), 2);
        assert_eq!(c.end(1), 7);
    }

    #[test]
    fn test_backtrack_error_propagates_without_infinite_loop() {
        // Trigger fancy-regex BacktrackLimitExceeded using a backreference inside a nested quantifier.
        let r = fancy_regex::RegexBuilder::new(r"(a+)+\1b")
            .backtrack_limit(10)
            .build()
            .unwrap();
        let wrapped = Re(r);
        let evil = "aaaaaaaaaaaaaaaaaaaaaaaaac";
        assert!(wrapped.find_all(evil).is_err());
        assert!(wrapped.all_caps(evil).is_err());
        assert!(wrapped.split(evil).is_err());
        assert!(wrapped.sub(evil, |_| String::new()).is_err());
    }
}
