//! Many regular expressions at once.

use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

/// For all expressions of a list together.
const MAX_SIZE: usize = 64 << 20;
/// For what a thread remembers of earlier searches. Only lists with hundreds
/// of expressions need that much, and take several times longer without it.
const MAX_CACHE_SIZE: usize = 16 << 20;

#[derive(Debug, Default)]
pub struct Patterns(RegexSet);

impl Patterns {
    /// Leaves out expressions that aren't valid. If they are too large
    /// together, all of them are.
    pub fn new(mut patterns: Vec<String>, invalid: &mut usize) -> Self {
        patterns.retain(|pattern| {
            let is_valid = compile(pattern).is_some();
            *invalid += usize::from(!is_valid);
            is_valid
        });
        let set = RegexSetBuilder::new(&patterns)
            .case_insensitive(true)
            .unicode(false)
            .size_limit(MAX_SIZE)
            .dfa_size_limit(MAX_CACHE_SIZE)
            .build();
        Self(set.unwrap_or_else(|_| {
            *invalid += patterns.len();
            RegexSet::empty()
        }))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The first expression that matches a part of this text.
    pub fn find(&self, text: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        let index = self.0.matches(text.as_bytes()).iter().next()?;
        Some(&self.0.patterns()[index])
    }
}

/// As in Go, classes such as `\d` only have ASCII characters.
pub fn compile(pattern: &str) -> Option<Regex> {
    let mut builder = RegexBuilder::new(pattern);
    builder.case_insensitive(true).unicode(false).build().ok()
}
