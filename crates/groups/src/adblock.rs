//! Lists in the syntax of ad blockers, as far as it can apply to DNS. See
//! <https://adguard-dns.io/kb/general/dns-filtering-syntax/>.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexSet, RegexSetBuilder};

use crate::rules::{Scope, Verdict, add, lookup, normalize};

/// For all regular expressions of a list together.
const MAX_PATTERNS_SIZE: usize = 64 << 20;

#[derive(Debug, Default)]
pub struct Adblock {
    listed: Rules,
    /// Rules that start with `@@`.
    excepted: Rules,
    /// Blocks in spite of exceptions.
    important: Rules,
}

#[derive(Debug, Default)]
struct Rules {
    names: HashMap<Box<str>, Scope>,
    globs: Vec<(Glob, Box<str>)>,
    /// Finds the longest part of each glob. Trying all of them would take much
    /// longer than anything else that happens to a query.
    parts: Option<AhoCorasick>,
    patterns: RegexSet,
    /// The rules of these patterns.
    texts: Vec<Box<str>>,
}

/// A part of a name, or several with anything in between.
#[derive(Debug, PartialEq, Eq)]
struct Glob {
    start: Start,
    parts: Vec<Box<str>>,
    /// The last part is at the end of the name.
    is_ended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Anywhere,
    Name,
    /// Of the name, or of any label in it.
    Label,
}

/// What a rule applies to.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    Name(Box<str>, Scope),
    Glob(Glob),
    /// A regular expression.
    Pattern(String),
}

struct Rule<'a> {
    /// Without modifiers.
    text: &'a str,
    is_exception: bool,
    is_important: bool,
    /// Removes the rule with the same text.
    is_bad: bool,
}

impl Adblock {
    /// With `allow`, it is a list of names to allow, so that exceptions mean
    /// the same as other rules.
    pub fn parse<'a>(
        allow: bool,
        lines: impl Iterator<Item = &'a str>,
        invalid: &mut usize,
    ) -> Self {
        let mut rules = Vec::new();
        let mut bad = HashSet::new();
        for line in lines.map(str::trim) {
            if line.is_empty() || line.starts_with(['!', '#', '[']) {
                continue;
            }
            if let Some(names) = hosts_line(line) {
                rules.extend(names.map(|text| Rule {
                    text,
                    is_exception: false,
                    is_important: false,
                    is_bad: false,
                }));
                continue;
            }
            match Rule::parse(line) {
                Some(rule) if rule.is_bad => {
                    bad.insert((rule.text, rule.is_exception));
                }
                Some(rule) => rules.push(rule),
                None => *invalid += 1,
            }
        }

        let (mut listed, mut excepted, mut important) = <(Builder, Builder, Builder)>::default();
        for rule in rules {
            if bad.contains(&(rule.text, rule.is_exception)) {
                continue;
            }
            let Some(target) = Target::parse(rule.text) else {
                *invalid += 1;
                continue;
            };
            let rules = match rule {
                _ if allow => &mut listed,
                // An important exception would also win over important rules.
                // No list has one, and here it is like any other.
                Rule {
                    is_exception: true, ..
                } => &mut excepted,
                Rule {
                    is_important: true, ..
                } => &mut important,
                _ => &mut listed,
            };
            rules.add(target, rule.text);
        }
        Self {
            listed: listed.build(invalid),
            excepted: excepted.build(invalid),
            important: important.build(invalid),
        }
    }

    pub fn len(&self) -> usize {
        self.listed.len() + self.excepted.len() + self.important.len()
    }

    /// `name` has to be in lower case, without a dot at the end.
    pub fn judge(&self, name: &str) -> Option<Verdict<String>> {
        if let Some(rule) = self.important.find(name) {
            return Some(Verdict::Important(rule));
        }
        if self.excepted.find(name).is_some() {
            return Some(Verdict::Excepted);
        }
        self.listed.find(name).map(Verdict::Listed)
    }
}

impl Rules {
    fn len(&self) -> usize {
        self.names.len() + self.globs.len() + self.texts.len()
    }

    fn find(&self, name: &str) -> Option<String> {
        if let Some((name, scope)) = lookup(&self.names, name) {
            let start = if scope.below { "||" } else { "|" };
            return Some(format!("{start}{name}^"));
        }
        if let Some(parts) = &self.parts {
            let found = parts.find_overlapping_iter(name);
            let mut globs = found.map(|found| &self.globs[found.pattern()]);
            if let Some((_, text)) = globs.find(|(glob, _)| glob.matches(name)) {
                return Some(text.to_string());
            }
        }
        if self.texts.is_empty() {
            return None;
        }
        let index = self.patterns.matches(name).iter().next()?;
        Some(self.texts[index].to_string())
    }
}

impl Glob {
    fn matches(&self, name: &str) -> bool {
        match self.start {
            Start::Anywhere => self.matches_from(name),
            Start::Name => self.matches_at(name),
            Start::Label => {
                let labels = name.match_indices('.').map(|(dot, _)| &name[dot + 1..]);
                std::iter::once(name)
                    .chain(labels)
                    .any(|rest| self.matches_at(rest))
            }
        }
    }

    /// With the first part at the start.
    fn matches_at(&self, name: &str) -> bool {
        name.starts_with(&*self.parts[0]) && self.matches_from(name)
    }

    /// The first place for each part is the best, except for the last part if
    /// it has to be at the end.
    fn matches_from(&self, mut name: &str) -> bool {
        let (last, others) = self.parts.split_last().expect("there is at least one");
        for part in others {
            let Some(at) = name.find(&**part) else {
                return false;
            };
            name = &name[at + part.len()..];
        }
        if self.is_ended {
            name.ends_with(&**last)
        } else {
            name.contains(&**last)
        }
    }
}

#[derive(Default)]
struct Builder {
    names: HashMap<Box<str>, Scope>,
    globs: Vec<(Glob, Box<str>)>,
    patterns: Vec<String>,
    texts: Vec<Box<str>>,
}

impl Builder {
    fn add(&mut self, target: Target, text: &str) {
        match target {
            Target::Name(name, scope) => add(&mut self.names, name, scope),
            Target::Glob(glob) => self.globs.push((glob, text.into())),
            Target::Pattern(pattern) => {
                self.patterns.push(pattern);
                self.texts.push(text.into());
            }
        }
    }

    fn build(mut self, invalid: &mut usize) -> Rules {
        let patterns = RegexSetBuilder::new(&self.patterns)
            .size_limit(MAX_PATTERNS_SIZE)
            .build()
            .unwrap_or_else(|_| {
                // Each of them is fine, so there are far too many.
                *invalid += self.texts.len();
                self.texts.clear();
                RegexSet::empty()
            });
        let longest = |(glob, _): &(Glob, _)| {
            let parts = glob.parts.iter();
            parts.max_by_key(|part| part.len()).cloned()
        };
        let parts = self.globs.iter().filter_map(longest);
        let parts = AhoCorasick::new(parts.map(String::from)).ok();
        if parts.is_none() {
            *invalid += self.globs.len();
            self.globs.clear();
        }
        Rules {
            names: self.names,
            parts: parts.filter(|_| !self.globs.is_empty()),
            globs: self.globs,
            patterns,
            texts: self.texts,
        }
    }
}

/// The names in a line of a hosts file, which lists can have as well.
fn hosts_line(line: &str) -> Option<impl Iterator<Item = &str>> {
    let line = line.split('#').next()?;
    let (address, names) = line.split_once(char::is_whitespace)?;
    let address: IpAddr = address.parse().ok()?;
    let blocks = address.is_unspecified() || address.is_loopback();
    // Not "localhost" and the like
    let names = names.split_whitespace();
    Some(names.filter(move |name| blocks && name.contains('.') && name.parse::<IpAddr>().is_err()))
}

impl<'a> Rule<'a> {
    /// `None` if it has a modifier that isn't supported. Without it, the rule
    /// would block more than it should.
    fn parse(line: &'a str) -> Option<Self> {
        let (line, is_exception) = match line.strip_prefix("@@") {
            Some(line) => (line, true),
            None => (line, false),
        };
        let (text, modifiers) = if line.starts_with('/') && line.len() > 1 {
            // It can have a "$" itself.
            let end = line.rfind('/')? + 1;
            (&line[..end], &line[end..])
        } else {
            line.split_at(line.find('$').unwrap_or(line.len()))
        };
        let mut rule = Self {
            text,
            is_exception,
            is_important: false,
            is_bad: false,
        };
        if !modifiers.is_empty() {
            for modifier in modifiers.strip_prefix('$')?.split(',') {
                match modifier {
                    "important" => rule.is_important = true,
                    "badfilter" => rule.is_bad = true,
                    _ => return None,
                }
            }
        }
        Some(rule)
    }
}

impl Target {
    fn parse(text: &str) -> Option<Self> {
        if let Some(pattern) = text.strip_prefix('/').and_then(|t| t.strip_suffix('/')) {
            let pattern = format!("(?i:{pattern})");
            // One that matches nothing would match everything.
            return (!Regex::new(&pattern).ok()?.is_match("")).then_some(Self::Pattern(pattern));
        }
        let text = text.to_ascii_lowercase();
        let (rest, start) = if let Some(rest) = text.strip_prefix("||") {
            (rest, Start::Label)
        } else if let Some(rest) = text.strip_prefix('|') {
            (rest, Start::Name)
        } else if let Some(rest) = text.strip_prefix("://") {
            (rest, Start::Name)
        } else {
            (text.as_str(), Start::Anywhere)
        };
        // The end of the name is the only separator.
        let body = rest.strip_suffix('|').unwrap_or(rest);
        let body = body.strip_suffix('^').unwrap_or(body);
        let is_ended = body.len() < rest.len();

        let is_part = body.starts_with(['-', '.']) || body.ends_with(['-', '.']);
        let is_name = if start == Start::Anywhere {
            !is_ended && !is_part
        } else {
            is_ended
        };
        if is_name && let Some(name) = normalize(body).filter(|name| **name == *body) {
            // Only a name is also a rule, but "ads" is more likely a mistake.
            if start == Start::Anywhere && !name.contains('.') {
                return None;
            }
            let below = start == Start::Label;
            return Some(Self::Name(name, Scope { name: true, below }));
        }

        let is_valid = |c: char| c.is_ascii_alphanumeric() || "-_.*".contains(c);
        if !body.chars().all(is_valid) || !body.contains(|c: char| c.is_ascii_alphanumeric()) {
            return None;
        }
        Some(Self::Glob(Glob {
            start,
            parts: body.split('*').map(Into::into).collect(),
            is_ended,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(allow: bool, lines: &[&str]) -> (Adblock, usize) {
        let mut invalid = 0;
        let list = Adblock::parse(allow, lines.iter().copied(), &mut invalid);
        (list, invalid)
    }

    #[test]
    fn rules_match_like_in_adguard() {
        for (rule, yes, no) in [
            (
                "||ads.example^",
                &["ads.example", "a.b.ads.example"][..],
                &["bads.example", "ads.example.org", "example"][..],
            ),
            ("||Ads.example^|", &["ads.example", "a.ads.example"], &[]),
            ("|ads.example^", &["ads.example"], &["a.ads.example"]),
            ("ads.example", &["ads.example"], &["a.ads.example"]),
            ("://ads.example^", &["ads.example"], &["a.ads.example"]),
            (
                ".ads.example^",
                &["a.ads.example"],
                &["ads.example", "a.ads.example.org"],
            ),
            (
                "-ads.example^",
                &["x-ads.example", "a.x-ads.example"],
                &["ads.example"],
            ),
            (
                "||ad*.example^",
                &["ad.example", "a.ad-7.example", "ad1.x.example"],
                &["bad.example", "ad.example.org"],
            ),
            (
                "||track.example.",
                &["track.example.com", "a.track.example.net"],
                &["track.example", "xtrack.example.com"],
            ),
            (
                "||example.com",
                &["example.com", "example.com.org", "a.example.community"],
                &["xexample.com"],
            ),
            (
                "||a*b*c.example^",
                &["abc.example", "x.a-b-c.example", "a.xb.c.example.c.example"],
                &[
                    "acb.example",
                    "xabc.example",
                    "ab.example",
                    "abc.example.org",
                ],
            ),
            ("||cdn*", &["cdn", "x.cdn7.example"], &["xcdn.example"]),
            (
                "*ad.example^",
                &["ad.example", "bad.example"],
                &["ad.example.org"],
            ),
            // The last part can't overlap the one before it.
            ("|a.b*b.c^", &["a.bb.c", "a.b.b.c"], &["a.b.c"]),
            ("|load.ss.", &["load.ss.example"], &["a.load.ss.example"]),
            ("-banner-", &["a-banner-1.example"], &["banner.example"]),
            (
                r"/^ad[0-9]+\.(com|net)$/",
                &["ad1.com", "AD22.net"],
                &["ad.com", "xad1.com"],
            ),
            ("0.0.0.0 ads.example", &["ads.example"], &["a.ads.example"]),
        ] {
            let (list, invalid) = parse(false, &[rule]);
            assert_eq!((list.len(), invalid), (1, 0), "{rule}");
            for name in yes {
                let name = name.to_ascii_lowercase();
                assert!(list.judge(&name).is_some(), "{rule} {name}");
            }
            for name in no {
                assert_eq!(list.judge(name), None, "{rule} {name}");
            }
        }
    }

    #[test]
    fn leaves_out_what_it_does_not_understand() {
        for rule in [
            // Only for some clients, types of queries or names
            "||a.example^$client=127.0.0.1",
            "||a.example^$dnstype=AAAA",
            "||a.example^$important,denyallow=b.example",
            "||a.example^$dnsrewrite=1.2.3.4",
            // For browsers
            "a.example##.banner",
            "||a.example/ads/*",
            "||a.example^*/ads",
            // Everything
            "*",
            "||*^",
            "|",
            "||",
            "//",
            "/.*/",
            // Mistakes
            "ads",
            "/(/",
            "/a",
            "/",
        ] {
            let (list, invalid) = parse(false, &[rule]);
            assert_eq!((list.len(), invalid), (0, 1), "{rule}");
        }
        let comments = [
            "! ||a.example^",
            "# a",
            "[Adblock Plus]",
            "",
            "::1 localhost",
        ];
        let (list, invalid) = parse(false, &comments);
        assert_eq!((list.len(), invalid), (0, 0));
    }

    #[test]
    fn exceptions_and_modifiers() {
        let lines = [
            "||example^",
            "@@||good.example^",
            "||ad.good.example^$important",
            "||bad.org^",
            "||bad.org^$badfilter",
        ];
        let (list, invalid) = parse(false, &lines);
        assert_eq!((list.len(), invalid), (3, 0));
        let listed = Verdict::Listed("||example^".to_owned());
        assert_eq!(list.judge("a.example"), Some(listed));
        assert_eq!(list.judge("a.good.example"), Some(Verdict::Excepted));
        let important = Verdict::Important("||ad.good.example^".to_owned());
        assert_eq!(list.judge("ad.good.example"), Some(important));
        assert_eq!(list.judge("bad.org"), None);
    }

    #[test]
    fn exceptions_in_an_allowlist() {
        let (list, invalid) = parse(true, &["@@||a.example^", "||b.example^"]);
        assert_eq!((list.len(), invalid), (2, 0));
        for name in ["a.example", "x.b.example"] {
            assert!(matches!(list.judge(name), Some(Verdict::Listed(_))));
        }
    }
}
