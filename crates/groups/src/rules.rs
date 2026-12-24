//! Lists of names, in the formats that blocklists are published in.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RecordType};

use crate::adblock::Adblock;
use crate::lists::{List, without_comments};
use crate::patterns::Patterns;

/// How many addresses or names one entry of a hosts file can give.
const MAX_HOSTS_RESPONSES: usize = 10;

/// The EDNS option in which dnsmasq (`add-mac`) and other forwarders send the
/// hardware address of a client.
const MAC_OPTION: EdnsCode = EdnsCode::Unknown(65001);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `name` matches only itself, `.name` also the names below it, and
    /// `*.name` only the names below it.
    Domain,
    /// The same, except that `name` also matches the names below it.
    Subdomains,
    /// The syntax of ad blockers.
    Adblock,
    /// The same for a list of names to allow, where exceptions count like all
    /// others.
    AdblockAllow,
    /// Regular expressions for parts of a name, which has a dot at the end.
    Regexp,
    /// Hardware addresses of clients, such as `01:23:45:ab:cd:ef`.
    Mac,
    /// The format of `/etc/hosts`. An unspecified address such as `0.0.0.0`
    /// blocks the name.
    Hosts,
}

type Mac = [u8; 6];

#[derive(Debug)]
pub enum Rules {
    Domains(HashMap<Box<str>, Scope>),
    Adblock(Box<Adblock>),
    Patterns(Patterns),
    Macs(HashSet<Mac>),
    Hosts {
        /// Empty for a blocked name.
        names: HashMap<Box<str>, Vec<IpAddr>>,
        /// Names by the name of their PTR record.
        pointers: HashMap<Box<str>, Vec<Box<str>>>,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub(crate) name: bool,
    pub(crate) below: bool,
}

/// What one list says about a name.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict<R> {
    Listed(R),
    /// Whatever other lists say, unless it is important there.
    Excepted,
    /// In spite of exceptions.
    Important(R),
}

impl<R> Verdict<R> {
    fn map<S>(self, map: impl FnOnce(R) -> S) -> Verdict<S> {
        match self {
            Self::Listed(rule) => Verdict::Listed(map(rule)),
            Self::Excepted => Verdict::Excepted,
            Self::Important(rule) => Verdict::Important(map(rule)),
        }
    }

    pub(crate) fn rule(self) -> Option<R> {
        match self {
            Self::Listed(rule) | Self::Important(rule) => Some(rule),
            Self::Excepted => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Match {
    Blocked,
    /// Answer with these addresses. They may be of the wrong family.
    Addresses(Vec<IpAddr>),
    /// Answer a PTR query with these names.
    Pointers(Vec<Name>),
}

impl Default for Rules {
    fn default() -> Self {
        Self::Domains(HashMap::new())
    }
}

impl List for Rules {
    type Format = Format;

    fn parse<'a>(
        format: &Format,
        lines: impl Iterator<Item = &'a str>,
    ) -> anyhow::Result<(Self, usize)> {
        let mut invalid = 0;
        let rules = match format {
            Format::Domain | Format::Subdomains => {
                let below = *format == Format::Subdomains;
                Self::Domains(domains(without_comments(lines), below, &mut invalid))
            }
            Format::Hosts => hosts(without_comments(lines), &mut invalid),
            Format::Regexp => {
                // They can have a "#" themselves.
                let lines = lines.map(str::trim);
                let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
                let patterns = lines.map(str::to_owned).collect();
                Self::Patterns(Patterns::new(patterns, &mut invalid))
            }
            Format::Mac => {
                let macs = without_comments(lines).map(parse_mac);
                Self::Macs(
                    macs.filter_map(|mac| {
                        invalid += usize::from(mac.is_none());
                        mac
                    })
                    .collect(),
                )
            }
            Format::Adblock | Format::AdblockAllow => {
                let allow = *format == Format::AdblockAllow;
                Self::Adblock(Adblock::parse(allow, lines, &mut invalid).into())
            }
        };
        Ok((rules, invalid))
    }

    fn len(&self) -> usize {
        match self {
            Self::Domains(names) => names.len(),
            Self::Adblock(list) => list.len(),
            Self::Patterns(patterns) => patterns.len(),
            Self::Macs(macs) => macs.len(),
            Self::Hosts { names, .. } => names.len(),
        }
    }
}

impl Rules {
    /// What to do with a query, and the rule that says so.
    pub fn judge(&self, query: &Message) -> Option<Verdict<(Match, String)>> {
        if let Self::Macs(macs) = self {
            let mac = client_mac(query).filter(|mac| macs.contains(mac))?;
            let rule = mac.map(|byte| format!("{byte:02x}")).concat();
            return Some(Verdict::Listed((Match::Blocked, rule)));
        }
        let query = query.queries.first()?;
        let original = query.name().to_ascii();
        let name = lookup_form(&original);
        if let Self::Hosts { names, pointers } = self {
            if query.query_type() == RecordType::PTR {
                let names = pointers.get(name.as_str())?;
                let rule = names.first()?.to_string();
                let names = names.iter().filter_map(|n| Name::from_ascii(n).ok());
                return Some(Verdict::Listed((Match::Pointers(names.collect()), rule)));
            }
            if let addresses @ [_, ..] = names.get(name.as_str())?.as_slice() {
                return Some(Verdict::Listed((
                    Match::Addresses(addresses.to_vec()),
                    name,
                )));
            }
        }
        let verdict = self.judge_name(&original)?;
        Some(verdict.map(|rule| (Match::Blocked, rule)))
    }

    /// The rule for this name.
    pub fn judge_name(&self, name: &str) -> Option<Verdict<String>> {
        if let Self::Patterns(patterns) = self {
            let rule = patterns.find(name)?;
            return Some(Verdict::Listed(rule.to_owned()));
        }
        let name = lookup_form(name);
        match self {
            Self::Domains(names) => {
                let (name, scope) = lookup(names, &name)?;
                let prefix = match (scope.name, scope.below) {
                    (_, false) => "",
                    (true, true) => ".",
                    (false, true) => "*.",
                };
                Some(Verdict::Listed(format!("{prefix}{name}")))
            }
            Self::Hosts { names, .. } => {
                let is_listed = names.contains_key(name.as_str());
                is_listed.then_some(Verdict::Listed(name))
            }
            Self::Adblock(list) => list.judge(&name),
            Self::Patterns(_) | Self::Macs(_) => None,
        }
    }
}

/// The closest entry that covers this name.
pub(crate) fn lookup<'a>(
    names: &HashMap<Box<str>, Scope>,
    name: &'a str,
) -> Option<(&'a str, Scope)> {
    if let Some(scope) = names.get(name).filter(|scope| scope.name) {
        return Some((name, *scope));
    }
    let mut rest = name;
    while let Some((_, parent)) = rest.split_once('.') {
        if let Some(scope) = names.get(parent).filter(|scope| scope.below) {
            return Some((parent, *scope));
        }
        rest = parent;
    }
    None
}

pub(crate) fn add(names: &mut HashMap<Box<str>, Scope>, name: Box<str>, scope: Scope) {
    let entry = names.entry(name).or_default();
    entry.name |= scope.name;
    entry.below |= scope.below;
}

fn client_mac(query: &Message) -> Option<Mac> {
    match query.edns.as_ref()?.option(MAC_OPTION)? {
        EdnsOption::Unknown(_, mac) => mac.as_slice().try_into().ok(),
        _ => None,
    }
}

fn parse_mac(text: &str) -> Option<Mac> {
    let mut mac = Mac::default();
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next().filter(|part| part.len() == 2)?;
        // Otherwise a sign would be fine.
        if !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

pub(crate) fn lookup_form(name: &str) -> String {
    let mut name = name.to_ascii_lowercase();
    name.truncate(name.trim_end_matches('.').len());
    name
}

/// The form in which names are stored, or `None` if this can't be one.
pub(crate) fn normalize(name: &str) -> Option<Box<str>> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    valid.then(|| name.into())
}

fn domains<'a>(
    lines: impl Iterator<Item = &'a str>,
    include_below: bool,
    invalid: &mut usize,
) -> HashMap<Box<str>, Scope> {
    let mut names: HashMap<Box<str>, Scope> = HashMap::new();
    for line in lines {
        let (name, scope) = if let Some(name) = line.strip_prefix("*.") {
            (name, (false, true))
        } else if let Some(name) = line.strip_prefix('.') {
            (name, (true, true))
        } else {
            // Not a whole top-level domain because of a mistake in a list
            (line, (true, include_below && line.contains('.')))
        };
        let (at, below) = scope;
        match normalize(name) {
            Some(name) => add(&mut names, name, Scope { name: at, below }),
            None => *invalid += 1,
        }
    }
    names
}

fn hosts<'a>(lines: impl Iterator<Item = &'a str>, invalid: &mut usize) -> Rules {
    let mut names: HashMap<Box<str>, Vec<IpAddr>> = HashMap::new();
    let mut pointers: HashMap<Box<str>, Vec<Box<str>>> = HashMap::new();
    for line in lines {
        let mut fields = line.split_whitespace();
        let Some(Ok(address)) = fields.next().map(str::parse::<IpAddr>) else {
            *invalid += 1;
            continue;
        };
        for field in fields {
            let Some(name) = normalize(field) else {
                *invalid += 1;
                continue;
            };
            let addresses = names.entry(name.clone()).or_default();
            if address.is_unspecified() {
                continue;
            }
            if addresses.len() < MAX_HOSTS_RESPONSES {
                addresses.push(address);
            }
            let pointer = Name::from(address).to_ascii().to_ascii_lowercase();
            let names = pointers
                .entry(pointer.trim_end_matches('.').into())
                .or_default();
            if names.len() < MAX_HOSTS_RESPONSES {
                names.push(name);
            }
        }
    }
    Rules::Hosts { names, pointers }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Edns;

    use super::*;
    use crate::testing::{a, query};

    fn find(rules: &Rules, name: &str, record_type: RecordType) -> Option<Match> {
        Some(rules.judge(&query(name, record_type))?.rule()?.0)
    }

    #[test]
    fn domain_scopes() {
        let list = "exact.com\n.Both.com.\n*.below.com\nsub.exact.com\nbad name\n..\n*.*.com";
        let (rules, invalid) = Rules::parse(&Format::Domain, list.lines()).unwrap();
        assert_eq!((rules.len(), invalid), (4, 3));
        for (name, expected) in [
            ("exact.com.", Some("exact.com")),
            ("EXACT.com.", Some("exact.com")),
            ("sub.exact.com.", Some("sub.exact.com")),
            ("other.exact.com.", None),
            ("both.com.", Some(".both.com")),
            ("a.b.both.com.", Some(".both.com")),
            ("notboth.com.", None),
            ("below.com.", None),
            ("a.below.com.", Some("*.below.com")),
            ("com.", None),
            (".", None),
        ] {
            let rule = rules.judge_name(name).and_then(Verdict::rule);
            assert_eq!(rule.as_deref(), expected, "{name}");
            let blocked = expected.map(|_| Match::Blocked);
            assert_eq!(find(&rules, name, RecordType::A), blocked);
        }
    }

    #[test]
    fn domains_with_all_below() {
        let list = "ads.example # comment\ncom\n*.below.org";
        let (rules, invalid) = Rules::parse(&Format::Subdomains, list.lines()).unwrap();
        assert_eq!((rules.len(), invalid), (3, 0));
        for (name, expected) in [
            ("ads.example.", true),
            ("a.b.ads.example.", true),
            ("bads.example.", false),
            ("example.com.", false),
            ("below.org.", false),
            ("a.below.org.", true),
        ] {
            assert_eq!(rules.judge_name(name).is_some(), expected, "{name}");
        }
    }

    #[test]
    fn regular_expressions() {
        let list = "# comment\n(^|\\.)ads[0-9]+\\.\n^exact\\.example\\.$ \n(\na#b";
        let (rules, invalid) = Rules::parse(&Format::Regexp, list.lines()).unwrap();
        assert_eq!((rules.len(), invalid), (3, 1));
        for (name, expected) in [
            ("ADS1.example.", Some("(^|\\.)ads[0-9]+\\.")),
            ("x.ads22.example.", Some("(^|\\.)ads[0-9]+\\.")),
            ("xads1.example.", None),
            ("exact.example.", Some("^exact\\.example\\.$")),
            ("an.exact.example.", None),
        ] {
            let found = rules.judge(&a(name)).and_then(Verdict::rule);
            assert_eq!(found.map(|(_, rule)| rule).as_deref(), expected, "{name}");
        }
        // Texts in answers can be anything.
        assert!(rules.judge_name("v=1 a#b \u{e9}").is_some());
    }

    #[test]
    fn hardware_addresses() {
        let list = "01:23:45:AB:cd:ef # tv\n01:23:45:ab:cd\n01:23:45:ab:cd:ef:00\n\
                    012345abcdef\n+1:23:45:ab:cd:ef\n01-23-45-ab-cd-ef";
        let (rules, invalid) = Rules::parse(&Format::Mac, list.lines()).unwrap();
        assert_eq!((rules.len(), invalid), (1, 5));
        let find = |mac: Option<&[u8]>| {
            let mut query = a("example.");
            let mut edns = Edns::new();
            if let Some(mac) = mac {
                let option = EdnsOption::Unknown(65001, mac.to_vec());
                edns.options_mut().insert(option);
            }
            query.edns = Some(edns);
            // As it arrives
            let query = Message::from_vec(&query.to_vec().unwrap()).unwrap();
            rules.judge(&query).and_then(Verdict::rule)
        };
        let listed = [0x01, 0x23, 0x45, 0xab, 0xcd, 0xef];
        let found = (Match::Blocked, "012345abcdef".to_owned());
        assert_eq!(find(Some(&listed)), Some(found));
        assert_eq!(find(Some(&[1; 6])), None);
        assert_eq!(find(Some(&listed[..5])), None);
        assert_eq!(find(None), None);
        assert_eq!(rules.judge(&a("example.")), None);
    }

    #[test]
    fn hosts_file() {
        let list = "0.0.0.0 0.0.0.0\n0.0.0.0 Ads.example\n\
                    127.0.0.1 localhost\n::1 localhost\nfe80::1%lo0 localhost\n192.0.2.1 a.example b.example";
        let (rules, invalid) = Rules::parse(&Format::Hosts, list.lines()).unwrap();
        assert_eq!(invalid, 1);
        let a = |name| find(&rules, name, RecordType::A);
        assert_eq!(a("ads.example."), Some(Match::Blocked));
        assert_eq!(a("sub.ads.example."), None);
        assert_eq!(a("example.com."), None);
        let addresses = ["127.0.0.1", "::1"].map(|a| a.parse().unwrap());
        assert_eq!(a("localhost."), Some(Match::Addresses(addresses.into())));
        assert_eq!(
            find(&rules, "1.2.0.192.in-addr.arpa.", RecordType::PTR),
            Some(Match::Pointers(
                ["a.example", "b.example"]
                    .map(|n| Name::from_ascii(n).unwrap())
                    .into()
            ))
        );
        assert_eq!(find(&rules, "0.0.0.0.in-addr.arpa.", RecordType::PTR), None);
    }
}
