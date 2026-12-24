//! Lists of names, in the formats that blocklists are published in.

use std::collections::HashMap;
use std::net::IpAddr;

use hickory_proto::op::Query;
use hickory_proto::rr::{Name, RecordType};

/// How many addresses or names one entry of a hosts file can give.
const MAX_HOSTS_RESPONSES: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `name` matches only itself, `.name` also the names below it, and
    /// `*.name` only the names below it.
    Domain,
    /// The format of `/etc/hosts`. An unspecified address such as `0.0.0.0`
    /// blocks the name.
    Hosts,
}

#[derive(Debug)]
pub enum Rules {
    Domains(HashMap<Box<str>, Scope>),
    Hosts {
        /// Empty for a blocked name.
        names: HashMap<Box<str>, Vec<IpAddr>>,
        /// Names by the name of their PTR record.
        pointers: HashMap<Box<str>, Vec<Box<str>>>,
    },
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Scope {
    name: bool,
    below: bool,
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

impl Rules {
    /// Parses a list. Lines that make no sense are left out and counted, since
    /// one typo shouldn't disable all the others.
    pub fn parse<'a>(format: Format, lines: impl Iterator<Item = &'a str>) -> (Self, usize) {
        let mut invalid = 0;
        let lines = lines
            .map(|line| line.split('#').next().unwrap_or_default().trim())
            .filter(|line| !line.is_empty());
        let rules = match format {
            Format::Domain => Self::Domains(domains(lines, &mut invalid)),
            Format::Hosts => hosts(lines, &mut invalid),
        };
        (rules, invalid)
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Domains(names) => names.len(),
            Self::Hosts { names, .. } => names.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn find(&self, query: &Query) -> Option<Match> {
        let name = query.name().to_ascii().to_ascii_lowercase();
        let name = name.trim_end_matches('.');
        match self {
            Self::Domains(names) => {
                if names.get(name).is_some_and(|scope| scope.name) {
                    return Some(Match::Blocked);
                }
                let mut rest = name;
                while let Some((_, parent)) = rest.split_once('.') {
                    if names.get(parent).is_some_and(|scope| scope.below) {
                        return Some(Match::Blocked);
                    }
                    rest = parent;
                }
                None
            }
            Self::Hosts { pointers, .. } if query.query_type() == RecordType::PTR => {
                let names = pointers.get(name)?;
                let names = names.iter().filter_map(|n| Name::from_ascii(n).ok());
                Some(Match::Pointers(names.collect()))
            }
            Self::Hosts { names, .. } => match names.get(name)?.as_slice() {
                [] => Some(Match::Blocked),
                addresses => Some(Match::Addresses(addresses.to_vec())),
            },
        }
    }
}

/// The form in which names are stored, or `None` if this can't be one.
fn normalize(name: &str) -> Option<Box<str>> {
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
    invalid: &mut usize,
) -> HashMap<Box<str>, Scope> {
    let mut names: HashMap<Box<str>, Scope> = HashMap::new();
    for line in lines {
        let (name, scope) = if let Some(name) = line.strip_prefix("*.") {
            (name, (false, true))
        } else if let Some(name) = line.strip_prefix('.') {
            (name, (true, true))
        } else {
            (line, (true, false))
        };
        match normalize(name) {
            Some(name) => {
                let entry = names.entry(name).or_default();
                entry.name |= scope.0;
                entry.below |= scope.1;
            }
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
    use super::*;

    fn find(rules: &Rules, name: &str, record_type: RecordType) -> Option<Match> {
        rules.find(&Query::query(Name::from_ascii(name).unwrap(), record_type))
    }

    #[test]
    fn domain_scopes() {
        let list = "# comment\n\nexact.com\n.Both.com.\n*.below.com\nsub.exact.com # why\nbad name\n..\n*.*.com";
        let (rules, invalid) = Rules::parse(Format::Domain, list.lines());
        assert_eq!((rules.len(), invalid), (4, 3));
        for (name, expected) in [
            ("exact.com.", true),
            ("EXACT.com.", true),
            ("sub.exact.com.", true),
            ("other.exact.com.", false),
            ("both.com.", true),
            ("a.b.both.com.", true),
            ("notboth.com.", false),
            ("below.com.", false),
            ("a.below.com.", true),
            ("com.", false),
            (".", false),
        ] {
            assert_eq!(
                find(&rules, name, RecordType::A).is_some(),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn hosts_file() {
        let list = "0.0.0.0 0.0.0.0\n0.0.0.0 Ads.example # tracker of example.com\n\
                    127.0.0.1 localhost\n::1 localhost\nfe80::1%lo0 localhost\n192.0.2.1 a.example b.example";
        let (rules, invalid) = Rules::parse(Format::Hosts, list.lines());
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
