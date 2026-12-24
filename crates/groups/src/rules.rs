//! Lists of names, in the formats that blocklists are published in.

use std::collections::HashMap;
use std::net::IpAddr;

use hickory_proto::op::Query;
use hickory_proto::rr::{Name, RecordType};

use crate::lists::List;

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

impl List for Rules {
    type Format = Format;

    fn parse<'a>(format: Format, lines: impl Iterator<Item = &'a str>) -> (Self, usize) {
        let mut invalid = 0;
        let rules = match format {
            Format::Domain => Self::Domains(domains(lines, &mut invalid)),
            Format::Hosts => hosts(lines, &mut invalid),
        };
        (rules, invalid)
    }

    fn len(&self) -> usize {
        match self {
            Self::Domains(names) => names.len(),
            Self::Hosts { names, .. } => names.len(),
        }
    }
}

impl Rules {
    /// What to do with a query, and the rule that says so.
    pub fn find(&self, query: &Query) -> Option<(Match, String)> {
        let name = lookup_form(&query.name().to_ascii());
        if let Self::Hosts { names, pointers } = self {
            if query.query_type() == RecordType::PTR {
                let names = pointers.get(name.as_str())?;
                let rule = names.first()?.to_string();
                let names = names.iter().filter_map(|n| Name::from_ascii(n).ok());
                return Some((Match::Pointers(names.collect()), rule));
            }
            if let addresses @ [_, ..] = names.get(name.as_str())?.as_slice() {
                return Some((Match::Addresses(addresses.to_vec()), name));
            }
        }
        Some((Match::Blocked, self.find_name(&name)?))
    }

    /// The rule for this name.
    pub fn find_name(&self, name: &str) -> Option<String> {
        let name = lookup_form(name);
        match self {
            Self::Domains(names) => {
                if let Some(scope) = names.get(name.as_str()).filter(|scope| scope.name) {
                    return Some(if scope.below {
                        format!(".{name}")
                    } else {
                        name
                    });
                }
                let mut rest = name.as_str();
                while let Some((_, parent)) = rest.split_once('.') {
                    if let Some(scope) = names.get(parent).filter(|scope| scope.below) {
                        let prefix = if scope.name { "." } else { "*." };
                        return Some(format!("{prefix}{parent}"));
                    }
                    rest = parent;
                }
                None
            }
            Self::Hosts { names, .. } => names.contains_key(name.as_str()).then_some(name),
        }
    }
}

fn lookup_form(name: &str) -> String {
    let mut name = name.to_ascii_lowercase();
    name.truncate(name.trim_end_matches('.').len());
    name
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
        let query = Query::query(Name::from_ascii(name).unwrap(), record_type);
        Some(rules.find(&query)?.0)
    }

    #[test]
    fn domain_scopes() {
        let list = "exact.com\n.Both.com.\n*.below.com\nsub.exact.com\nbad name\n..\n*.*.com";
        let (rules, invalid) = Rules::parse(Format::Domain, list.lines());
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
            assert_eq!(rules.find_name(name).as_deref(), expected, "{name}");
            let blocked = expected.map(|_| Match::Blocked);
            assert_eq!(find(&rules, name, RecordType::A), blocked);
        }
    }

    #[test]
    fn hosts_file() {
        let list = "0.0.0.0 0.0.0.0\n0.0.0.0 Ads.example\n\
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
