//! Lists of addresses and networks.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;

use crate::geo::{Geo, Kind};
use crate::lists::{List, without_comments};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkFormat {
    /// An address, or a network such as `192.0.2.0/24`, on each line.
    Cidr,
    /// GeoName IDs of continents, countries, subdivisions and cities, with the
    /// database that has the location of each network.
    Location(PathBuf),
    /// Numbers of autonomous systems, with their database.
    Asn(PathBuf),
}

#[derive(Debug)]
pub enum Networks {
    Cidr(Cidr),
    Geo { geo: Geo, ids: HashSet<u32> },
}

#[derive(Debug, Default)]
pub struct Cidr {
    networks: HashSet<IpNet>,
    /// The prefix lengths that occur. There are never many, so that a lookup
    /// takes the same short time for any number of networks.
    lengths4: BTreeSet<u8>,
    lengths6: BTreeSet<u8>,
}

impl Default for Networks {
    fn default() -> Self {
        Self::Cidr(Cidr::default())
    }
}

impl Networks {
    /// The rule for this address.
    pub fn find(&self, address: IpAddr) -> Option<String> {
        let address = address.to_canonical();
        match self {
            Self::Cidr(networks) => networks.find(address).map(|network| network.to_string()),
            Self::Geo { geo, ids } => {
                let mut found = geo.ids(address).into_iter();
                found.find(|id| ids.contains(id)).map(|id| id.to_string())
            }
        }
    }
}

impl Cidr {
    /// The smallest network with this address.
    fn find(&self, address: IpAddr) -> Option<IpNet> {
        let lengths = match address {
            IpAddr::V4(_) => &self.lengths4,
            IpAddr::V6(_) => &self.lengths6,
        };
        let networks = lengths.iter().rev();
        networks
            .filter_map(|length| Some(IpNet::new(address, *length).ok()?.trunc()))
            .find(|network| self.networks.contains(network))
    }
}

impl List for Networks {
    type Format = NetworkFormat;

    fn parse<'a>(
        format: &NetworkFormat,
        lines: impl Iterator<Item = &'a str>,
    ) -> anyhow::Result<(Self, usize)> {
        let lines = without_comments(lines);
        Ok(match format {
            NetworkFormat::Cidr => {
                let (networks, invalid) = Cidr::parse(lines);
                (Self::Cidr(networks), invalid)
            }
            NetworkFormat::Location(database) => numbers(Kind::Location, database, lines)?,
            NetworkFormat::Asn(database) => numbers(Kind::Asn, database, lines)?,
        })
    }

    fn len(&self) -> usize {
        match self {
            Self::Cidr(networks) => networks.networks.len(),
            Self::Geo { ids, .. } => ids.len(),
        }
    }
}

fn numbers<'a>(
    kind: Kind,
    database: &Path,
    lines: impl Iterator<Item = &'a str>,
) -> anyhow::Result<(Networks, usize)> {
    let geo = Geo::open(kind, database)?;
    let mut ids = HashSet::new();
    let mut invalid = 0;
    for line in lines {
        // Such as "AS15169"
        let has_prefix = kind == Kind::Asn
            && line
                .get(..2)
                .is_some_and(|start| start.eq_ignore_ascii_case("AS"));
        let number = if has_prefix { &line[2..] } else { line };
        match number.parse() {
            Ok(id) if id > 0 => {
                ids.insert(id);
            }
            _ => invalid += 1,
        }
    }
    Ok((Networks::Geo { geo, ids }, invalid))
}

impl Cidr {
    fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> (Self, usize) {
        let mut list = Self::default();
        let mut invalid = 0;
        for line in lines {
            let network = line
                .parse::<IpNet>()
                .or_else(|_| line.parse::<IpAddr>().map(IpNet::from));
            let Ok(network) = network else {
                invalid += 1;
                continue;
            };
            let lengths = match network {
                IpNet::V4(_) => &mut list.lengths4,
                IpNet::V6(_) => &mut list.lengths6,
            };
            lengths.insert(network.prefix_len());
            list.networks.insert(network.trunc());
        }
        (list, invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::test_database;

    #[test]
    fn finds_locations() {
        // Europe, Sweden, Linköping, England, and a mistake
        for (rules, expected) in [
            (
                &["6255148 # Europe", "SE"][..],
                [Some("6255148"), Some("6255148"), None],
            ),
            (&["2661886"], [Some("2661886"), None, None]),
            (&["2694762"], [Some("2694762"), None, None]),
            (&["6269131"], [None, Some("6269131"), None]),
            (&["2017370"], [None, None, None]),
        ] {
            let format = NetworkFormat::Location(test_database(Kind::Location));
            let (list, invalid) = Networks::parse(&format, rules.iter().copied()).unwrap();
            assert_eq!((list.len(), invalid), (1, rules.len() - 1));
            let addresses = ["89.160.20.128", "::ffff:81.2.69.160", "127.0.0.1"];
            let found = addresses.map(|address| list.find(address.parse().unwrap()));
            assert_eq!(
                found.each_ref().map(Option::as_deref),
                expected,
                "{rules:?}"
            );
        }
    }

    #[test]
    fn finds_autonomous_systems() {
        let format = NetworkFormat::Asn(test_database(Kind::Asn));
        let lines = ["15169", "as1221", "0", "-1", "AS", "Google", "\u{e9}\u{e9}"];
        let (list, invalid) = Networks::parse(&format, lines.into_iter()).unwrap();
        assert_eq!((list.len(), invalid), (2, 5));
        for (address, expected) in [
            ("1.0.0.1", Some("15169")),
            ("1.128.0.1", Some("1221")),
            ("12.81.92.1", None),
            ("192.0.2.1", None),
        ] {
            let found = list.find(address.parse().unwrap());
            assert_eq!(found.as_deref(), expected, "{address}");
        }
        let missing = NetworkFormat::Asn("/missing".into());
        assert!(Networks::parse(&missing, lines.into_iter()).is_err());
    }

    #[test]
    fn finds_the_smallest_network() {
        let lines = [
            "10.0.0.0/8",
            "10.1.2.3/16",
            "192.0.2.1",
            "2001:db8::/32",
            "::1",
            "10.0.0.0/33",
            "example.com",
        ];
        let (list, invalid) = Networks::parse(&NetworkFormat::Cidr, lines.into_iter()).unwrap();
        assert_eq!((list.len(), invalid), (5, 2));
        for (address, expected) in [
            ("10.1.200.1", Some("10.1.0.0/16")),
            ("10.2.0.1", Some("10.0.0.0/8")),
            ("::ffff:10.2.0.1", Some("10.0.0.0/8")),
            ("192.0.2.1", Some("192.0.2.1/32")),
            ("192.0.2.2", None),
            ("2001:db8:5::1", Some("2001:db8::/32")),
            ("::1", Some("::1/128")),
            ("::2", None),
        ] {
            let found = list.find(address.parse().unwrap());
            assert_eq!(found.as_deref(), expected, "{address}");
        }
    }
}
