//! Lists of addresses and networks.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;

use crate::lists::{List, without_comments};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkFormat {
    /// An address, or a network such as `192.0.2.0/24`, on each line.
    Cidr,
}

#[derive(Debug, Default)]
pub struct Networks {
    networks: HashSet<IpNet>,
    /// The prefix lengths that occur. There are never many, so that a lookup
    /// takes the same short time for any number of networks.
    lengths4: BTreeSet<u8>,
    lengths6: BTreeSet<u8>,
}

impl Networks {
    /// The smallest network with this address.
    pub fn find(&self, address: IpAddr) -> Option<IpNet> {
        let address = address.to_canonical();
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

    fn parse<'a>(_: NetworkFormat, lines: impl Iterator<Item = &'a str>) -> (Self, usize) {
        let mut list = Self::default();
        let mut invalid = 0;
        for line in without_comments(lines) {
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

    fn len(&self) -> usize {
        self.networks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let (list, invalid) = Networks::parse(NetworkFormat::Cidr, lines.into_iter());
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
            let found = list.find(address.parse().unwrap()).map(|n| n.to_string());
            assert_eq!(found.as_deref(), expected, "{address}");
        }
    }
}
