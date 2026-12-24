use std::net::IpAddr;

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, RecordType};

/// Everything in a query that can change its answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    /// In lower case, since the case doesn't matter and clients vary it.
    pub(crate) name: Box<str>,
    pub(crate) record_type: RecordType,
    pub(crate) class: DNSClass,
    pub(crate) dnssec_ok: bool,
    pub(crate) checking_disabled: bool,
    pub(crate) client_subnet: Option<(IpAddr, u8)>,
}

impl Key {
    /// `None` if the answer to this query can't be cached.
    pub(crate) fn new(query: &Message) -> Option<Self> {
        let [question] = query.queries.as_slice() else {
            return None;
        };
        let edns = query.edns.as_ref();
        let client_subnet = match edns.and_then(|e| e.option(EdnsCode::Subnet)) {
            Some(EdnsOption::Subnet(s)) => Some((s.addr(), s.source_prefix())),
            _ => None,
        };
        Some(Self {
            name: question.name().to_ascii().to_ascii_lowercase().into(),
            record_type: question.query_type(),
            class: question.query_class(),
            dnssec_ok: edns.is_some_and(|e| e.flags().dnssec_ok),
            checking_disabled: query.metadata.checking_disabled,
            client_subnet,
        })
    }

    /// The same question about the name one label above.
    pub(crate) fn parent(&self) -> Option<Self> {
        let (_, parent) = self.name.split_once('.')?;
        let is_root = parent.is_empty();
        (!is_root).then(|| Self {
            name: parent.into(),
            ..self.clone()
        })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(self.name.len() + 24);
        data.extend(u16::from(self.class).to_be_bytes());
        data.extend(u16::from(self.record_type).to_be_bytes());
        data.push(u8::from(self.dnssec_ok) | u8::from(self.checking_disabled) << 1);
        match self.client_subnet {
            None => data.push(0),
            Some((IpAddr::V4(address), prefix)) => {
                data.extend([4, prefix]);
                data.extend(address.octets());
            }
            Some((IpAddr::V6(address), prefix)) => {
                data.extend([6, prefix]);
                data.extend(address.octets());
            }
        }
        data.extend(self.name.as_bytes());
        data
    }

    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        let (&[c1, c2, t1, t2, flags, family], rest) = data.split_first_chunk()?;
        let (client_subnet, name) = match family {
            0 => (None, rest),
            4 => {
                let (&prefix, rest) = rest.split_first()?;
                let (address, rest) = rest.split_first_chunk::<4>()?;
                (Some((IpAddr::from(*address), prefix)), rest)
            }
            6 => {
                let (&prefix, rest) = rest.split_first()?;
                let (address, rest) = rest.split_first_chunk::<16>()?;
                (Some((IpAddr::from(*address), prefix)), rest)
            }
            _ => return None,
        };
        Some(Self {
            name: std::str::from_utf8(name).ok()?.into(),
            record_type: u16::from_be_bytes([t1, t2]).into(),
            class: u16::from_be_bytes([c1, c2]).into(),
            dnssec_ok: flags & 1 != 0,
            checking_disabled: flags & 2 != 0,
            client_subnet,
        })
    }
}
