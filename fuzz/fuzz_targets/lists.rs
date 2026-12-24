//! Blocklists, which often come from other people.
#![no_main]

use std::net::Ipv4Addr;

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use libfuzzer_sys::fuzz_target;
use rdns_groups::{Format, List, NetworkFormat, Networks, Rules};

const FORMATS: [Format; 7] = [
    Format::Domain,
    Format::Subdomains,
    Format::Adblock,
    Format::AdblockAllow,
    Format::Regexp,
    Format::Mac,
    Format::Hosts,
];

fuzz_target!(|data: (u8, &str)| {
    let (format, text) = data;
    let lines = text.lines().count();
    let Some(format) = FORMATS.get(usize::from(format) % (FORMATS.len() + 1)) else {
        if let Ok((networks, invalid)) = Networks::parse(&NetworkFormat::Cidr, text.lines()) {
            assert!(networks.len() + invalid <= lines);
            let _ = networks.find(Ipv4Addr::LOCALHOST.into());
        }
        return;
    };
    let Ok((rules, _)) = Rules::parse(format, text.lines()) else {
        return;
    };
    // The names in the list are those that are most likely to match.
    let words = text.split(|c: char| !(c.is_alphanumeric() || ".-_".contains(c)));
    for word in words.chain(["www.example.com", "."]).take(20) {
        let Ok(name) = Name::from_ascii(word) else {
            continue;
        };
        for record_type in [RecordType::A, RecordType::PTR] {
            let mut query = Message::query();
            query.add_query(Query::query(name.clone(), record_type));
            let _ = rules.judge(&query);
        }
    }
});
