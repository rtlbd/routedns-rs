//! Records written as in a zone file.

use anyhow::{Context, bail};
use hickory_proto::rr::rdata::HINFO;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

const DEFAULT_TTL: u32 = 3600;

pub fn class(text: &str) -> Option<DNSClass> {
    Some(match text.to_ascii_uppercase().as_str() {
        "IN" | "INET" => DNSClass::IN,
        "CH" => DNSClass::CH,
        "HS" => DNSClass::HS,
        "NONE" => DNSClass::NONE,
        "ANY" => DNSClass::ANY,
        _ => return None,
    })
}

fn record_type(text: &str) -> Option<RecordType> {
    text.to_ascii_uppercase().parse().ok()
}

/// Takes the next word off the front.
fn word<'a>(text: &mut &'a str) -> Option<&'a str> {
    let trimmed = text.trim_start();
    let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let (word, rest) = trimmed.split_at(end);
    *text = rest;
    (!word.is_empty()).then_some(word)
}

/// Parses `[name] [ttl] [class] type data`. The name can only be left out in
/// front of the class.
pub(crate) fn parse(text: &str) -> anyhow::Result<Record> {
    let error = || format!("invalid record {text:?}");
    let mut rest = text;
    let mut name = Name::root();
    let mut ahead = text;
    let nameless = word(&mut ahead).is_some_and(|w| class(w).is_some())
        && word(&mut ahead).is_some_and(|w| record_type(w).is_some());
    if !nameless {
        let owner = word(&mut rest).with_context(error)?;
        name = Name::from_ascii(owner).with_context(error)?;
        name.set_fqdn(true);
    }
    let mut ttl = DEFAULT_TTL;
    let mut dns_class = DNSClass::IN;
    let record_type = loop {
        let word = word(&mut rest).with_context(error)?;
        if let Ok(number) = word.parse() {
            ttl = number;
        } else if let Some(class) = class(word) {
            dns_class = class;
        } else {
            break record_type(word).with_context(error)?;
        }
    };
    let mut record = Record::from_rdata(name, ttl, data(record_type, rest).with_context(error)?);
    record.dns_class = dns_class;
    Ok(record)
}

fn data(record_type: RecordType, text: &str) -> anyhow::Result<RData> {
    let text = text.trim();
    // Everything after the first word is the second field, also without quotes.
    if record_type == RecordType::HINFO && !text.contains('"') {
        let Some((cpu, os)) = text.split_once(char::is_whitespace) else {
            bail!("expected two fields");
        };
        return Ok(RData::HINFO(HINFO::new(cpu.into(), os.trim().into())));
    }
    Ok(RData::try_from_str(record_type, text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_records() {
        for (text, expected) in [
            ("IN A 1.2.3.4", ". 3600 IN A 1.2.3.4"),
            (
                "domain.com. 18000 IN NS ns1.domain.com.",
                "domain.com. 18000 IN NS ns1.domain.com.",
            ),
            ("a.test IN 60 AAAA ::1", "a.test. 60 IN AAAA ::1"),
            ("a.test. A 192.0.2.1", "a.test. 3600 IN A 192.0.2.1"),
            (
                "IN MX 10 smtp.acme.test.",
                ". 3600 IN MX 10 smtp.acme.test.",
            ),
        ] {
            let record = parse(text).unwrap_or_else(|e| panic!("{e:#}"));
            let text = record.to_string();
            assert_eq!(text, expected);
        }
        let record = parse("in. 5 CH TXT \"two words\" x").unwrap();
        assert_eq!((record.ttl, record.dns_class), (5, DNSClass::CH));
        let RData::TXT(text) = record.data else {
            panic!("wrong type");
        };
        assert_eq!(
            text.txt_data.iter().map(|t| t.len()).collect::<Vec<_>>(),
            [9, 1]
        );
        let RData::HINFO(info) = parse("IN HINFO RFC8482 ANY obsoleted!").unwrap().data else {
            panic!("wrong type");
        };
        assert_eq!(&*info.os, b"ANY obsoleted!");
        for text in [
            "",
            "a.test.",
            "IN A",
            "a. IN A 1.2.3",
            "a. IN WHAT 1",
            "a. 1 IN",
        ] {
            assert!(parse(text).is_err(), "{text:?}");
        }
    }
}
