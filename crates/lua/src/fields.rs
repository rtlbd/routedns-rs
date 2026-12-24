//! The fields of records and EDNS options, as scripts see them. Their names,
//! order and text forms are those of the Go library that RouteDNS uses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hickory_proto::rr::Name;

use Kind::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    U8,
    U16,
    U32,
    U48,
    U64,
    /// Numbers that are left out at the end if they are zero.
    OptionalU16,
    OptionalU32,
    Domain,
    /// With a length of one byte. Unusual characters are escaped.
    Text,
    /// As many as there are.
    Texts,
    /// All of these are the rest of the data.
    Hex,
    Base64,
    /// Bytes, which can be escaped when setting them.
    Octets,
    Raw,
    Bytes,
    Types,
    /// The previous field has the length.
    SizedHex,
    SizedBase32,
    V4,
    V6,
    /// Fits the family and prefix length, which come before it.
    Subnet,
    /// Number of the option itself, which isn't part of the data.
    Code,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Number(u64),
    Text(Vec<u8>),
    Texts(Vec<Vec<u8>>),
    Numbers(Vec<u16>),
    Address(Option<IpAddr>),
}

pub type Fields = &'static [(&'static str, Kind)];

pub struct OptionType {
    pub name: &'static str,
    pub code: u16,
    pub fields: Fields,
}

type Result<T> = std::result::Result<T, String>;

const TXT: Fields = &[("txt", Texts)];
const TARGET: Fields = &[("target", Domain)];
const DS: Fields = &[
    ("keytag", U16),
    ("algorithm", U8),
    ("digesttype", U8),
    ("digest", Hex),
];
const DNSKEY: Fields = &[
    ("flags", U16),
    ("protocol", U8),
    ("algorithm", U8),
    ("publickey", Base64),
];
const RRSIG: Fields = &[
    ("typecovered", U16),
    ("algorithm", U8),
    ("labels", U8),
    ("origttl", U32),
    ("expiration", U32),
    ("inception", U32),
    ("keytag", U16),
    ("signername", Domain),
    ("signature", Base64),
];
const NSEC: Fields = &[("nextdomain", Domain), ("typebitmap", Types)];
const TLSA: Fields = &[
    ("usage", U8),
    ("selector", U8),
    ("matchingtype", U8),
    ("certificate", Hex),
];

/// The fields of a type of records.
pub fn record_fields(rtype: u16) -> Fields {
    match rtype {
        1 => &[("a", V4)],
        2 => &[("ns", Domain)],
        3 => &[("md", Domain)],
        4 => &[("mf", Domain)],
        5 | 39 => TARGET,
        6 => &[
            ("ns", Domain),
            ("mbox", Domain),
            ("serial", U32),
            ("refresh", U32),
            ("retry", U32),
            ("expire", U32),
            ("minttl", U32),
        ],
        7 => &[("mb", Domain)],
        8 => &[("mg", Domain)],
        9 => &[("mr", Domain)],
        10 => &[("data", Raw)],
        12 | 23 => &[("ptr", Domain)],
        13 => &[("cpu", Text), ("os", Text)],
        14 => &[("rmail", Domain), ("email", Domain)],
        15 => &[("preference", U16), ("mx", Domain)],
        16 | 99 | 258 | 261 => TXT,
        17 => &[("mbox", Domain), ("txt", Domain)],
        18 => &[("subtype", U16), ("hostname", Domain)],
        19 => &[("psdnaddress", Text)],
        20 => &[("address", Text), ("subaddress", Text)],
        21 => &[("preference", U16), ("host", Domain)],
        24 | 46 => RRSIG,
        25 | 48 | 57 | 60 => DNSKEY,
        26 => &[("preference", U16), ("map822", Domain), ("mapx400", Domain)],
        27 => &[("longitude", Text), ("latitude", Text), ("altitude", Text)],
        28 => &[("aaaa", V6)],
        29 => &[
            ("version", U8),
            ("size", U8),
            ("horizpre", U8),
            ("vertpre", U8),
            ("latitude", U32),
            ("longitude", U32),
            ("altitude", U32),
        ],
        30 | 47 => NSEC,
        31 => &[("endpoint", Hex)],
        32 => &[("locator", Hex)],
        33 => &[
            ("priority", U16),
            ("weight", U16),
            ("port", U16),
            ("target", Domain),
        ],
        35 => &[
            ("order", U16),
            ("preference", U16),
            ("flags", Text),
            ("service", Text),
            ("regexp", Text),
            ("replacement", Domain),
        ],
        36 => &[("preference", U16), ("exchanger", Domain)],
        37 => &[
            ("type", U16),
            ("keytag", U16),
            ("algorithm", U8),
            ("certificate", Base64),
        ],
        43 | 59 | 32768 | 32769 => DS,
        44 => &[("algorithm", U8), ("type", U8), ("fingerprint", Hex)],
        49 => &[("digest", Base64)],
        50 => &[
            ("hash", U8),
            ("flags", U8),
            ("iterations", U16),
            ("saltlength", U8),
            ("salt", SizedHex),
            ("hashlength", U8),
            ("nextdomain", SizedBase32),
            ("typebitmap", Types),
        ],
        51 => &[
            ("hash", U8),
            ("flags", U8),
            ("iterations", U16),
            ("saltlength", U8),
            ("salt", SizedHex),
        ],
        52 | 53 => TLSA,
        56 => &[("zsdata", Texts)],
        58 => &[("previousname", Domain), ("nextname", Domain)],
        61 => &[("publickey", Base64)],
        62 => &[("serial", U32), ("flags", U16), ("typebitmap", Types)],
        63 => &[
            ("serial", U32),
            ("scheme", U8),
            ("hash", U8),
            ("digest", Hex),
        ],
        100 => &[("uinfo", Text)],
        101 => &[("uid", U32)],
        102 => &[("gid", U32)],
        104 => &[("preference", U16), ("nodeid", U64)],
        105 => &[("preference", U16), ("locator32", V4)],
        106 => &[("preference", U16), ("locator64", U64)],
        107 => &[("preference", U16), ("fqdn", Domain)],
        108 => &[("address", U48)],
        109 => &[("address", U64)],
        128 => &[],
        256 => &[("priority", U16), ("weight", U16), ("target", Octets)],
        257 => &[("flag", U8), ("tag", Text), ("value", Octets)],
        // The parameters are as they are sent.
        64 | 65 => &[("priority", U16), ("target", Domain), ("value", Raw)],
        _ => &[("rdata", Hex)],
    }
}

/// For options that aren't in [`OPTIONS`].
pub static LOCAL: OptionType = option("EDNS0_LOCAL", 0, &[("code", Code), ("data", Raw)]);

/// The fields are also the arguments of `new`.
pub static OPTIONS: &[OptionType] = &[
    option(
        "EDNS0_LLQ",
        1,
        &[
            ("version", U16),
            ("opcode", U16),
            ("error", U16),
            ("id", U64),
            ("leaselife", U32),
        ],
    ),
    option("EDNS0_UL", 2, &[("lease", U32), ("keylease", OptionalU32)]),
    option("EDNS0_NSID", 3, &[("nsid", Hex)]),
    option("EDNS0_ESU", 4, &[("uri", Raw)]),
    option("EDNS0_DAU", 5, &[("algcode", Bytes)]),
    option("EDNS0_DHU", 6, &[("algcode", Bytes)]),
    option("EDNS0_N3U", 7, &[("algcode", Bytes)]),
    option(
        "EDNS0_SUBNET",
        8,
        &[
            ("family", U16),
            ("sourcenetmask", U8),
            ("sourcescope", U8),
            ("address", Subnet),
        ],
    ),
    option("EDNS0_EXPIRE", 9, &[("expire", U32)]),
    option("EDNS0_COOKIE", 10, &[("cookie", Hex)]),
    option("EDNS0_TCP_KEEPALIVE", 11, &[("timeout", OptionalU16)]),
    option("EDNS0_PADDING", 12, &[("padding", Raw)]),
    option("EDNS0_EDE", 15, &[("infocode", U16), ("extratext", Raw)]),
];

const fn option(name: &'static str, code: u16, fields: Fields) -> OptionType {
    OptionType { name, code, fields }
}

/// What numbers are called in scripts, after `Type`.
pub const TYPES: &[(&str, u16)] = &[
    ("None", 0),
    ("A", 1),
    ("NS", 2),
    ("MD", 3),
    ("MF", 4),
    ("CNAME", 5),
    ("SOA", 6),
    ("MB", 7),
    ("MG", 8),
    ("MR", 9),
    ("NULL", 10),
    ("PTR", 12),
    ("HINFO", 13),
    ("MINFO", 14),
    ("MX", 15),
    ("TXT", 16),
    ("RP", 17),
    ("AFSDB", 18),
    ("X25", 19),
    ("ISDN", 20),
    ("RT", 21),
    ("NSAP-PTR", 23),
    ("SIG", 24),
    ("KEY", 25),
    ("PX", 26),
    ("GPOS", 27),
    ("AAAA", 28),
    ("LOC", 29),
    ("NXT", 30),
    ("EID", 31),
    ("NIMLOC", 32),
    ("SRV", 33),
    ("ATMA", 34),
    ("NAPTR", 35),
    ("KX", 36),
    ("CERT", 37),
    ("DNAME", 39),
    ("OPT", 41),
    ("APL", 42),
    ("DS", 43),
    ("SSHFP", 44),
    ("IPSECKEY", 45),
    ("RRSIG", 46),
    ("NSEC", 47),
    ("DNSKEY", 48),
    ("DHCID", 49),
    ("NSEC3", 50),
    ("NSEC3PARAM", 51),
    ("TLSA", 52),
    ("SMIMEA", 53),
    ("HIP", 55),
    ("NINFO", 56),
    ("RKEY", 57),
    ("TALINK", 58),
    ("CDS", 59),
    ("CDNSKEY", 60),
    ("OPENPGPKEY", 61),
    ("CSYNC", 62),
    ("ZONEMD", 63),
    ("SVCB", 64),
    ("HTTPS", 65),
    ("SPF", 99),
    ("UINFO", 100),
    ("UID", 101),
    ("GID", 102),
    ("UNSPEC", 103),
    ("NID", 104),
    ("L32", 105),
    ("L64", 106),
    ("LP", 107),
    ("EUI48", 108),
    ("EUI64", 109),
    ("NXNAME", 128),
    ("TKEY", 249),
    ("TSIG", 250),
    ("IXFR", 251),
    ("AXFR", 252),
    ("MAILB", 253),
    ("MAILA", 254),
    ("ANY", 255),
    ("URI", 256),
    ("CAA", 257),
    ("AVC", 258),
    ("AMTRELAY", 260),
    ("RESINFO", 261),
    ("TA", 32768),
    ("DLV", 32769),
    ("Reserved", 65535),
];

/// After `Class`.
pub const CLASSES: &[(&str, u16)] = &[
    ("IN", 1),
    ("CS", 2),
    ("CH", 3),
    ("HS", 4),
    ("NONE", 254),
    ("ANY", 255),
];

/// After `Rcode`.
pub const RCODES: &[(&str, u16)] = &[
    ("NOERROR", 0),
    ("FORMERR", 1),
    ("SERVFAIL", 2),
    ("NXDOMAIN", 3),
    ("NOTIMP", 4),
    ("REFUSED", 5),
    ("YXDOMAIN", 6),
    ("YXRRSET", 7),
    ("NXRRSET", 8),
    ("NOTAUTH", 9),
    ("NOTZONE", 10),
    ("DSOTYPENI", 11),
    ("BADSIG", 16),
    ("BADVERS", 16),
    ("BADKEY", 17),
    ("BADTIME", 18),
    ("BADMODE", 19),
    ("BADNAME", 20),
    ("BADALG", 21),
    ("BADTRUNC", 22),
    ("BADCOOKIE", 23),
];

impl Kind {
    pub fn default(self) -> Value {
        match self {
            U8 | U16 | U32 | U48 | U64 | OptionalU16 | OptionalU32 | Code => Value::Number(0),
            Domain | Text | Hex | Base64 | Octets | Raw | SizedHex | SizedBase32 => {
                Value::Text(Vec::new())
            }
            Texts => Value::Texts(Vec::new()),
            Bytes | Types => Value::Numbers(Vec::new()),
            V4 | V6 | Subnet => Value::Address(None),
        }
    }

    /// The highest number that a field, or each of its elements, can have.
    pub fn max(self) -> u64 {
        match self {
            U8 | Bytes => u8::MAX.into(),
            U32 | OptionalU32 => u32::MAX.into(),
            U48 => (1 << 48) - 1,
            U64 => u64::MAX,
            _ => u16::MAX.into(),
        }
    }
}

/// Reads data. Fields that are missing at the end have their default, as some
/// may be left out.
pub fn decode(fields: Fields, code: u16, mut wire: &[u8]) -> Result<Vec<Value>> {
    let mut values = Vec::with_capacity(fields.len());
    for (name, kind) in fields {
        let value = if wire.is_empty() && *kind != Code {
            Some(kind.default())
        } else {
            decode_one(*kind, code, &values, &mut wire)
        };
        values.push(value.ok_or_else(|| format!("{name} is invalid"))?);
    }
    Ok(values)
}

fn decode_one(kind: Kind, code: u16, before: &[Value], wire: &mut &[u8]) -> Option<Value> {
    let number = |wire: &mut &[u8], len| {
        let bytes = take(wire, len)?.iter();
        Some(bytes.fold(0, |number, byte| number << 8 | u64::from(*byte)))
    };
    let text = |text: String| Value::Text(text.into_bytes());
    Some(match kind {
        U8 => Value::Number(number(wire, 1)?),
        U16 | OptionalU16 => Value::Number(number(wire, 2)?),
        U32 | OptionalU32 => Value::Number(number(wire, 4)?),
        U48 => Value::Number(number(wire, 6)?),
        U64 => Value::Number(number(wire, 8)?),
        Code => Value::Number(code.into()),
        Domain => {
            let mut labels = Vec::new();
            loop {
                let len = number(wire, 1)? as usize;
                // There are no pointers, since names were written without them.
                match len {
                    0 => break,
                    1..=63 => labels.push(take(wire, len)?),
                    _ => return None,
                }
            }
            text(name_text(labels.into_iter()))
        }
        Text => {
            let len = number(wire, 1)? as usize;
            Value::Text(escape(take(wire, len)?, b"\"\\"))
        }
        Texts => {
            let mut texts = Vec::new();
            while !wire.is_empty() {
                let len = number(wire, 1)? as usize;
                texts.push(escape(take(wire, len)?, b"\"\\"));
            }
            Value::Texts(texts)
        }
        Hex => text(to_hex(std::mem::take(wire))),
        Base64 => text(STANDARD.encode(std::mem::take(wire))),
        Octets | Raw => Value::Text(std::mem::take(wire).into()),
        Bytes => {
            let bytes = std::mem::take(wire).iter();
            Value::Numbers(bytes.map(|b| u16::from(*b)).collect())
        }
        SizedHex => text(to_hex(take(wire, size(before)?)?)),
        SizedBase32 => text(to_base32(take(wire, size(before)?)?)),
        Types => {
            let mut types = Vec::new();
            while !wire.is_empty() {
                let window = number(wire, 1)? as u16;
                let len = number(wire, 1)? as usize;
                for (index, byte) in (0u16..).zip(take(wire, len)?) {
                    let bits = (0..8).filter(|bit| byte & (0x80 >> bit) != 0);
                    types.extend(bits.map(|bit| window << 8 | (index * 8 + bit)));
                }
            }
            Value::Numbers(types)
        }
        V4 => {
            let bytes: [u8; 4] = take(wire, 4)?.try_into().ok()?;
            Value::Address(Some(Ipv4Addr::from(bytes).into()))
        }
        V6 => {
            let bytes: [u8; 16] = take(wire, 16)?.try_into().ok()?;
            Value::Address(Some(Ipv6Addr::from(bytes).into()))
        }
        Subnet => {
            let bytes = std::mem::take(wire);
            let mut all = [0; 16];
            all.get_mut(..bytes.len())?.copy_from_slice(bytes);
            let address = match before.first() {
                Some(Value::Number(2)) => Ipv6Addr::from(all).into(),
                _ => Ipv4Addr::new(all[0], all[1], all[2], all[3]).into(),
            };
            Value::Address(Some(address))
        }
    })
}

/// The number before the last value.
fn size(before: &[Value]) -> Option<usize> {
    match before.last() {
        Some(Value::Number(size)) => usize::try_from(*size).ok(),
        _ => None,
    }
}

fn take<'a>(wire: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (bytes, rest) = wire.split_at_checked(len)?;
    *wire = rest;
    Some(bytes)
}

pub fn encode(fields: Fields, values: &[Value]) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    for (index, (name, kind)) in fields.iter().enumerate() {
        encode_one(*kind, &values[index], &values[..index], &mut wire)
            .map_err(|error| format!("{name} {error}"))?;
    }
    Ok(wire)
}

fn encode_one(kind: Kind, value: &Value, before: &[Value], wire: &mut Vec<u8>) -> Result<()> {
    match (kind, value) {
        (Code, _) => {}
        (OptionalU16 | OptionalU32, Value::Number(0)) => {}
        (_, Value::Number(number)) => {
            let len = match kind {
                U8 => 1,
                U32 | OptionalU32 => 4,
                U48 => 6,
                U64 => 8,
                _ => 2,
            };
            wire.extend(&number.to_be_bytes()[8 - len..]);
        }
        (Domain, Value::Text(text)) => {
            for label in labels(text)? {
                wire.push(label.len() as u8);
                wire.extend(label);
            }
            wire.push(0);
        }
        (Text, Value::Text(text)) => push_text(text, wire)?,
        (_, Value::Texts(texts)) => {
            // At least one is needed.
            if texts.is_empty() {
                wire.push(0);
            }
            for text in texts {
                push_text(text, wire)?;
            }
        }
        (Hex, Value::Text(text)) => wire.extend(from_hex(text).ok_or("isn't hexadecimal")?),
        (Base64, Value::Text(text)) => {
            wire.extend(STANDARD.decode(text).map_err(|_| "isn't base64")?);
        }
        (Octets, Value::Text(text)) => wire.extend(unescape(text)),
        (SizedHex | SizedBase32, Value::Text(text)) => {
            let bytes = match kind {
                _ if text == b"-" => Vec::new(),
                SizedHex => from_hex(text).ok_or("isn't hexadecimal")?,
                _ => from_base32(text).ok_or("isn't base32")?,
            };
            if size(before) != Some(bytes.len()) {
                return Err(format!("has {} bytes, not what is set", bytes.len()));
            }
            wire.extend(bytes);
        }
        (_, Value::Text(text)) => wire.extend(text),
        (Types, Value::Numbers(types)) => {
            let mut types = types.clone();
            types.sort_unstable();
            for window in types.chunk_by(|a, b| a >> 8 == b >> 8) {
                let mut bitmap = [0; 32];
                for rtype in window {
                    bitmap[usize::from(rtype & 0xff) / 8] |= 0x80 >> (rtype % 8);
                }
                let last = window[window.len() - 1];
                let len = usize::from(last & 0xff) / 8 + 1;
                wire.extend([(last >> 8) as u8, len as u8]);
                wire.extend(&bitmap[..len]);
            }
        }
        (_, Value::Numbers(bytes)) => wire.extend(bytes.iter().map(|byte| *byte as u8)),
        (Subnet, Value::Address(address)) => {
            let [Value::Number(family), Value::Number(prefix), _] = before else {
                return Err("has no family".into());
            };
            let bytes: Vec<u8> = match (family, address) {
                (0, _) if *prefix == 0 => return Ok(()),
                (1, Some(IpAddr::V4(ip))) => ip.octets().into(),
                (2, Some(IpAddr::V6(ip))) => ip.octets().into(),
                _ => return Err("doesn't fit the family".into()),
            };
            let prefix = *prefix as usize;
            let len = prefix.div_ceil(8);
            if len > bytes.len() {
                return Err("is shorter than sourcenetmask".into());
            }
            wire.extend(&bytes[..len]);
            if !prefix.is_multiple_of(8)
                && let Some(last) = wire.last_mut()
            {
                *last &= 0xff << (8 - prefix % 8);
            }
        }
        (_, Value::Address(address)) => match address {
            None => return Err("is missing".into()),
            Some(IpAddr::V4(ip)) => wire.extend(ip.octets()),
            Some(IpAddr::V6(ip)) => wire.extend(ip.octets()),
        },
    }
    Ok(())
}

fn push_text(text: &[u8], wire: &mut Vec<u8>) -> Result<()> {
    let bytes = unescape(text);
    let len = u8::try_from(bytes.len()).map_err(|_| "has more than 255 bytes")?;
    wire.push(len);
    wire.extend(bytes);
    Ok(())
}

fn name_text<'a>(labels: impl Iterator<Item = &'a [u8]>) -> String {
    let mut text = Vec::new();
    for label in labels {
        text.extend(escape(label, b". '@;()\"\\"));
        text.push(b'.');
    }
    if text.is_empty() {
        text.push(b'.');
    }
    String::from_utf8(text).expect("everything else is escaped")
}

pub fn name_to_text(name: &Name) -> String {
    name_text(name.iter())
}

/// The dot at the end can be left out.
pub fn name_from_text(text: &[u8]) -> Result<Name> {
    let mut name = Name::from_labels(labels(text)?).map_err(|error| error.to_string())?;
    name.set_fqdn(true);
    Ok(name)
}

fn labels(text: &[u8]) -> Result<Vec<Vec<u8>>> {
    let fail = |reason: &str| Err(format!("{:?} {reason}", String::from_utf8_lossy(text)));
    if text == b"." {
        return Ok(Vec::new());
    }
    let mut labels = Vec::new();
    let mut label = Vec::new();
    let mut rest = text;
    while let Some((byte, escaped)) = next_byte(&mut rest) {
        if byte == b'.' && !escaped {
            labels.push(std::mem::take(&mut label));
        } else {
            label.push(byte);
        }
    }
    if !label.is_empty() {
        labels.push(label);
    }
    if labels.is_empty() || labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return fail("isn't a valid name");
    }
    if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 254 {
        return fail("is too long for a name");
    }
    Ok(labels)
}

/// The next byte, and whether it was escaped with `\X` or `\DDD`.
fn next_byte(rest: &mut &[u8]) -> Option<(u8, bool)> {
    let (first, after) = rest.split_first()?;
    *rest = after;
    if *first != b'\\' {
        return Some((*first, false));
    }
    if let Some((digits, after)) = rest.split_first_chunk::<3>()
        && digits.iter().all(u8::is_ascii_digit)
    {
        let value = digits.iter().fold(0, |n, d| n * 10 + u16::from(d - b'0'));
        *rest = after;
        return Some((value as u8, true));
    }
    let (next, after) = rest.split_first()?;
    *rest = after;
    Some((*next, true))
}

fn unescape(mut text: &[u8]) -> Vec<u8> {
    let next = || next_byte(&mut text).map(|(byte, _)| byte);
    std::iter::from_fn(next).collect()
}

fn escape(bytes: &[u8], special: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(bytes.len());
    for byte in bytes {
        match byte {
            _ if special.contains(byte) => text.extend([b'\\', *byte]),
            b' '..=b'~' => text.push(*byte),
            _ => text.extend(format!("\\{byte:03}").bytes()),
        }
    }
    text
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let (pairs, []) = text.as_chunks::<2>() else {
        return None;
    };
    let pairs = pairs.iter();
    pairs
        .map(|[high, low]| Some((digit(*high)? << 4 | digit(*low)?) as u8))
        .collect()
}

/// With the digits of hexadecimal first, and without padding.
fn to_base32(bytes: &[u8]) -> String {
    let chunk = |chunk: &[u8]| {
        let mut all = [0; 8];
        all[3..3 + chunk.len()].copy_from_slice(chunk);
        let number = u64::from_be_bytes(all);
        let digits = (chunk.len() * 8).div_ceil(5);
        (0..digits).map(move |i| {
            b"0123456789ABCDEFGHIJKLMNOPQRSTUV"[(number >> (35 - 5 * i)) as usize & 31]
        })
    };
    let digits = bytes.chunks(5).flat_map(chunk);
    digits.map(char::from).collect()
}

fn from_base32(text: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for chunk in text.chunks(8) {
        if matches!(chunk.len(), 1 | 3 | 6) {
            return None;
        }
        let mut number = 0;
        for digit in chunk {
            number = number << 5 | u64::from(char::from(*digit).to_digit(32)?);
        }
        number <<= 5 * (8 - chunk.len());
        bytes.extend(&number.to_be_bytes()[3..][..chunk.len() * 5 / 8]);
    }
    Some(bytes)
}
