//! PROXY protocol v1/v2 header parsing and encoding, without I/O.
//!
//! Spec: <https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>
//!
//! The parser is strict: anything malformed is an error, so that a caller can
//! close the connection rather than serve a client of unknown identity.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const V2_PREFIX_LEN: usize = 16;
const V1_PREFIX: &[u8] = b"PROXY ";
/// Longest v1 line allowed by the spec, including CRLF.
const V1_MAX_LEN: usize = 107;
/// Upper bound for the v2 address block plus TLVs. HAProxy sends far less; the
/// bound limits what an unauthenticated peer can make us buffer.
pub const V2_MAX_PAYLOAD: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u8,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The original client, or `None` if the header doesn't carry one: `LOCAL`
    /// connections (health checks), v1 `UNKNOWN` and v2 `UNSPEC`.
    pub source: Option<SocketAddr>,
    /// TLVs in wire order. Always empty for v1 and `LOCAL`.
    pub tlvs: Vec<Tlv>,
}

impl Header {
    /// The value of the first TLV of this type.
    pub fn tlv(&self, kind: u8) -> Option<&[u8]> {
        self.tlvs
            .iter()
            .find(|t| t.kind == kind)
            .map(|t| t.value.as_slice())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("connection does not start with a PROXY protocol header")]
    Missing,
    #[error("malformed v1 header")]
    MalformedV1,
    #[error("unsupported version or command 0x{0:02x}")]
    VersionCommand(u8),
    #[error("unsupported address family or transport 0x{0:02x}")]
    Family(u8),
    #[error("v2 payload of {0} bytes is over the limit")]
    TooLong(usize),
    #[error("v2 payload is too short for its address family")]
    ShortAddress,
    #[error("malformed TLV")]
    MalformedTlv,
}

/// Parses the header at the start of `buf`.
///
/// Returns the header and its length, or `None` if more bytes are needed.
pub fn parse(buf: &[u8]) -> Result<Option<(Header, usize)>, Error> {
    if is_prefix(buf, V2_SIGNATURE) {
        return parse_v2(buf);
    }
    if is_prefix(buf, V1_PREFIX) {
        return parse_v1(buf);
    }
    Err(Error::Missing)
}

/// Whether `buf` starts with `expected`, or could once more bytes arrive.
fn is_prefix(buf: &[u8], expected: &[u8]) -> bool {
    buf.iter().zip(expected).all(|(a, b)| a == b)
}

fn parse_v1(buf: &[u8]) -> Result<Option<(Header, usize)>, Error> {
    let window = &buf[..buf.len().min(V1_MAX_LEN)];
    let Some(end) = window.windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= V1_MAX_LEN {
            Err(Error::MalformedV1)
        } else {
            Ok(None)
        };
    };
    let line = std::str::from_utf8(&buf[..end]).map_err(|_| Error::MalformedV1)?;
    let fields: Vec<&str> = line.split(' ').collect();
    let source = match fields.as_slice() {
        ["PROXY", "UNKNOWN", ..] => None,
        ["PROXY", family, src, dst, src_port, dst_port] => {
            let src = v1_ip(family, src)?;
            v1_ip(family, dst)?;
            v1_port(dst_port)?;
            Some(SocketAddr::new(src, v1_port(src_port)?))
        }
        _ => return Err(Error::MalformedV1),
    };
    let header = Header {
        source,
        tlvs: Vec::new(),
    };
    Ok(Some((header, end + 2)))
}

fn v1_ip(family: &str, addr: &str) -> Result<IpAddr, Error> {
    match family {
        "TCP4" => addr.parse::<Ipv4Addr>().map(IpAddr::V4).ok(),
        "TCP6" => addr.parse::<Ipv6Addr>().map(IpAddr::V6).ok(),
        _ => None,
    }
    .map(|ip| ip.to_canonical())
    .ok_or(Error::MalformedV1)
}

fn v1_port(port: &str) -> Result<u16, Error> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::MalformedV1);
    }
    port.parse().map_err(|_| Error::MalformedV1)
}

fn parse_v2(buf: &[u8]) -> Result<Option<(Header, usize)>, Error> {
    if buf.len() < V2_PREFIX_LEN {
        return Ok(None);
    }
    let local = match buf[12] {
        0x20 => true,
        0x21 => false,
        other => return Err(Error::VersionCommand(other)),
    };
    let payload_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if payload_len > V2_MAX_PAYLOAD {
        return Err(Error::TooLong(payload_len));
    }
    let total = V2_PREFIX_LEN + payload_len;
    let Some(payload) = buf.get(V2_PREFIX_LEN..total) else {
        return Ok(None);
    };
    if local {
        // The spec requires the receiver to ignore everything else here.
        let header = Header {
            source: None,
            tlvs: Vec::new(),
        };
        return Ok(Some((header, total)));
    }

    let (source, tlvs) = match buf[13] {
        0x00 => (None, payload),
        0x11 => {
            let (addr, rest) = payload
                .split_first_chunk::<12>()
                .ok_or(Error::ShortAddress)?;
            let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
            let port = u16::from_be_bytes([addr[8], addr[9]]);
            (Some(SocketAddr::new(ip.into(), port)), rest)
        }
        0x21 => {
            let (addr, rest) = payload
                .split_first_chunk::<36>()
                .ok_or(Error::ShortAddress)?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&addr[..16]);
            let port = u16::from_be_bytes([addr[32], addr[33]]);
            // An IPv4-mapped address must be the same client as its IPv4 form.
            let ip = IpAddr::from(ip).to_canonical();
            (Some(SocketAddr::new(ip, port)), rest)
        }
        other => return Err(Error::Family(other)),
    };
    let header = Header {
        source,
        tlvs: parse_tlvs(tlvs)?,
    };
    Ok(Some((header, total)))
}

fn parse_tlvs(mut buf: &[u8]) -> Result<Vec<Tlv>, Error> {
    let mut tlvs = Vec::new();
    while !buf.is_empty() {
        let ([kind, hi, lo], rest) = buf.split_first_chunk::<3>().ok_or(Error::MalformedTlv)?;
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        let (value, rest) = rest.split_at_checked(len).ok_or(Error::MalformedTlv)?;
        tlvs.push(Tlv {
            kind: *kind,
            value: value.to_vec(),
        });
        buf = rest;
    }
    Ok(tlvs)
}

/// PROXY protocol v2 TLV that carries the tenant code. HAProxy sets it with
/// `set-proxy-v2-tlv-fmt(0xE1)`.
pub const TENANT_TLV: u8 = 0xE1;

/// Encodes a v2 `PROXY` header for a TCP client, as HAProxy's `send-proxy-v2`
/// does. If the families differ, both addresses are sent as IPv6.
pub fn encode_v2(
    source: SocketAddr,
    destination: SocketAddr,
    tlvs: &[Tlv],
) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    let family = match (source.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            payload.extend(src.octets());
            payload.extend(dst.octets());
            0x11
        }
        (src, dst) => {
            payload.extend(v6(src).octets());
            payload.extend(v6(dst).octets());
            0x21
        }
    };
    payload.extend(source.port().to_be_bytes());
    payload.extend(destination.port().to_be_bytes());
    for tlv in tlvs {
        let len = u16::try_from(tlv.value.len()).map_err(|_| Error::TooLong(tlv.value.len()))?;
        payload.push(tlv.kind);
        payload.extend(len.to_be_bytes());
        payload.extend(&tlv.value);
    }
    if payload.len() > V2_MAX_PAYLOAD {
        return Err(Error::TooLong(payload.len()));
    }
    let mut out = V2_SIGNATURE.to_vec();
    out.extend([0x21, family]);
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(payload);
    Ok(out)
}

fn v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn tlv(kind: u8, value: &[u8]) -> Tlv {
        Tlv {
            kind,
            value: value.to_vec(),
        }
    }

    fn sample() -> Vec<u8> {
        encode_v2(
            addr("203.0.113.9:4242"),
            addr("10.0.0.1:5301"),
            &[tlv(0x02, b"dns.example"), tlv(0xE1, b"acme")],
        )
        .unwrap()
    }

    #[test]
    fn v2_ipv4_with_tlvs() {
        let mut wire = sample();
        let len = wire.len();
        wire.extend(b"query bytes");
        let (header, used) = parse(&wire).unwrap().unwrap();
        assert_eq!(used, len);
        assert_eq!(header.source, Some(addr("203.0.113.9:4242")));
        assert_eq!(header.tlv(0xE1), Some(&b"acme"[..]));
        assert_eq!(header.tlv(0xE2), None);
    }

    // Bytes written out by hand, so the parser isn't only tested against the
    // encoder of this crate.
    #[test]
    fn v2_fixed_bytes() {
        let wire = [
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11,
            0x00, 0x11, 192, 0, 2, 7, 10, 0, 0, 1, 0x1f, 0x90, 0x14, 0xb5, 0xE1, 0x00, 0x02, b'a',
            b'b',
        ];
        let (header, used) = parse(&wire).unwrap().unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(header.source, Some(addr("192.0.2.7:8080")));
        assert_eq!(header.tlvs, vec![tlv(0xE1, b"ab")]);
    }

    #[test]
    fn v2_ipv6_and_mapped() {
        let wire = encode_v2(addr("[2001:db8::1]:1"), addr("[::1]:2"), &[]).unwrap();
        let (header, _) = parse(&wire).unwrap().unwrap();
        assert_eq!(header.source, Some(addr("[2001:db8::1]:1")));

        let wire = encode_v2(addr("192.0.2.1:1"), addr("[::1]:2"), &[]).unwrap();
        let (header, _) = parse(&wire).unwrap().unwrap();
        assert_eq!(header.source, Some(addr("192.0.2.1:1")));
    }

    #[test]
    fn every_truncation_asks_for_more() {
        for wire in [sample(), b"PROXY TCP4 192.0.2.1 10.0.0.1 1 2\r\n".to_vec()] {
            for n in 0..wire.len() {
                assert_eq!(parse(&wire[..n]), Ok(None), "at {n} bytes");
            }
        }
    }

    #[test]
    fn local_ignores_addresses_and_tlvs() {
        let mut wire = sample();
        wire[12] = 0x20;
        let (header, used) = parse(&wire).unwrap().unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(header.source, None);
        assert!(header.tlvs.is_empty());
    }

    #[test]
    fn v1() {
        let (header, used) = parse(b"PROXY TCP6 2001:db8::1 ::1 99 53\r\nrest")
            .unwrap()
            .unwrap();
        assert_eq!(used, 34);
        assert_eq!(header.source, Some(addr("[2001:db8::1]:99")));
        let (header, _) = parse(b"PROXY UNKNOWN\r\n").unwrap().unwrap();
        assert_eq!(header.source, None);
    }

    #[test]
    fn rejects_malformed() {
        let v1: [&[u8]; 6] = [
            b"PROXY TCP4 2001:db8::1 ::1 1 2\r\n",
            b"PROXY TCP4 192.0.2.1 10.0.0.1 1\r\n",
            b"PROXY TCP4 192.0.2.1 10.0.0.1 +1 2\r\n",
            b"PROXY TCP4 192.0.2.1 10.0.0.1 70000 2\r\n",
            b"PROXY UDP4 192.0.2.1 10.0.0.1 1 2\r\n",
            b"PROXY \r\n",
        ];
        for wire in v1 {
            assert_eq!(parse(wire), Err(Error::MalformedV1));
        }
        assert_eq!(
            parse(&[b"PROXY ".as_slice(), &[b'x'; 200]].concat()),
            Err(Error::MalformedV1)
        );
        assert_eq!(parse(b"\x00\x1dplain dns"), Err(Error::Missing));
    }

    #[test]
    fn rejects_malformed_v2() {
        let edit = |index: usize, value: u8| {
            let mut wire = sample();
            wire[index] = value;
            parse(&wire)
        };
        assert_eq!(edit(12, 0x11), Err(Error::VersionCommand(0x11)));
        assert_eq!(edit(13, 0x31), Err(Error::Family(0x31)));
        assert_eq!(edit(14, 0xff), Err(Error::TooLong(0xff21)));
        // Declared payload shorter than an IPv4 address block.
        assert_eq!(edit(15, 4), Err(Error::ShortAddress));
        // The payload ends in the middle of a TLV.
        assert_eq!(edit(15, 12 + 5), Err(Error::MalformedTlv));
    }

    // A cheap stand-in for a fuzzer: no input may panic or claim to have used
    // more bytes than it was given.
    #[test]
    fn mutations_never_panic() {
        let base = sample();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..200_000 {
            let mut wire = base.clone();
            for _ in 0..3 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let index = (state as usize >> 8) % wire.len();
                wire[index] = state as u8;
            }
            if let Ok(Some((_, used))) = parse(&wire) {
                assert!(used <= wire.len());
            }
        }
    }
}
