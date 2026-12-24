//! Sends the same queries to two resolvers and reports where they differ. It
//! speaks what HAProxy speaks to them: TCP with a PROXY v2 header and tenant.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use rdns_proxy_protocol::{Tlv, encode_v2};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Compare a candidate resolver with a baseline, query by query.
#[derive(Parser)]
struct Args {
    /// Resolver whose behaviour is right by definition.
    #[arg(long)]
    baseline: SocketAddr,
    #[arg(long)]
    candidate: SocketAddr,
    /// File with one `name [type]` per line; `#` starts a comment.
    #[arg(long)]
    queries: Option<PathBuf>,
    /// Also send malformed and unusual messages.
    #[arg(long)]
    protocol_cases: bool,
    /// Client address in the PROXY header.
    #[arg(long, default_value = "192.0.2.1:40000")]
    client: SocketAddr,
    #[arg(long, default_value = "ab-test")]
    tenant: String,
    /// Compare only response codes, for names whose records vary.
    #[arg(long)]
    rcode_only: bool,
    /// Seconds to wait for a response.
    #[arg(long, default_value_t = 5)]
    timeout: u64,
}

struct Case {
    name: String,
    /// Everything sent on the connection.
    wire: Vec<u8>,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let args = Args::parse();
    let mut cases = Vec::new();
    if let Some(path) = &args.queries {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        cases.extend(query_cases(&text, &proxy_header(&args)?)?);
    }
    if args.protocol_cases {
        cases.extend(protocol_cases(&proxy_header(&args)?)?);
    }
    if cases.is_empty() {
        bail!("nothing to compare: use --queries or --protocol-cases");
    }

    let mut different = 0;
    for case in &cases {
        let (baseline, candidate) = tokio::try_join!(
            exchange(args.baseline, case, &args),
            exchange(args.candidate, case, &args),
        )?;
        if baseline == candidate {
            println!("same  {}: {baseline}", case.name);
        } else {
            different += 1;
            println!("DIFF  {}", case.name);
            println!("        baseline:  {baseline}");
            println!("        candidate: {candidate}");
        }
    }
    println!("{} compared, {different} different", cases.len());
    Ok(ExitCode::from(u8::from(different > 0)))
}

fn proxy_header(args: &Args) -> anyhow::Result<Vec<u8>> {
    let tenant = Tlv {
        kind: 0xE1,
        value: args.tenant.clone().into_bytes(),
    };
    Ok(encode_v2(args.client, args.baseline, &[tenant])?)
}

fn query(name: &str, record_type: RecordType) -> anyhow::Result<Vec<u8>> {
    let mut message = Message::query();
    message.metadata.id = 0x4142;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name)?, record_type));
    Ok(message.to_vec()?)
}

fn frame(wire: &[u8]) -> Vec<u8> {
    [&(wire.len() as u16).to_be_bytes(), wire].concat()
}

fn query_cases(text: &str, header: &[u8]) -> anyhow::Result<Vec<Case>> {
    let mut cases = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let record_type = fields.next().unwrap_or("A").to_uppercase();
        let wire = RecordType::from_str(&record_type)
            .map_err(anyhow::Error::from)
            .and_then(|record_type| query(&format!("{}.", name.trim_end_matches('.')), record_type))
            .with_context(|| format!("line {}", index + 1))?;
        cases.push(Case {
            name: format!("{name} {record_type}"),
            wire: [header, &frame(&wire)].concat(),
        });
    }
    Ok(cases)
}

fn protocol_cases(header: &[u8]) -> anyhow::Result<Vec<Case>> {
    let valid = query("Example.COM.", RecordType::A)?;
    let edit = |edits: &[(usize, u8)]| {
        let mut wire = valid.clone();
        for (index, value) in edits {
            wire[*index] = *value;
        }
        [header, &frame(&wire)].concat()
    };
    // An empty OPT record: root name, type 41, 1232 bytes of UDP payload.
    let mut edns = valid.clone();
    edns[11] = 1;
    edns.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    let mut local = header.to_vec();
    local[12] = 0x20;
    let v1 = b"PROXY TCP4 192.0.2.1 10.0.0.1 40000 5301\r\n";

    let cases = [
        ("mixed case name", edit(&[])),
        ("EDNS", [header, &frame(&edns)].concat()),
        ("recursion not desired", edit(&[(2, 0)])),
        ("opcode NOTIFY", edit(&[(2, 0x21)])),
        ("opcode UPDATE", edit(&[(2, 0x29)])),
        ("no question", edit(&[(5, 0)])),
        ("two questions", edit(&[(5, 2)])),
        ("two answers", edit(&[(7, 2)])),
        ("three additional records", edit(&[(11, 3)])),
        ("truncated name", edit(&[(12, 63)])),
        ("message is a response", edit(&[(2, 0x81)])),
        ("message is too short", [header, &frame(b"short")].concat()),
        ("PROXY v1", [&v1[..], &frame(&valid)].concat()),
        ("PROXY LOCAL", [&local[..], &frame(&valid)].concat()),
        ("no PROXY header", frame(&valid)),
        ("PROXY header cut off", header[..20].to_vec()),
    ];
    Ok(cases
        .into_iter()
        .map(|(name, wire)| Case {
            name: name.into(),
            wire,
        })
        .collect())
}

/// Describes the response so that two of them can be compared. TTLs and the
/// order of records are left out, since both vary between correct answers.
async fn exchange(server: SocketAddr, case: &Case, args: &Args) -> anyhow::Result<String> {
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("connecting to {server}"))?;
    let response = async {
        stream.write_all(&case.wire).await?;
        let len = stream.read_u16().await?;
        let mut wire = vec![0; len.into()];
        stream.read_exact(&mut wire).await?;
        std::io::Result::Ok(wire)
    };
    match timeout(Duration::from_secs(args.timeout), response).await {
        Err(_) => Ok("no response".into()),
        Ok(Err(_)) => Ok("closed".into()),
        Ok(Ok(wire)) => match Message::from_vec(&wire) {
            Ok(message) => Ok(describe(&message, args.rcode_only)),
            Err(error) => Ok(format!("unreadable response: {error}")),
        },
    }
}

fn describe(message: &Message, rcode_only: bool) -> String {
    let meta = &message.metadata;
    let code = format!("{:?}", meta.response_code);
    if rcode_only {
        return code;
    }
    let mut out = format!("{code} id={:04x} {:?}", meta.id, meta.op_code);
    for (name, set) in [
        ("aa", meta.authoritative),
        ("tc", meta.truncation),
        ("rd", meta.recursion_desired),
        ("ra", meta.recursion_available),
        ("ad", meta.authentic_data),
        ("cd", meta.checking_disabled),
        ("edns", message.edns.is_some()),
    ] {
        if set {
            out += &format!(" {name}");
        }
    }
    for query in &message.queries {
        out += &format!(" [{} {}]", query.name(), query.query_type());
    }
    for (section, records) in [
        ("answer", &message.answers),
        ("authority", &message.authorities),
    ] {
        let mut records: Vec<String> = records
            .iter()
            .map(|r| {
                format!(
                    "{} {} {}",
                    r.name.to_string().to_lowercase(),
                    r.record_type(),
                    r.data
                )
            })
            .collect();
        records.sort();
        if !records.is_empty() {
            out += &format!(" {section}: {}", records.join(", "));
        }
    }
    out
}
