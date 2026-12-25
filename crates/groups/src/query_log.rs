use std::fmt::Write;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use jiff::Timestamp;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, Status, rcode_name};
use serde_json::{Value, json};

use crate::LogWriter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Fields as `name=value`.
    Text,
    /// An object on each line.
    Json,
}

impl LogFormat {
    /// A line for the log, without the line break.
    pub fn line(self, event: Vec<(&'static str, Value)>) -> String {
        match self {
            Self::Json => Value::from_iter(event).to_string(),
            Self::Text => text(event),
        }
    }
}

/// Logs every query with its answer as a line. The fields are those that the
/// log pipeline and the API already read.
pub struct QueryLog {
    id: String,
    next: Arc<dyn Resolver>,
    format: LogFormat,
    writer: LogWriter,
}

impl QueryLog {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        format: LogFormat,
        writer: LogWriter,
    ) -> Self {
        Self {
            id: id.into(),
            next,
            format,
            writer,
        }
    }
}

#[async_trait]
impl Resolver for QueryLog {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let time = Timestamp::now();
        let started = Instant::now();
        let result = self.next.resolve(query, client).await;
        let elapsed = started.elapsed().as_micros() as f64 / 1000.0;
        let event = event(query, client, &result, time, elapsed);
        self.writer.write(self.format.line(event));
        result
    }
}

fn event(
    query: &Message,
    client: &ClientInfo,
    result: &Result<Answer, ResolveError>,
    time: Timestamp,
    elapsed_ms: f64,
) -> Vec<(&'static str, Value)> {
    let notes = client.trace.notes();
    let status = Status::new(result, &notes).as_str();
    let (rcode, answers) = match result.as_ref().map(Answer::message) {
        Ok(Some(message)) => {
            let code = message.metadata.response_code;
            (rcode_name(code), answer_texts(message))
        }
        Ok(None) => ("", Vec::new()),
        Err(_) => ("ERROR", Vec::new()),
    };
    let (qname, qtype, qclass) = match query.queries.first() {
        Some(q) => (
            q.name().to_ascii(),
            q.query_type().to_string(),
            q.query_class().to_string(),
        ),
        None => Default::default(),
    };
    // HAProxy turns DNS over TLS into TCP.
    let protocol = if client.listener.to_lowercase().contains("tcp") {
        "dot"
    } else {
        &client.listener
    };
    let time = format!("{time:.6}");
    let tenant = client.tenant.as_ref().map_or("", |t| t.as_str());
    let client_ip = client.source_ip.to_string();
    let mut event = vec![
        ("time", json!(time)),
        ("event", json!("dns_query")),
        ("ts", json!(time)),
        ("tenant", json!(tenant)),
        ("client_ip", json!(client_ip)),
        ("protocol", json!(protocol)),
        ("qname", json!(qname)),
        ("qtype", json!(qtype)),
        ("qclass", json!(qclass)),
        ("rcode", json!(rcode)),
        ("status", json!(status)),
        ("elapsed_ms", json!(elapsed_ms)),
        ("answers", json!(answers)),
        ("route", json!("pipeline")),
        (
            "cache",
            json!(match notes.cached {
                Some(true) => "hit",
                Some(false) => "miss",
                None => "-",
            }),
        ),
        // Older names of the same fields.
        ("source-ip", json!(client_ip)),
        ("question-name", json!(qname)),
        ("question-type", json!(qtype)),
        ("question-class", json!(qclass)),
    ];
    if !tenant.is_empty() {
        event.push(("tenant_tag", json!(format!("tenant:{tenant}"))));
    }
    if let Some(rule) = notes.rule {
        event.push(("list", json!(rule.list)));
        event.push(("rule", json!(rule.rule)));
    }
    if let Some(upstream) = notes.upstream {
        event.push(("upstream", json!(upstream.id)));
    }
    let edns = query.edns.as_ref();
    if let Some(EdnsOption::Subnet(subnet)) = edns.and_then(|e| e.option(EdnsCode::Subnet)) {
        event.push(("ecs-addr", json!(subnet.addr())));
    }
    event
}

/// Values are in quotes where it would be unclear without them.
fn text(event: Vec<(&str, Value)>) -> String {
    let mut line = String::new();
    for (name, value) in event {
        let value = match value {
            Value::String(text) => text,
            Value::Array(values) => {
                let texts = values.iter().filter_map(Value::as_str);
                format!("[{}]", texts.collect::<Vec<_>>().join(" "))
            }
            other => other.to_string(),
        };
        let unclear = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '=' | '"');
        let separator = if line.is_empty() { "" } else { " " };
        let result = if value.is_empty() || value.contains(unclear) {
            write!(line, "{separator}{name}={}", Value::from(value))
        } else {
            write!(line, "{separator}{name}={value}")
        };
        result.expect("strings accept everything");
    }
    line
}

/// The data of the records in the answer, for people.
pub fn answer_texts(message: &Message) -> Vec<String> {
    let records = message.answers.iter();
    records.map(|record| answer_data(&record.data)).collect()
}

fn answer_data(data: &RData) -> String {
    match data {
        RData::MX(mx) => mx.exchange.to_ascii(),
        RData::SRV(srv) => format!("{}:{}", srv.target.to_ascii(), srv.port),
        RData::TXT(txt) => {
            let parts = txt
                .txt_data
                .iter()
                .map(|part| String::from_utf8_lossy(part));
            parts.collect::<Vec<_>>().join(" ")
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::{A, MX, TXT};
    use hickory_proto::rr::{Name, Record, RecordType};
    use rdns_core::metrics::Metrics;
    use rdns_core::reply;

    use super::*;
    use crate::testing::{Fake, client, query};

    #[tokio::test]
    async fn writes_one_line_per_query() {
        let next = Fake::new("next");
        next.respond(|query| {
            let mut message = reply(query, ResponseCode::NoError);
            let name = Name::from_ascii("mx.example.").unwrap();
            for data in [
                RData::A(A::new(192, 0, 2, 1)),
                RData::MX(MX::new(10, name.clone())),
                RData::TXT(TXT::try_new(["a \"b\"", "c"].map(str::as_bytes).into_iter()).unwrap()),
            ] {
                message.add_answer(Record::from_rdata(name.clone(), 60, data));
            }
            Ok(message)
        });
        let path = std::env::temp_dir().join(format!("rdns-test-log-{}", std::process::id()));
        let metrics = Metrics::default();
        let writer = LogWriter::new("log", Some(&path), &metrics).unwrap();
        let log = QueryLog::new("log", next.clone(), LogFormat::Json, writer);
        let question = query("Example.COM.", RecordType::MX);
        let client = client("203.0.113.9", "ACME");
        log.resolve(&question, &client).await.unwrap();
        next.fail();
        log.resolve(&question, &client).await.unwrap_err();
        next.code(ResponseCode::NXDomain);
        client.trace.rule("ads", "list", "||x^");
        client.trace.cached(true);
        client.trace.upstream("up", Duration::ZERO);
        log.resolve(&question, &client).await.unwrap();
        drop(log);

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let events: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 3);
        for (field, expected) in [
            ("event", json!("dns_query")),
            ("tenant", json!("acme")),
            ("tenant_tag", json!("tenant:acme")),
            ("client_ip", json!("203.0.113.9")),
            ("protocol", json!("dot")),
            ("qname", json!("Example.COM.")),
            ("qtype", json!("MX")),
            ("qclass", json!("IN")),
            ("rcode", json!("NOERROR")),
            ("status", json!("allowed")),
            ("answers", json!(["192.0.2.1", "mx.example.", "a \"b\" c"])),
            ("source-ip", json!("203.0.113.9")),
            ("question-name", json!("Example.COM.")),
        ] {
            assert_eq!(events[0][field], expected, "{field}");
        }
        assert_eq!(events[1]["rcode"], "ERROR");
        assert_eq!(events[1]["status"], "error");
        assert_eq!(
            (&events[0]["cache"], events[0].get("rule")),
            (&json!("-"), None)
        );
        // It came from an upstream server, so the name really doesn't exist.
        for (field, expected) in [
            ("rcode", "NXDOMAIN"),
            ("status", "allowed"),
            ("cache", "hit"),
            ("list", "list"),
            ("rule", "||x^"),
            ("upstream", "up"),
        ] {
            assert_eq!(events[2][field], expected, "{field}");
        }
    }

    #[tokio::test]
    async fn text_has_quotes_where_needed() {
        let next = Fake::new("next");
        let client = client("203.0.113.9", "a \"b\"");
        let question = query("example.", RecordType::A);
        let result = next.resolve(&question, &client).await;
        let line = text(event(
            &question,
            &client,
            &result,
            Timestamp::UNIX_EPOCH,
            0.25,
        ));
        for expected in [
            "time=1970-01-01T00:00:00.000000Z event=dns_query ts=",
            " tenant=\"a \\\"b\\\"\" client_ip=203.0.113.9 ",
            " elapsed_ms=0.25 answers=[] route=pipeline ",
        ] {
            assert!(line.contains(expected), "{expected} not in {line}");
        }
    }
}
