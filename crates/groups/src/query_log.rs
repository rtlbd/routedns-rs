use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::Instant;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use jiff::Timestamp;
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, rcode_name};
use serde_json::{Value, json};
use tracing::error;

/// Lines waiting to be written. When there are more, lines are lost: a slow
/// disk or log collector must not slow down answers.
const QUEUE: usize = 65_536;

/// Writes lines in its own thread. Dropping it waits for the queued lines.
pub struct LogWriter {
    queue: Option<SyncSender<String>>,
    thread: Option<JoinHandle<()>>,
    lost: Counter,
}

impl LogWriter {
    /// Appends to a file, or writes to standard output.
    pub fn new(id: &str, file: Option<&Path>, metrics: &Metrics) -> io::Result<Self> {
        let output: Box<dyn Write + Send> = match file {
            Some(path) => Box::new(OpenOptions::new().append(true).create(true).open(path)?),
            None => Box::new(io::stdout()),
        };
        let (queue, lines) = sync_channel(QUEUE);
        let thread = std::thread::Builder::new()
            .name("query-log".into())
            .spawn(move || write_lines(output, &lines))?;
        Ok(Self {
            queue: Some(queue),
            thread: Some(thread),
            lost: metrics.counter(&format!("router.{id}.lost")),
        })
    }

    fn write(&self, line: String) {
        if let Some(queue) = &self.queue
            && queue.try_send(line).is_err()
        {
            self.lost.inc();
        }
    }
}

fn write_lines(mut output: Box<dyn Write + Send>, lines: &Receiver<String>) {
    let mut failing = false;
    while let Ok(line) = lines.recv() {
        // One write for everything that is waiting. It ends with a whole line,
        // so that lines of several logs on standard output don't mix.
        let mut batch = line;
        batch.push('\n');
        while batch.len() < 65_536
            && let Ok(line) = lines.try_recv()
        {
            batch += &line;
            batch.push('\n');
        }
        let result = output
            .write_all(batch.as_bytes())
            .and_then(|()| output.flush());
        if let Err(error) = &result
            && !failing
        {
            error!(%error, "can't write the query log");
        }
        failing = result.is_err();
    }
}

impl Drop for LogWriter {
    fn drop(&mut self) {
        self.queue = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Logs every query with its answer as a line of JSON. The fields are those
/// that the log pipeline and the API already read.
pub struct QueryLog {
    id: String,
    next: Arc<dyn Resolver>,
    writer: LogWriter,
}

impl QueryLog {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, writer: LogWriter) -> Self {
        Self {
            id: id.into(),
            next,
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
        self.writer
            .write(event(query, client, &result, time, elapsed).to_string());
        result
    }
}

fn event(
    query: &Message,
    client: &ClientInfo,
    result: &Result<Answer, ResolveError>,
    time: Timestamp,
    elapsed_ms: f64,
) -> Value {
    let (rcode, status, answers) = match result.as_ref().map(Answer::message) {
        Ok(Some(message)) => {
            let code = message.metadata.response_code;
            let status = match code {
                ResponseCode::NoError => "allowed",
                ResponseCode::Refused => "rate_limited",
                ResponseCode::NXDomain => "blocked",
                _ => "error",
            };
            let answers = message.answers.iter().map(|r| answer_data(&r.data));
            (rcode_name(code), status, answers.collect())
        }
        Ok(None) => ("", "error", Vec::new()),
        Err(_) => ("ERROR", "error", Vec::new()),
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
    let mut event = json!({
        "time": time,
        "event": "dns_query",
        "ts": time,
        "tenant": tenant,
        "client_ip": client_ip,
        "protocol": protocol,
        "qname": qname,
        "qtype": qtype,
        "qclass": qclass,
        "rcode": rcode,
        "status": status,
        "elapsed_ms": elapsed_ms,
        "answers": answers,
        "route": "pipeline",
        "cache": "-",
        // Older names of the same fields.
        "source-ip": client_ip,
        "question-name": qname,
        "question-type": qtype,
        "question-class": qclass,
    });
    if !tenant.is_empty() {
        event["tenant_tag"] = format!("tenant:{tenant}").into();
    }
    let edns = query.edns.as_ref();
    if let Some(EdnsOption::Subnet(subnet)) = edns.and_then(|e| e.option(EdnsCode::Subnet)) {
        event["ecs-addr"] = subnet.addr().to_string().into();
    }
    event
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
    use hickory_proto::rr::rdata::{A, MX, TXT};
    use hickory_proto::rr::{Name, Record, RecordType};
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
        let log = QueryLog::new("log", next.clone(), writer);
        let question = query("Example.COM.", RecordType::MX);
        let client = client("203.0.113.9", "ACME");
        log.resolve(&question, &client).await.unwrap();
        next.fail();
        log.resolve(&question, &client).await.unwrap_err();
        next.code(ResponseCode::Refused);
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
        assert_eq!(events[2]["status"], "rate_limited");
    }
}
