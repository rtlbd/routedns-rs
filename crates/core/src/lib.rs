//! Types shared by every part of the resolver pipeline.

pub mod metrics;
mod trace;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::Record;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};

pub use trace::{Notes, Rule, Status, Trace, Upstream};

/// A tenant code in its normalised form. Codes come from an SNI label, which
/// is case-insensitive, so `ACME` and `acme` must be the same tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TenantId(Arc<str>);

impl TenantId {
    /// Returns `None` if the code is empty.
    pub fn new(code: &str) -> Option<Self> {
        let code = code.trim().to_lowercase();
        (!code.is_empty()).then(|| Self(code.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What is known about the client that sent a query.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub source_ip: IpAddr,
    pub tenant: Option<TenantId>,
    /// ID of the listener that received the query.
    pub listener: Arc<str>,
    /// The name of the server that the client asked for in TLS.
    pub server_name: Option<Arc<str>>,
    /// Path of the request, if the query came over HTTPS.
    pub http_path: Option<Arc<str>>,
    /// What happens with the query.
    pub trace: Trace,
}

impl ClientInfo {
    /// The same client with a trace of its own, for another query.
    pub fn for_query(&self) -> Self {
        Self {
            trace: Trace::default(),
            ..self.clone()
        }
    }
}

/// A response that came from an upstream server. This is the only kind of
/// answer a cache may store.
#[derive(Debug, Clone)]
pub struct UpstreamAnswer(Message);

impl UpstreamAnswer {
    /// Only upstream clients should call this, with what the server returned.
    pub fn new(message: Message) -> Self {
        Self(message)
    }

    pub fn message(&self) -> &Message {
        &self.0
    }
}

/// The outcome of a query. The origin is part of the type, so that a rate
/// limit refusal or a blocklist answer meant for one client can't end up in a
/// cache that serves all of them.
#[derive(Debug, Clone)]
pub enum Answer {
    Upstream(UpstreamAnswer),
    /// Made up locally: blocked, refused, static.
    Policy(Message),
    /// Send nothing and close the connection.
    Drop,
}

impl Answer {
    pub fn message(&self) -> Option<&Message> {
        match self {
            Self::Upstream(answer) => Some(&answer.0),
            Self::Policy(message) => Some(message),
            Self::Drop => None,
        }
    }

    /// For stages that modify answers. The origin stays what it was.
    pub fn message_mut(&mut self) -> Option<&mut Message> {
        match self {
            Self::Upstream(answer) => Some(&mut answer.0),
            Self::Policy(message) => Some(message),
            Self::Drop => None,
        }
    }

    /// The message to send to the client, if any.
    pub fn into_message(self) -> Option<Message> {
        match self {
            Self::Upstream(answer) => Some(answer.0),
            Self::Policy(message) => Some(message),
            Self::Drop => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ResolveError(pub String);

/// A stage of the pipeline: it answers a query, or passes it to another stage.
#[async_trait]
pub trait Resolver: Send + Sync {
    fn id(&self) -> &str;

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError>;
}

/// Parts of the pipeline that do something besides answering queries.
#[async_trait]
pub trait Service: Send + Sync {
    /// Called once, before any query.
    async fn start(self: Arc<Self>) -> anyhow::Result<()>;

    /// Called when no more queries come.
    async fn stop(&self) {}
}

/// An empty response to `query` with this response code.
pub fn reply(query: &Message, code: ResponseCode) -> Message {
    let mut message = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    // These flags have no meaning for other operations, such as NOTIFY.
    if query.metadata.op_code == OpCode::Query {
        message.metadata.recursion_desired = query.metadata.recursion_desired;
        message.metadata.checking_disabled = query.metadata.checking_disabled;
    }
    message.metadata.response_code = code;
    message.queries = query.queries.clone();
    message
}

/// Like [`reply`], for answers that a policy makes up in place of an upstream
/// server, which would offer recursion.
pub fn policy_reply(query: &Message, code: ResponseCode) -> Message {
    let mut message = reply(query, code);
    message.metadata.recursion_available = message.metadata.recursion_desired;
    message
}

/// Every record that has a TTL, which excludes EDNS.
pub fn records(message: &Message) -> impl Iterator<Item = &Record> {
    message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
}

pub fn records_mut(message: &mut Message) -> impl Iterator<Item = &mut Record> {
    message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
}

/// EDNS padding. It only makes sense on encrypted connections.
const PADDING: u16 = 12;

pub fn strip_padding(message: &mut Message) {
    if let Some(edns) = &mut message.edns {
        edns.options_mut().remove(EdnsCode::from(PADDING));
    }
}

/// Pads to a multiple of `block` bytes, if the message has EDNS (RFC 8467).
pub fn pad(message: &mut Message, block: usize) {
    strip_padding(message);
    let Ok(wire) = message.to_vec() else { return };
    if let Some(edns) = &mut message.edns {
        // The option itself has a header of four bytes.
        let padding = (block - (wire.len() + 4) % block) % block;
        if wire.len() + 4 + padding > usize::from(u16::MAX) {
            return;
        }
        edns.options_mut()
            .insert(EdnsOption::Unknown(PADDING, vec![0; padding]));
    }
}

/// The name of a response code as used in logs and metrics.
pub fn rcode_name(code: ResponseCode) -> &'static str {
    match code {
        ResponseCode::NoError => "NOERROR",
        ResponseCode::FormErr => "FORMERR",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::NotImp => "NOTIMP",
        ResponseCode::Refused => "REFUSED",
        ResponseCode::YXDomain => "YXDOMAIN",
        ResponseCode::YXRRSet => "YXRRSET",
        ResponseCode::NXRRSet => "NXRRSET",
        ResponseCode::NotAuth => "NOTAUTH",
        ResponseCode::NotZone => "NOTZONE",
        ResponseCode::BADVERS => "BADVERS",
        ResponseCode::BADCOOKIE => "BADCOOKIE",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_is_normalised() {
        assert_eq!(TenantId::new(" ACME\n"), TenantId::new("acme"));
        assert_eq!(TenantId::new("  "), None);
    }

    #[test]
    fn pads_to_the_block_size() {
        let mut message = Message::query();
        pad(&mut message, 128);
        assert!(message.edns.is_none());
        message.set_edns(hickory_proto::op::Edns::new());
        // The second call must replace the padding of the first.
        for _ in 0..2 {
            pad(&mut message, 128);
            assert_eq!(message.to_vec().unwrap().len(), 128);
        }
        strip_padding(&mut message);
        assert_eq!(message.to_vec().unwrap().len(), 23);
    }
}
