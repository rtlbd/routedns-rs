//! Types shared by every part of the resolver pipeline.

mod static_responder;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};

pub use static_responder::StaticResponder;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_is_normalised() {
        assert_eq!(TenantId::new(" ACME\n"), TenantId::new("acme"));
        assert_eq!(TenantId::new("  "), None);
    }
}
