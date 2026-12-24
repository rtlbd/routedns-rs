use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};

use crate::{Answer, ClientInfo, ResolveError, Resolver, reply};

/// Answers every query with the same response code and no records.
pub struct StaticResponder {
    id: String,
    code: ResponseCode,
}

impl StaticResponder {
    pub fn new(id: impl Into<String>, code: ResponseCode) -> Self {
        Self {
            id: id.into(),
            code,
        }
    }
}

#[async_trait]
impl Resolver for StaticResponder {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut message = reply(query, self.code);
        message.metadata.recursion_available = query.metadata.recursion_desired;
        Ok(Answer::Policy(message))
    }
}
