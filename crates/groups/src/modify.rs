use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::{Edns, Message};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use ipnet::IpNet;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, records_mut};

/// Keeps the TTL of every record in an answer between two values.
pub struct TtlModifier {
    id: String,
    next: Arc<dyn Resolver>,
    min: u32,
    max: u32,
}

impl TtlModifier {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, min: u32, max: u32) -> Self {
        assert!(min <= max);
        Self {
            id: id.into(),
            next,
            min,
            max,
        }
    }
}

#[async_trait]
impl Resolver for TtlModifier {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut answer = self.next.resolve(query, client).await?;
        if let Some(message) = answer.message_mut() {
            for record in records_mut(message) {
                record.ttl = record.ttl.clamp(self.min, self.max);
            }
        }
        Ok(answer)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum EcsOperation {
    /// Send this address, or that of the client, in place of any other.
    Add {
        address: Option<IpAddr>,
        prefix4: u8,
        prefix6: u8,
    },
    /// Shorten the address that the client sent, if any.
    Privacy { prefix4: u8, prefix6: u8 },
    /// Remove the address that the client sent.
    Delete,
}

/// Changes the client subnet (ECS) that is sent upstream.
pub struct EcsModifier {
    id: String,
    next: Arc<dyn Resolver>,
    operation: EcsOperation,
}

impl EcsModifier {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, operation: EcsOperation) -> Self {
        Self {
            id: id.into(),
            next,
            operation,
        }
    }
}

fn subnet(address: IpAddr, prefix4: u8, prefix6: u8, at_most: u8) -> EdnsOption {
    let prefix = match address {
        IpAddr::V4(_) => prefix4.min(32),
        IpAddr::V6(_) => prefix6.min(128),
    };
    let network = IpNet::new_assert(address, prefix.min(at_most)).trunc();
    let subnet = ClientSubnet::new(network.addr(), network.prefix_len(), 0);
    EdnsOption::Subnet(subnet)
}

#[async_trait]
impl Resolver for EcsModifier {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let current = query
            .edns
            .as_ref()
            .and_then(|edns| match edns.option(EdnsCode::Subnet) {
                Some(EdnsOption::Subnet(subnet)) => Some(subnet),
                _ => None,
            });
        let replacement = match self.operation {
            EcsOperation::Add {
                address,
                prefix4,
                prefix6,
            } => {
                let address = address.unwrap_or(client.source_ip);
                Some(subnet(address, prefix4, prefix6, u8::MAX))
            }
            // Never claim to know more bits than the client sent.
            EcsOperation::Privacy { prefix4, prefix6 } => {
                current.map(|c| subnet(c.addr(), prefix4, prefix6, c.source_prefix()))
            }
            EcsOperation::Delete => None,
        };
        if current.is_none() && replacement.is_none() {
            return self.next.resolve(query, client).await;
        }
        let mut query = query.clone();
        let edns = query.edns.get_or_insert_with(|| {
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            edns
        });
        edns.options_mut().remove(EdnsCode::Subnet);
        if let Some(option) = replacement {
            edns.options_mut().insert(option);
        }
        self.next.resolve(&query, client).await
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use rdns_core::reply;

    use super::*;
    use crate::testing::{Fake, a, client};

    #[tokio::test]
    async fn clamps_ttl_and_keeps_the_origin() {
        let next = Fake::new("next");
        next.respond(|query| {
            let mut message = reply(query, ResponseCode::NoError);
            for ttl in [5, 500, 50_000] {
                let name = query.queries[0].name().clone();
                let data = RData::A(A::new(192, 0, 2, 1));
                message.add_answer(Record::from_rdata(name, ttl, data));
            }
            Ok(message)
        });
        let modifier = TtlModifier::new("ttl", next, 300, 3600);
        let answer = modifier.resolve(&a("a."), &client("192.0.2.1", "")).await;
        let answer = answer.unwrap();
        assert!(matches!(answer, Answer::Upstream(_)));
        let answers = &answer.message().unwrap().answers;
        let ttls: Vec<_> = answers.iter().map(|r| r.ttl).collect();
        assert_eq!(ttls, [300, 500, 3600]);
    }

    async fn sent(operation: EcsOperation, ecs: Option<(&str, u8)>) -> Option<(String, u8)> {
        let next = Fake::new("next");
        let modifier = EcsModifier::new("ecs", next.clone(), operation);
        let mut query = a("a.");
        if let Some((address, prefix)) = ecs {
            let subnet = ClientSubnet::new(address.parse().unwrap(), prefix, 0);
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
            query.set_edns(edns);
        }
        let client = client("203.0.113.77", "");
        modifier.resolve(&query, &client).await.unwrap();
        // As it looks on the wire.
        let query = Message::from_vec(&next.take()[0].to_vec().unwrap()).unwrap();
        let edns = query.edns?;
        match edns.option(EdnsCode::Subnet)? {
            EdnsOption::Subnet(s) => Some((s.addr().to_string(), s.source_prefix())),
            _ => None,
        }
    }

    #[tokio::test]
    async fn ecs_operations() {
        let privacy = EcsOperation::Privacy {
            prefix4: 16,
            prefix6: 64,
        };
        let some = |address: &str, prefix| Some((address.to_owned(), prefix));
        assert_eq!(sent(privacy, None).await, None);
        assert_eq!(
            sent(privacy, Some(("198.51.100.7", 32))).await,
            some("198.51.0.0", 16)
        );
        assert_eq!(
            sent(privacy, Some(("198.0.0.0", 8))).await,
            some("198.0.0.0", 8)
        );
        assert_eq!(
            sent(privacy, Some(("2001:db8:1:2:3::4", 128))).await,
            some("2001:db8:1:2::", 64)
        );
        assert_eq!(
            sent(EcsOperation::Delete, Some(("198.51.100.7", 32))).await,
            None
        );
        let add = |address| EcsOperation::Add {
            address,
            prefix4: 24,
            prefix6: 48,
        };
        assert_eq!(sent(add(None), None).await, some("203.0.113.0", 24));
        assert_eq!(
            sent(add(Some("192.0.2.9".parse().unwrap())), Some(("::1", 128))).await,
            some("192.0.2.0", 24)
        );
    }
}
