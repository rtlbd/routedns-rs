use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Connects to the addresses of an answer, and puts the one that responds
/// fastest first. It belongs behind a cache, since it takes time.
pub struct FastestTcp {
    id: String,
    next: Arc<dyn Resolver>,
    port: u16,
    /// Wait for all connections and sort all addresses, not only the first.
    wait_all: bool,
    /// The lowest TTL of an answer that was sorted.
    success_ttl_min: u32,
}

impl FastestTcp {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        port: u16,
        wait_all: bool,
        success_ttl_min: u32,
    ) -> Self {
        Self {
            id: id.into(),
            next,
            port,
            wait_all,
            success_ttl_min,
        }
    }

    /// Positions of the addresses in the order in which they responded.
    async fn probe(&self, addresses: Vec<SocketAddr>) -> Vec<usize> {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let mut probes = JoinSet::new();
        for (index, address) in addresses.into_iter().enumerate() {
            probes.spawn(async move {
                let connected = timeout_at(deadline, TcpStream::connect(address)).await;
                matches!(connected, Ok(Ok(_))).then_some(index)
            });
        }
        let mut order = Vec::new();
        while let Some(result) = probes.join_next().await {
            order.extend(result.ok().flatten());
            if !order.is_empty() && !self.wait_all {
                break;
            }
        }
        order
    }
}

#[async_trait]
impl Resolver for FastestTcp {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut answer = self.next.resolve(query, client).await?;
        let record_type = query.queries.first().map(|q| q.query_type());
        let Some(record_type @ (RecordType::A | RecordType::AAAA)) = record_type else {
            return Ok(answer);
        };
        let Some(message) = answer.message_mut() else {
            return Ok(answer);
        };
        // There may be aliases between them, which stay where they are.
        let answers = &mut message.answers;
        let positions: Vec<usize> = (0..answers.len())
            .filter(|index| answers[*index].record_type() == record_type)
            .collect();
        if positions.len() < 2 {
            return Ok(answer);
        }
        let addresses = positions
            .iter()
            .filter_map(|index| answers[*index].data.ip_addr())
            .map(|ip| SocketAddr::new(ip, self.port));
        let mut order = self.probe(addresses.collect()).await;
        if order.is_empty() {
            return Ok(answer);
        }
        // The others follow in the order they had.
        let others = (0..positions.len()).filter(|index| !order.contains(index));
        let others: Vec<_> = others.collect();
        order.extend(others);
        let mut sorted: Vec<_> = order
            .iter()
            .map(|index| answers[positions[*index]].clone())
            .collect();
        for (position, mut record) in positions.into_iter().zip(sorted.drain(..)) {
            record.ttl = record.ttl.max(self.success_ttl_min);
            answers[position] = record;
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::{A, CNAME};
    use hickory_proto::rr::{Name, RData, Record};
    use rdns_core::reply;
    use tokio::net::TcpListener;

    use super::*;
    use crate::testing::{Fake, a, client};

    #[tokio::test]
    async fn the_address_that_responds_comes_first() {
        // Nothing listens at the other addresses, so they refuse.
        let server = TcpListener::bind("127.0.0.3:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let next = Fake::new("next");
        next.respond(|query| {
            let mut message = reply(query, ResponseCode::NoError);
            let name = query.queries[0].name().clone();
            let alias = RData::CNAME(CNAME(Name::root()));
            message.add_answer(Record::from_rdata(name.clone(), 5, alias));
            for last in [1, 2, 3] {
                let data = RData::A(A::new(127, 0, 0, last));
                message.add_answer(Record::from_rdata(name.clone(), 5, data));
            }
            Ok(message)
        });
        for wait_all in [false, true] {
            for (port, expected, ttl) in [(port, [3, 1, 2], 60), (1, [1, 2, 3], 5)] {
                let group = FastestTcp::new("f", next.clone(), port, wait_all, 60);
                let answer = group.resolve(&a("a."), &client("192.0.2.1", "")).await;
                let answers = answer.unwrap().into_message().unwrap().answers;
                assert_eq!(answers[0].record_type(), RecordType::CNAME);
                let addresses = answers[1..].iter().map(|r| r.data.ip_addr().unwrap());
                let expected = expected.map(|last| IpAddr::from([127, 0, 0, last]));
                assert_eq!(addresses.collect::<Vec<_>>(), expected);
                assert_eq!(answers[1].ttl, ttl);
            }
        }
    }
}
