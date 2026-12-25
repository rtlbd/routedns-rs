//! DNS over UDP, with TCP for responses that don't fit.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_proto::op::{Edns, Message};
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, strip_padding};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::debug;

use crate::{Options, Stats, StreamClient};

/// A packet can get lost, so an unanswered query is sent again.
const ATTEMPTS: u32 = 2;

pub struct UdpOptions {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    /// The longest response to ask for, instead of what the client said.
    pub payload: Option<u16>,
}

/// A resolver that forwards queries to one server.
pub struct UdpClient {
    id: String,
    options: UdpOptions,
    stats: Stats,
    tcp: StreamClient,
}

impl UdpClient {
    pub fn new(id: impl Into<String>, options: UdpOptions, metrics: &Metrics) -> Self {
        let id = id.into();
        let tcp = Options {
            host: options.host.clone(),
            port: options.port,
            timeout: options.timeout,
            transport: crate::Transport::Tcp,
            proxy_protocol: false,
        };
        Self {
            stats: Stats::new(&id, metrics),
            tcp: StreamClient::new(id.clone(), tcp, metrics),
            id,
            options,
        }
    }

    /// Receives until there is a response to `query`.
    async fn receive(&self, socket: &UdpSocket, id: u16, query: &Message) -> io::Result<Message> {
        let mut buffer = vec![0; usize::from(u16::MAX)];
        loop {
            let len = socket.recv(&mut buffer).await?;
            let wire = &buffer[..len];
            if wire.first_chunk() != Some(&id.to_be_bytes()) {
                self.stats.errors.inc("unexpected_a");
                continue;
            }
            match self.stats.response(wire, query) {
                Ok(response) => return Ok(response),
                Err(error) => debug!(client = self.id, error, "ignored a packet"),
            }
        }
    }

    async fn exchange(&self, mut outgoing: Message, query: &Message) -> io::Result<Message> {
        let id = rand::random();
        outgoing.metadata.id = id;
        let wire = outgoing.to_vec().map_err(io::Error::other)?;
        // With the random port of its own socket, a response is hard to forge.
        let server = (self.options.host.as_str(), self.options.port);
        let socket = connect(server).await?;
        for _ in 0..ATTEMPTS {
            socket.send(&wire).await?;
            self.stats.queries.inc();
            let receive = self.receive(&socket, id, query);
            if let Ok(result) = timeout(self.options.timeout / ATTEMPTS, receive).await {
                return result;
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

/// A new socket that only receives from this server.
pub(crate) async fn connect(server: (&str, u16)) -> io::Result<UdpSocket> {
    let mut last_error = io::ErrorKind::NotFound.into();
    for address in tokio::net::lookup_host(server).await? {
        let local: SocketAddr = match address {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(local).await?;
        match socket.connect(address).await {
            Ok(()) => return Ok(socket),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

#[async_trait]
impl Resolver for UdpClient {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let started = Instant::now();
        let mut outgoing = query.clone();
        strip_padding(&mut outgoing);
        if let Some(payload) = self.options.payload {
            let edns = outgoing.edns.get_or_insert_with(Edns::new);
            edns.set_max_payload(payload);
        }
        // The timeouts of the attempts don't cover looking up the server.
        let exchange = timeout(self.options.timeout, self.exchange(outgoing, query));
        let response = exchange
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            .map_err(|error| {
                let timed_out = error.kind() == io::ErrorKind::TimedOut;
                let name = if timed_out { "querytimeout" } else { "read" };
                self.stats.errors.inc(name);
                ResolveError(format!("{}: {error}", self.id))
            })?;
        if response.metadata.truncation {
            return self.tcp.resolve(query, client).await;
        }
        client.trace.upstream(&self.id, started.elapsed());
        Ok(Answer::Upstream(UpstreamAnswer::new(response)))
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::{Name, RecordType};
    use rdns_core::reply;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Acts on the name. Over TCP it sends the query back as the response.
    async fn serve() -> SocketAddr {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        tokio::spawn(async move {
            let mut lost = false;
            let mut buffer = [0; 4096];
            loop {
                let (len, peer) = udp.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer[..len]).unwrap();
                let mut response = reply(&query, hickory_proto::op::ResponseCode::NoError);
                match query.queries[0].name().to_string().as_str() {
                    "lost." if !lost => {
                        lost = true;
                        continue;
                    }
                    "silent." => continue,
                    "long." => response.metadata.truncation = true,
                    "forged." => {
                        let mut forged = response.clone();
                        forged.metadata.id = forged.metadata.id.wrapping_add(1);
                        udp.send_to(&forged.to_vec().unwrap(), peer).await.unwrap();
                        forged = response.clone();
                        forged.queries = vec![Query::query(Name::root(), RecordType::A)];
                        udp.send_to(&forged.to_vec().unwrap(), peer).await.unwrap();
                    }
                    _ => {}
                }
                response.metadata.authoritative =
                    query.edns.is_some_and(|e| e.max_payload() == 1400);
                udp.send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let mut wire = vec![0; stream.read_u16().await.unwrap().into()];
                stream.read_exact(&mut wire).await.unwrap();
                let mut message = Message::from_vec(&wire).unwrap();
                message.metadata.message_type = MessageType::Response;
                let wire = message.to_vec().unwrap();
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            }
        });
        address
    }

    #[tokio::test]
    async fn exchanges_packets() {
        let server = serve().await;
        let metrics = Metrics::default();
        let options = UdpOptions {
            host: server.ip().to_string(),
            port: server.port(),
            timeout: Duration::from_millis(400),
            payload: Some(1400),
        };
        let client = UdpClient::new("up", options, &metrics);
        let info = ClientInfo {
            source_ip: "192.0.2.1".parse().unwrap(),
            tenant: None,
            listener: "test".into(),
            server_name: None,
            http_path: None,
            trace: Default::default(),
        };
        for (name, sent) in [("a.", 1), ("lost.", 2), ("forged.", 1), ("long.", 2)] {
            let mut query = Message::query();
            query.metadata.id = 7;
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            let queries = metrics.counter("client.up.query");
            let before = queries.get();
            let answer = client.resolve(&query, &info).await.unwrap();
            let message = answer.into_message().unwrap();
            assert_eq!(message.metadata.id, 7);
            assert_eq!(message.queries, query.queries);
            assert!(!message.metadata.truncation, "{name}");
            // Tells that the query asked for the configured size.
            assert_eq!(message.metadata.authoritative, name != "long.");
            assert_eq!(queries.get() - before, sent, "{name}");
        }
        assert_eq!(metrics.map("client.up.error").get("unexpected_a"), 2);

        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("silent.").unwrap(),
            RecordType::A,
        ));
        assert!(client.resolve(&query, &info).await.is_err());
        assert_eq!(metrics.map("client.up.error").get("querytimeout"), 1);
    }
}
