//! DNS over plain TCP, optionally behind the PROXY protocol.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use ipnet::IpNet;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{ClientInfo, Resolver, TenantId, rcode_name, reply, strip_padding};
use rdns_proxy_protocol as proxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedReadHalf;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

/// PROXY protocol v2 TLV that carries the tenant code. HAProxy sets it with
/// `set-proxy-v2-tlv-fmt(0xE1)`.
pub const TENANT_TLV: u8 = 0xE1;

const DNS_HEADER_LEN: usize = 12;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Time allowed for the complete PROXY header.
    pub proxy_header: Duration,
    /// Time allowed for the next complete query while none is being resolved.
    pub idle: Duration,
    /// Time allowed for writing one response.
    pub write: Duration,
    /// Queries resolved at the same time per connection. Beyond that, the
    /// connection isn't read, so TCP slows the client down.
    pub concurrent_queries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            proxy_header: Duration::from_secs(5),
            idle: Duration::from_secs(8),
            write: Duration::from_secs(5),
            concurrent_queries: 64,
        }
    }
}

#[derive(Clone)]
pub struct ListenerMetrics {
    queries: Counter,
    responses: CounterMap,
    dropped: Counter,
    errors: CounterMap,
}

impl ListenerMetrics {
    pub fn new(id: &str, metrics: &Metrics) -> Self {
        Self {
            queries: metrics.counter(&format!("listener.{id}.query")),
            responses: metrics.map(&format!("listener.{id}.response")),
            dropped: metrics.counter(&format!("listener.{id}.drop")),
            errors: metrics.map(&format!("listener.{id}.error")),
        }
    }
}

#[derive(Clone)]
pub struct TcpListener {
    pub id: Arc<str>,
    pub address: SocketAddr,
    pub resolver: Arc<dyn Resolver>,
    pub allowed_net: Vec<IpNet>,
    pub proxy_protocol: bool,
    pub limits: Limits,
    pub metrics: ListenerMetrics,
}

impl TcpListener {
    pub async fn bind(&self) -> io::Result<tokio::net::TcpListener> {
        tokio::net::TcpListener::bind(self.address).await
    }

    /// Serves connections until `shutdown`, then lets the queries in progress
    /// finish.
    pub async fn serve(self, socket: tokio::net::TcpListener, shutdown: CancellationToken) {
        info!(listener = %self.id, address = %self.address, proxy_protocol = self.proxy_protocol, "listening");
        let listener = Arc::new(self);
        let connections = TaskTracker::new();
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = socket.accept() => accepted,
            };
            match accepted {
                Ok((stream, peer)) => {
                    let listener = listener.clone();
                    let shutdown = shutdown.clone();
                    connections.spawn(async move {
                        if let Err(error) = listener.connection(stream, peer, shutdown).await {
                            debug!(listener = %listener.id, %peer, %error, "connection closed");
                        }
                    });
                }
                Err(error) => {
                    // Usually out of file descriptors: retrying at once would
                    // only burn CPU until some connections close.
                    error!(listener = %listener.id, %error, "accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            }
        }
        drop(socket);
        connections.close();
        connections.wait().await;
    }

    async fn connection(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        shutdown: CancellationToken,
    ) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let (read, mut write) = stream.into_split();
        let mut input = Input {
            read,
            buf: Vec::new(),
        };

        let mut client = ClientInfo {
            source_ip: peer.ip().to_canonical(),
            tenant: None,
            listener: self.id.clone(),
        };
        if self.proxy_protocol {
            let header = tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                header = timeout(self.limits.proxy_header, input.proxy_header()) => header??,
            };
            if let Some(source) = header.source {
                client.source_ip = source.ip();
            }
            client.tenant = tenant(&header)?;
        }
        let client = Arc::new(client);
        let allowed = self.is_allowed(client.source_ip);

        let mut queries = JoinSet::new();
        let (responses, mut outbox) = mpsc::channel::<Vec<u8>>(self.limits.concurrent_queries);
        let mut deadline = Instant::now() + self.limits.idle;
        // `None` once no more queries are read; the rest is still answered.
        let mut responses = Some(responses);
        loop {
            let reading = queries.len() < self.limits.concurrent_queries;
            tokio::select! {
                () = shutdown.cancelled(), if responses.is_some() => responses = None,
                Some(response) = outbox.recv() => {
                    timeout(self.limits.write, write.write_all(&response)).await??;
                }
                Some(done) = queries.join_next() => {
                    match done {
                        Ok(true) => {}
                        // The resolver asked to drop the client.
                        Ok(false) => return Ok(()),
                        Err(error) => error!(listener = %self.id, %error, "query task failed"),
                    }
                    if queries.is_empty() {
                        deadline = Instant::now() + self.limits.idle;
                    }
                }
                query = timeout_at(deadline, input.message()), if responses.is_some() && reading => {
                    match query {
                        Ok(Ok(Some(query))) => {
                            deadline = Instant::now() + self.limits.idle;
                            let resolver = self.resolver.clone();
                            let metrics = self.metrics.clone();
                            let client = client.clone();
                            let responses = responses.clone().expect("checked above");
                            queries.spawn(async move {
                                match handle(&query, &*resolver, &client, allowed, &metrics).await {
                                    Outcome::Send(response) => {
                                        // Fails only if the connection is gone.
                                        let _ = responses.send(response).await;
                                        true
                                    }
                                    Outcome::Ignore => true,
                                    Outcome::Close => false,
                                }
                            });
                        }
                        Ok(Ok(None)) => responses = None,
                        Ok(Err(error)) => return Err(error),
                        // Not idle while the client waits for us.
                        Err(_) if !queries.is_empty() => {
                            deadline = Instant::now() + self.limits.idle;
                        }
                        Err(_) => responses = None,
                    }
                }
                else => break,
            }
        }
        timeout(self.limits.write, write.shutdown()).await?
    }

    fn is_allowed(&self, ip: IpAddr) -> bool {
        self.allowed_net.is_empty() || self.allowed_net.iter().any(|net| net.contains(&ip))
    }
}

/// The tenant code in the header, if there is one. An unreadable code is an
/// error, since ignoring it would exempt the client from its tenant's limits.
fn tenant(header: &proxy::Header) -> io::Result<Option<TenantId>> {
    let Some(value) = header.tlv(TENANT_TLV) else {
        return Ok(None);
    };
    let code = std::str::from_utf8(value).map_err(io::Error::other)?;
    Ok(TenantId::new(code))
}

/// Buffered input. Its methods can be cancelled without losing data.
struct Input {
    read: OwnedReadHalf,
    buf: Vec<u8>,
}

impl Input {
    async fn proxy_header(&mut self) -> io::Result<proxy::Header> {
        loop {
            if let Some((header, len)) = proxy::parse(&self.buf).map_err(io::Error::other)? {
                self.buf.drain(..len);
                return Ok(header);
            }
            if self.read.read_buf(&mut self.buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// The next length-prefixed message, or `None` at the end of the stream.
    async fn message(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some((len, rest)) = self.buf.split_first_chunk::<2>() {
                let len = usize::from(u16::from_be_bytes(*len));
                if let Some(message) = rest.get(..len) {
                    let message = message.to_vec();
                    self.buf.drain(..2 + len);
                    return Ok(Some(message));
                }
            }
            if self.read.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
        }
    }
}

enum Outcome {
    /// Send this response, which includes its length prefix.
    Send(Vec<u8>),
    Ignore,
    Close,
}

async fn handle(
    wire: &[u8],
    resolver: &dyn Resolver,
    client: &ClientInfo,
    allowed: bool,
    metrics: &ListenerMetrics,
) -> Outcome {
    let query = match accept(wire) {
        Ok(query) => query,
        Err(outcome) => return outcome,
    };
    metrics.queries.inc();
    let mut response = if allowed {
        match resolver.resolve(&query, client).await {
            Ok(answer) => match answer.into_message() {
                Some(message) => message,
                None => {
                    metrics.dropped.inc();
                    return Outcome::Close;
                }
            },
            Err(error) => {
                metrics.errors.inc("resolve");
                warn!(resolver = resolver.id(), listener = %client.listener, %error, "failed to resolve");
                reply(&query, ResponseCode::ServFail)
            }
        }
    } else {
        metrics.errors.inc("acl");
        reply(&query, ResponseCode::Refused)
    };
    response.metadata.id = query.metadata.id;
    strip_padding(&mut response);
    if query.edns.is_none() {
        // The answer may come from a cache that another client filled.
        response.edns = None;
    }
    metrics
        .responses
        .inc(rcode_name(response.metadata.response_code));

    let framed = encode(&response).or_else(|| encode(&reply(&query, ResponseCode::ServFail)));
    framed.map_or(Outcome::Close, Outcome::Send)
}

fn encode(message: &Message) -> Option<Vec<u8>> {
    let wire = message
        .to_vec()
        .inspect_err(|error| error!(%error, "can't encode response"))
        .ok()?;
    frame(&wire)
}

fn frame(wire: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(wire.len()).ok()?;
    Some([&len.to_be_bytes(), wire].concat())
}

/// Parses a query, or says what to do with a message that isn't a valid one.
/// The rules are those of the Go DNS library that RouteDNS uses.
fn accept(wire: &[u8]) -> Result<Message, Outcome> {
    let Some(header) = wire.first_chunk::<DNS_HEADER_LEN>() else {
        return Err(Outcome::Ignore);
    };
    let is_response = header[2] & 0x80 != 0;
    if is_response {
        return Err(Outcome::Ignore);
    }
    let opcode = (header[2] >> 3) & 0x0f;
    if !matches!(opcode, 0 | 4) {
        return Err(reject(header, ResponseCode::NotImp));
    }
    let count = |index: usize| u16::from_be_bytes([header[index], header[index + 1]]);
    if count(4) != 1 || count(6) > 1 || count(8) > 1 || count(10) > 2 {
        return Err(reject(header, ResponseCode::FormErr));
    }
    Message::from_vec(wire).map_err(|_| reject(header, ResponseCode::FormErr))
}

/// A response that is only a header, for a query that can't be parsed.
fn reject(header: &[u8; DNS_HEADER_LEN], code: ResponseCode) -> Outcome {
    let mut wire = [0; DNS_HEADER_LEN];
    wire[..2].copy_from_slice(&header[..2]);
    // Response flag, with the opcode and "recursion desired" of the query.
    wire[2] = 0x80 | (header[2] & 0x79);
    wire[3] = code.low();
    frame(&wire).map_or(Outcome::Close, Outcome::Send)
}
