//! Clients for upstream servers: DNS over UDP, TCP, TLS, DTLS, HTTPS and QUIC, and
//! oblivious DNS over HTTPS.
//!
//! Except with UDP, queries to a server share a connection, which is opened when
//! needed and closed after a while without responses.

mod https;
mod link;
mod odoh;
mod quic;
mod udp;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use hickory_proto::op::{Edns, Message, MessageType, Query};
use hickory_proto::rr::{Name, RecordType};
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{
    Answer, ClientInfo, ResolveError, Resolver, TenantId, UpstreamAnswer, pad, rcode_name,
    strip_padding,
};
pub use rdns_dtls::MAX_MESSAGE;
use rdns_dtls::{Session, Settings};
use rdns_proxy_protocol::{TENANT_TLV, Tlv, encode_v2};
use rustls::RootCertStore;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

pub use https::{HttpMethod, HttpsClient, HttpsOptions};
pub use link::{Link, MIN_SECRET};
pub use odoh::{
    CONFIG_PATH as ODOH_CONFIG_PATH, ForwardError, MEDIA_TYPE as ODOH_MEDIA_TYPE, OdohClient,
    OdohForwarder, OdohOptions, is_public,
};
pub use quic::{QuicClient, QuicOptions};
pub use udp::{UdpClient, UdpOptions};

/// A connection is closed when nothing was received for this long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Queries over TLS are padded to a multiple of this (RFC 8467).
const PADDING_BLOCK: usize = 128;

pub struct Options {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    pub transport: Transport,
    /// Tell the server the address and the tenant of the client with the PROXY
    /// protocol. Then clients don't share connections. Not for DTLS.
    pub proxy_protocol: bool,
}

pub enum Transport {
    Tcp,
    Tls(Tls),
    /// To another server of ours, as in [`Link`]. Unlike with TLS, the PROXY
    /// header is encrypted as well. [`StreamClient::encrypt`] switches between
    /// this and plain TCP.
    Link(Link),
    Dtls {
        settings: Settings,
        /// The longest response to ask for, up to [`MAX_MESSAGE`]. A longer
        /// one is truncated, and there is no other way to get it.
        payload: u16,
    },
}

pub struct Tls {
    pub server_name: ServerName<'static>,
    pub config: Arc<rustls::ClientConfig>,
}

/// A TLS configuration that trusts the certificates in the file `ca`, or else
/// those of the operating system. `client` are the files with the certificate
/// and key to show to servers.
pub fn tls_config(
    ca: Option<&Path>,
    client: Option<(&Path, &Path)>,
) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(trusted(ca)?);
    let config = match client {
        None => config.with_no_client_auth(),
        Some(files) => {
            let (certificates, key) = identity(files)?;
            config.with_client_auth_cert(certificates, key)?
        }
    };
    Ok(Arc::new(config))
}

/// The same for DTLS, for a server with this name.
pub fn dtls_settings(
    server_name: String,
    ca: Option<&Path>,
    client: Option<(&Path, &Path)>,
) -> anyhow::Result<Settings> {
    let identity = client.map(identity).transpose()?;
    let identity = identity.as_ref().map(|(chain, key)| (chain.clone(), key));
    Settings::client(server_name, trusted(ca)?, identity)
}

fn trusted(ca: Option<&Path>) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca {
        let read = || format!("reading certificates from {}", path.display());
        for cert in CertificateDer::pem_file_iter(path).with_context(read)? {
            roots.add(cert.with_context(read)?)?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for error in &native.errors {
            warn!(%error, "can't load a system certificate");
        }
        roots.add_parsable_certificates(native.certs);
    }
    anyhow::ensure!(!roots.is_empty(), "no trusted certificates were found");
    Ok(roots)
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn identity((certificate, key): (&Path, &Path)) -> anyhow::Result<Identity> {
    let read = |path: &Path| format!("reading {}", path.display());
    let certificates = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| read(certificate))?;
    let key = private_key(key)?;
    Ok((certificates, key))
}

/// Reads a private key. The errors don't have any part of the file in them.
pub fn private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let key = PrivateKeyDer::from_pem_file(path).map_err(|error| match error {
        pem::Error::Io(error) => error.into(),
        pem::Error::NoItemsFound => anyhow::anyhow!("there is no private key in it"),
        _ => anyhow::anyhow!("it isn't a valid PEM file"),
    });
    key.with_context(|| format!("reading {}", path.display()))
}

/// A resolver that forwards queries to one server.
pub struct StreamClient {
    id: String,
    shared: Arc<Shared>,
    connections: Mutex<Connections>,
}

/// Queues of the open connections.
#[derive(Default)]
struct Connections {
    /// There is only one, without a source, if the server isn't told about
    /// clients.
    queues: HashMap<Option<Source>, mpsc::Sender<Request>>,
    /// Size at which to look for those that were closed.
    clean_at: usize,
}

/// Who asks, for the PROXY protocol.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Source {
    ip: IpAddr,
    tenant: Option<TenantId>,
}

struct Shared {
    options: Options,
    /// Whether to use the encryption of a link.
    encrypt: AtomicBool,
    stats: Stats,
}

struct Stats {
    queries: Counter,
    responses: CounterMap,
    errors: CounterMap,
    max_queue: Counter,
}

impl Stats {
    fn new(id: &str, metrics: &Metrics) -> Self {
        Self {
            queries: metrics.counter(&format!("client.{id}.query")),
            responses: metrics.map(&format!("client.{id}.response")),
            errors: metrics.map(&format!("client.{id}.error")),
            max_queue: metrics.counter(&format!("client.{id}.maxqueue")),
        }
    }

    /// Checks that this is a response to `query`.
    fn response(&self, wire: &[u8], query: &Message) -> Result<Message, String> {
        let mut response = Message::from_vec(wire).map_err(|e| {
            self.errors.inc("read");
            format!("unreadable response: {e}")
        })?;
        if response.metadata.message_type != MessageType::Response
            || (!response.queries.is_empty() && response.queries != query.queries)
        {
            self.errors.inc("unexpected_a");
            return Err("response doesn't match the query".into());
        }
        response.metadata.id = query.metadata.id;
        self.responses
            .inc(rcode_name(response.metadata.response_code));
        Ok(response)
    }
}

struct Request {
    wire: Vec<u8>,
    reply: oneshot::Sender<Result<Vec<u8>, Failure>>,
}

#[derive(Debug, Clone)]
struct Failure(String);

impl StreamClient {
    pub fn new(id: impl Into<String>, options: Options, metrics: &Metrics) -> Self {
        let id = id.into();
        let shared = Shared {
            encrypt: matches!(options.transport, Transport::Link(_)).into(),
            options,
            stats: Stats::new(&id, metrics),
        };
        Self {
            id,
            shared: Arc::new(shared),
            connections: Mutex::default(),
        }
    }

    /// Whether the connections are encrypted.
    pub fn is_encrypted(&self) -> bool {
        match self.shared.options.transport {
            Transport::Tcp => false,
            Transport::Link(_) => self.shared.encrypt.load(Ordering::Relaxed),
            Transport::Tls(_) | Transport::Dtls { .. } => true,
        }
    }

    /// Whether [`Self::encrypt`] can switch it on and off.
    pub fn is_link(&self) -> bool {
        matches!(self.shared.options.transport, Transport::Link(_))
    }

    /// Whether to use the encryption of a link. Queries go through new
    /// connections from now on.
    pub fn encrypt(&self, encrypt: bool) {
        let mut connections = self.connections.lock().unwrap();
        if self.shared.encrypt.swap(encrypt, Ordering::Relaxed) != encrypt {
            // Queries that are lost with them are sent again.
            connections.queues.clear();
        }
    }

    /// Asks the server something over a connection of its own, to find out
    /// whether it works with or without the encryption of a link. Returns how
    /// long that took.
    pub async fn check(&self, encrypt: bool) -> Result<Duration, ResolveError> {
        let fail = |error: String| ResolveError(format!("{}: {error}", self.id));
        let shared = &self.shared;
        let start = Instant::now();
        let mut query = Message::query();
        query.add_query(Query::query(Name::root(), RecordType::NS));
        let wire = query.to_vec().map_err(|e| fail(e.to_string()))?;
        let exchange = async {
            // The server gets our own address, since no client asks.
            let source = shared.options.proxy_protocol.then_some(None);
            let mut stream = shared.connect(source, encrypt).await?;
            stream.write_u16(wire.len() as u16).await?;
            stream.write_all(&wire).await?;
            stream.flush().await?;
            let mut answer = vec![0; stream.read_u16().await?.into()];
            stream.read_exact(&mut answer).await?;
            io::Result::Ok(answer)
        };
        let answer = match timeout(shared.options.timeout, exchange).await {
            Ok(answer) => answer.map_err(|e| fail(e.to_string()))?,
            Err(_) => return Err(fail("no answer in time".into())),
        };
        let took = start.elapsed();
        // Even a failure shows that the server is there.
        shared.stats.response(&answer, &query).map_err(fail)?;
        Ok(took)
    }

    /// The queue of the open connection for this source, or of a new one.
    fn connection(&self, source: Option<&Source>) -> mpsc::Sender<Request> {
        let mut connections = self.connections.lock().unwrap();
        let source = source.cloned();
        if let Some(queue) = connections.queues.get(&source)
            && !queue.is_closed()
        {
            return queue.clone();
        }
        if connections.queues.len() >= connections.clean_at.max(64) {
            connections.queues.retain(|_, queue| !queue.is_closed());
            connections.clean_at = connections.queues.len() * 2;
        }
        let (queue, requests) = mpsc::channel(1024);
        let connection = self.shared.clone().connection(source.clone(), requests);
        tokio::spawn(connection);
        connections.queues.insert(source, queue.clone());
        queue
    }

    async fn exchange(&self, wire: Vec<u8>, source: Option<&Source>) -> Result<Vec<u8>, Failure> {
        // The server may close a connection just as it is used again, so an
        // unanswered query gets a second chance on a new connection.
        for _ in 0..2 {
            let (reply, response) = oneshot::channel();
            let request = Request {
                wire: wire.clone(),
                reply,
            };
            if self.connection(source).send(request).await.is_ok()
                && let Ok(result) = response.await
            {
                return result;
            }
        }
        Err(Failure("connection closed without a response".into()))
    }
}

#[async_trait]
impl Resolver for StreamClient {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let started = Instant::now();
        let fail = |error: String| ResolveError(format!("{}: {error}", self.id));
        let mut outgoing = query.clone();
        match self.shared.options.transport {
            Transport::Tcp => strip_padding(&mut outgoing),
            Transport::Link(_) if !self.is_encrypted() => strip_padding(&mut outgoing),
            Transport::Tls(_) | Transport::Link(_) => pad(&mut outgoing, PADDING_BLOCK),
            Transport::Dtls { payload, .. } => {
                let edns = outgoing.edns.get_or_insert_with(Edns::new);
                edns.set_max_payload(payload);
                pad(&mut outgoing, PADDING_BLOCK);
            }
        }
        let wire = outgoing.to_vec().map_err(|e| fail(e.to_string()))?;

        let source = self.shared.options.proxy_protocol.then(|| Source {
            ip: client.source_ip.to_canonical(),
            tenant: client.tenant.clone(),
        });
        let exchange = self.exchange(wire, source.as_ref());
        let wire = match timeout(self.shared.options.timeout, exchange).await {
            Ok(result) => result.map_err(|e| fail(e.0))?,
            Err(_) => {
                self.shared.stats.errors.inc("querytimeout");
                return Err(fail("query timed out".into()));
            }
        };
        let response = self.shared.stats.response(&wire, query).map_err(fail)?;
        client.trace.upstream(&self.id, started.elapsed());
        Ok(Answer::Upstream(UpstreamAnswer::new(response)))
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

impl Shared {
    /// `source` is for the PROXY protocol: a client, or `None` for ourselves.
    async fn connect(
        &self,
        source: Option<Option<&Source>>,
        encrypt: bool,
    ) -> io::Result<Box<dyn Stream>> {
        let options = &self.options;
        let server = (options.host.as_str(), options.port);
        if let Transport::Dtls { settings, .. } = &options.transport {
            let session = Session::connect(udp::connect(server).await?, settings.clone()).await?;
            return Ok(Box::new(session.into_stream().0));
        }
        let mut stream = TcpStream::connect(server).await?;
        stream.set_nodelay(true)?;
        let header = match source {
            None => Vec::new(),
            Some(Some(source)) => header(source, stream.peer_addr()?)?,
            Some(None) => {
                let source = Source {
                    ip: stream.local_addr()?.ip().to_canonical(),
                    tenant: None,
                };
                header(&source, stream.peer_addr()?)?
            }
        };
        if let Transport::Link(link) = &options.transport
            && encrypt
        {
            let connector = TlsConnector::from(link.client.clone());
            let stream = connector.connect(Link::server_name(), stream).await;
            let mut stream = stream.map_err(link::explain)?;
            stream.write_all(&header).await?;
            return Ok(Box::new(stream));
        }
        stream.write_all(&header).await?;
        let Transport::Tls(tls) = &options.transport else {
            return Ok(Box::new(stream));
        };
        let stream = TlsConnector::from(tls.config.clone())
            .connect(tls.server_name.clone(), stream)
            .await?;
        Ok(Box::new(stream))
    }

    /// Opens a connection and uses it for `requests` until it ends. Requests
    /// that are dropped unanswered can be tried on another connection.
    async fn connection(
        self: Arc<Self>,
        source: Option<Source>,
        mut requests: mpsc::Receiver<Request>,
    ) {
        let host = &self.options.host;
        // For this connection, also if it changes meanwhile.
        let encrypt = self.encrypt.load(Ordering::Relaxed);
        let source = self.options.proxy_protocol.then_some(source.as_ref());
        let connected = timeout(self.options.timeout, self.connect(source, encrypt)).await;
        let stream = match connected.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
            Ok(stream) => stream,
            Err(error) => {
                self.stats.errors.inc("open");
                warn!(host, %error, "can't connect to upstream server");
                requests.close();
                while let Some(request) = requests.recv().await {
                    let failure = Failure(format!("can't connect: {error}"));
                    let _ = request.reply.send(Err(failure));
                }
                return;
            }
        };
        let mut pending = Pending::default();
        let result = self.exchange(stream, &mut requests, &mut pending).await;
        pending.forget_abandoned();
        if let Err(error) = result
            && !pending.replies.is_empty()
        {
            self.stats.errors.inc("server_term");
            debug!(host, %error, "upstream connection failed");
        }
    }

    async fn exchange(
        &self,
        stream: Box<dyn Stream>,
        requests: &mut mpsc::Receiver<Request>,
        pending: &mut Pending,
    ) -> io::Result<()> {
        let (mut read, mut write) = tokio::io::split(stream);
        let mut input = BytesMut::new();
        let mut output = BytesMut::new();
        let mut unsent = false;
        // Nothing tells that a server without a connection is gone, or has
        // forgotten the connection.
        let patience = match self.options.transport {
            Transport::Dtls { .. } => self.options.timeout,
            _ => IDLE_TIMEOUT,
        };
        let mut deadline = Instant::now() + IDLE_TIMEOUT;
        loop {
            tokio::select! {
                request = requests.recv() => {
                    // `None` when the client itself is gone.
                    let Some(request) = request else { return Ok(()) };
                    if pending.replies.is_empty() {
                        deadline = Instant::now() + patience;
                    }
                    let mut wire = request.wire;
                    let id = pending.add(request.reply);
                    wire[..2].copy_from_slice(&id.to_be_bytes());
                    // Can't be longer: it comes from a message of that size.
                    output.put_u16(wire.len() as u16);
                    output.put_slice(&wire);
                    unsent = true;
                    self.stats.queries.inc();
                    self.stats.max_queue.raise_to(pending.replies.len() as i64);
                }
                result = send(&mut write, &mut output), if unsent => {
                    result?;
                    unsent = false;
                }
                result = read.read_buf(&mut input) => {
                    if result? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    while let Some(len) = input.first_chunk::<2>() {
                        let len = usize::from(u16::from_be_bytes(*len));
                        if input.len() < 2 + len {
                            break;
                        }
                        input.advance(2);
                        let wire = input.split_to(len);
                        let reply = wire
                            .first_chunk::<2>()
                            .and_then(|id| pending.replies.remove(&u16::from_be_bytes(*id)));
                        match reply {
                            Some(reply) => {
                                // Fails if the query timed out in the meantime.
                                let _ = reply.send(Ok(wire.to_vec()));
                            }
                            None => self.stats.errors.inc("unexpected_a"),
                        }
                    }
                    deadline = Instant::now()
                        + if pending.replies.is_empty() {
                            IDLE_TIMEOUT
                        } else {
                            patience
                        };
                }
                () = sleep_until(deadline) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }
}

/// The first bytes of a connection for this client. Its port isn't known.
fn header(source: &Source, server: SocketAddr) -> io::Result<Vec<u8>> {
    let tenant = source.tenant.as_ref().map(|tenant| Tlv {
        kind: TENANT_TLV,
        value: tenant.as_str().into(),
    });
    let server = SocketAddr::new(server.ip().to_canonical(), server.port());
    encode_v2(SocketAddr::new(source.ip, 0), server, tenant.as_slice()).map_err(io::Error::other)
}

/// Sends everything in `output`. Can be cancelled and called again.
async fn send(write: &mut (impl AsyncWrite + Unpin), output: &mut BytesMut) -> io::Result<()> {
    while !output.is_empty() {
        write.write_buf(output).await?;
    }
    write.flush().await
}

/// Queries sent and not answered yet, by message ID.
#[derive(Default)]
struct Pending {
    replies: HashMap<u16, oneshot::Sender<Result<Vec<u8>, Failure>>>,
    last_id: u16,
    /// Size at which to look for queries that timed out.
    clean_at: usize,
}

impl Pending {
    fn add(&mut self, reply: oneshot::Sender<Result<Vec<u8>, Failure>>) -> u16 {
        if self.replies.len() >= self.clean_at.max(1024) {
            self.forget_abandoned();
            self.clean_at = self.replies.len() * 2;
        }
        if self.replies.len() > usize::from(u16::MAX) {
            // Every ID is taken. Reusing one drops the oldest query.
            self.replies.remove(&self.last_id.wrapping_add(1));
        }
        loop {
            self.last_id = self.last_id.wrapping_add(1);
            if !self.replies.contains_key(&self.last_id) {
                self.replies.insert(self.last_id, reply);
                return self.last_id;
            }
        }
    }

    fn forget_abandoned(&mut self) {
        self.replies.retain(|_, reply| !reply.is_closed());
    }
}

#[cfg(test)]
mod tests;
