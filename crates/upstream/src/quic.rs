//! DNS over QUIC (RFC 9250): one connection, and a stream for each query.

use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::{Pin, pin};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context;
use async_trait::async_trait;
use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    AsyncTimer, AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, ReadError,
    ReadExactError, RecvStream, Runtime, SendStream, TokioRuntime, TransportConfig, WriteError,
};
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, pad};
use tokio::sync::{Mutex, watch};
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::{PADDING_BLOCK, Stats};

/// Reopening a connection is cheap, so there is no need to keep it alive.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a query waits for a stream before it gets a new connection. Servers
/// allow about a hundred at a time, and some don't notice the end of each.
const STREAM_WAIT: Duration = Duration::from_millis(100);
/// Error codes of DNS over QUIC.
const NO_ERROR: u32 = 0;
const PROTOCOL_ERROR: u32 = 2;

pub struct QuicOptions {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    pub server_name: String,
    /// The protocol name is added to it.
    pub tls: Arc<rustls::ClientConfig>,
    /// Send queries along with the handshake when the server is known. Someone
    /// who records them can send them again, which does no harm.
    pub early_data: bool,
}

/// A resolver that forwards queries to one server.
pub struct QuicClient {
    id: String,
    timeout: Duration,
    early_data: bool,
    connector: Connector,
    stats: Stats,
    current: Mutex<Option<Open>>,
}

/// Opens connections to one server.
pub(crate) struct Connector {
    host: String,
    port: u16,
    server_name: String,
    /// Remembers sessions, for quicker handshakes.
    config: ClientConfig,
}

#[derive(Clone)]
pub(crate) struct Open {
    pub(crate) connection: Connection,
    /// False while queries are sent as early data.
    ready: watch::Receiver<bool>,
    gate: Gate,
}

/// Lets either the connection or one query do something, but not both at once.
///
/// Otherwise the connection could send a query before it is marked as the end
/// of its stream, which then follows in another packet. Servers that only read
/// the query, such as RouteDNS, never see that, and count the stream as open
/// forever. After about 65,000 queries none was left.
#[derive(Debug, Clone, Default)]
struct Gate(Arc<std::sync::Mutex<()>>);

impl Gate {
    async fn run<T>(&self, future: impl Future<Output = T>) -> T {
        let mut future = pin!(future);
        poll_fn(|context| {
            let _hold = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            future.as_mut().poll(context)
        })
        .await
    }
}

impl Runtime for Gate {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let gate = self.clone();
        tokio::spawn(async move { gate.run(future).await });
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

enum Failure {
    /// The query can be tried again, on a new connection if this one is closed.
    Retry(String),
    /// With the name for the metrics.
    Final(&'static str, String),
}

impl Connector {
    pub(crate) fn new(
        host: String,
        port: u16,
        server_name: String,
        mut tls: rustls::ClientConfig,
        idle_timeout: Duration,
    ) -> anyhow::Result<Self> {
        // Its own sessions: those of other protocols are of no use here.
        tls.resumption = rustls::client::Resumption::in_memory_sessions(8);
        let tls = QuicClientConfig::try_from(tls).context("TLS doesn't support QUIC")?;
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(idle_timeout.try_into()?));
        // Servers open none, except for three of HTTP/3.
        transport.max_concurrent_bidi_streams(0u8.into());
        transport.max_concurrent_uni_streams(8u8.into());
        let mut config = ClientConfig::new(Arc::new(tls));
        config.transport_config(Arc::new(transport));
        Ok(Self {
            host,
            port,
            server_name,
            config,
        })
    }

    pub(crate) async fn connect(&self, early_data: bool) -> io::Result<Open> {
        let mut last_error = io::ErrorKind::NotFound.into();
        for address in tokio::net::lookup_host((self.host.as_str(), self.port)).await? {
            match self.connect_to(address, early_data).await {
                Ok(open) => return Ok(open),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    async fn connect_to(&self, address: SocketAddr, early_data: bool) -> io::Result<Open> {
        let local: SocketAddr = match address {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        // It lives as long as the connection.
        let gate = Gate::default();
        let socket = UdpSocket::bind(local)?;
        let runtime = Arc::new(gate.clone());
        let endpoint = Endpoint::new(EndpointConfig::default(), None, socket, runtime)?;
        let mut connecting = endpoint
            .connect_with(self.config.clone(), address, &self.server_name)
            .map_err(io::Error::other)?;
        if early_data {
            match connecting.into_0rtt() {
                Ok((connection, accepted)) => {
                    let (sender, ready) = watch::channel(false);
                    tokio::spawn(async move {
                        let accepted = accepted.await;
                        debug!(accepted, "handshake with early data finished");
                        sender.send_replace(true);
                    });
                    return Ok(Open {
                        connection,
                        ready,
                        gate,
                    });
                }
                Err(unchanged) => connecting = unchanged,
            }
        }
        Ok(Open {
            connection: connecting.await?,
            ready: watch::channel(true).1,
            gate,
        })
    }
}

impl QuicClient {
    /// Doesn't connect yet.
    pub fn new(
        id: impl Into<String>,
        options: QuicOptions,
        metrics: &Metrics,
    ) -> anyhow::Result<Self> {
        let id = id.into();
        let mut tls = rustls::ClientConfig::clone(&options.tls);
        tls.alpn_protocols = vec![b"doq".to_vec()];
        tls.enable_early_data = options.early_data;
        Ok(Self {
            stats: Stats::new(&id, metrics),
            id,
            timeout: options.timeout,
            early_data: options.early_data,
            connector: Connector::new(
                options.host,
                options.port,
                options.server_name,
                tls,
                IDLE_TIMEOUT,
            )?,
            current: Mutex::new(None),
        })
    }

    /// The current connection, or a new one. Others wait while it is opened.
    async fn connection(&self) -> io::Result<Open> {
        let mut current = self.current.lock().await;
        if let Some(open) = &*current
            && open.connection.close_reason().is_none()
        {
            return Ok(open.clone());
        }
        *current = None;
        let open = self.connector.connect(self.early_data).await?;
        *current = Some(open.clone());
        Ok(open)
    }

    /// Lets others open a new connection. Queries on this one can still finish.
    async fn retire(&self, connection: &Connection) {
        let mut current = self.current.lock().await;
        let id = connection.stable_id();
        if current
            .as_ref()
            .is_some_and(|open| open.connection.stable_id() == id)
        {
            *current = None;
        }
    }

    async fn exchange(&self, frame: &[u8], early: bool) -> Result<Vec<u8>, Failure> {
        let mut result = Err(Failure::Retry(String::new()));
        // The server may close a connection just as it is used again, or
        // refuse early data, so such a query gets a second chance.
        for _ in 0..2 {
            let mut open = self.connection().await.map_err(|error| {
                warn!(host = self.connector.host, %error, "can't connect to upstream server");
                Failure::Final("getstream", format!("can't connect: {error}"))
            })?;
            if !early {
                // Fails when the connection does, which is noticed below.
                let _ = open.ready.wait_for(|ready| *ready).await;
            }
            let watchdog = CloseIfSilent::new(&open.connection);
            result = match timeout(STREAM_WAIT, open.connection.open_bi()).await {
                Ok(Ok(streams)) => ask(streams, &open.gate, frame).await,
                Ok(Err(error)) => Err(Failure::Retry(error.to_string())),
                Err(_) => {
                    debug!(host = self.connector.host, "no free stream");
                    self.retire(&open.connection).await;
                    Err(Failure::Retry("no free stream".into()))
                }
            };
            watchdog.finished();
            if !matches!(result, Err(Failure::Retry(_))) {
                break;
            }
        }
        result
    }
}

/// Closes a connection when a query times out and nothing at all came from the
/// server in the meantime, as it probably has forgotten about us.
pub(crate) struct CloseIfSilent<'a> {
    connection: &'a Connection,
    received: u64,
    finished: bool,
}

impl<'a> CloseIfSilent<'a> {
    pub(crate) fn new(connection: &'a Connection) -> Self {
        Self {
            connection,
            received: connection.stats().udp_rx.datagrams,
            finished: false,
        }
    }

    pub(crate) fn finished(mut self) {
        self.finished = true;
    }
}

impl Drop for CloseIfSilent<'_> {
    fn drop(&mut self) {
        if !self.finished && self.connection.stats().udp_rx.datagrams == self.received {
            self.connection.close(NO_ERROR.into(), b"");
        }
    }
}

async fn ask(
    (mut send, mut receive): (SendStream, RecvStream),
    gate: &Gate,
    frame: &[u8],
) -> Result<Vec<u8>, Failure> {
    let retry = |error: &dyn std::fmt::Display| Failure::Retry(error.to_string());
    let write = |error: WriteError| match error {
        WriteError::ConnectionLost(_) | WriteError::ZeroRttRejected => retry(&error),
        _ => Failure::Final("write", error.to_string()),
    };
    let read = |error: ReadExactError| match error {
        ReadExactError::ReadError(ReadError::ConnectionLost(_) | ReadError::ZeroRttRejected) => {
            retry(&error)
        }
        _ => Failure::Final("read", error.to_string()),
    };
    gate.run(async {
        send.write_all(frame).await?;
        // Only fails if it was finished before.
        let _ = send.finish();
        Ok(())
    })
    .await
    .map_err(write)?;
    let mut len = [0; 2];
    receive.read_exact(&mut len).await.map_err(read)?;
    let mut wire = vec![0; u16::from_be_bytes(len).into()];
    receive.read_exact(&mut wire).await.map_err(read)?;
    Ok(wire)
}

#[async_trait]
impl Resolver for QuicClient {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let started = Instant::now();
        let fail = |error: String| ResolveError(format!("{}: {error}", self.id));
        let mut outgoing = query.clone();
        // Streams tell queries apart, and the ID has to be zero.
        outgoing.metadata.id = 0;
        if let Some(edns) = &mut outgoing.edns {
            edns.options_mut().remove(EdnsCode::Keepalive);
        }
        pad(&mut outgoing, PADDING_BLOCK);
        let wire = outgoing.to_vec().map_err(|e| fail(e.to_string()))?;
        // Can't be longer: it comes from a message of that size.
        let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
        frame.extend(wire);

        self.stats.queries.inc();
        // Only queries can be repeated without harm.
        let early = query.metadata.op_code == OpCode::Query;
        let wire = match timeout(self.timeout, self.exchange(&frame, early)).await {
            Ok(Ok(wire)) => wire,
            Ok(Err(Failure::Retry(error))) => {
                self.stats.errors.inc("server_term");
                return Err(fail(error));
            }
            Ok(Err(Failure::Final(name, error))) => {
                self.stats.errors.inc(name);
                return Err(fail(error));
            }
            Err(_) => {
                self.stats.errors.inc("querytimeout");
                return Err(fail("query timed out".into()));
            }
        };
        let response = self.stats.response(&wire, query).map_err(fail)?;
        let edns = response.edns.as_ref();
        if edns.is_some_and(|e| e.option(EdnsCode::Keepalive).is_some()) {
            // RFC 9250 makes this a fatal error.
            self.stats.errors.inc("keepalive");
            if let Some(open) = self.current.lock().await.take() {
                open.connection.close(PROTOCOL_ERROR.into(), b"");
            }
            return Err(fail("server sent a TCP keepalive option".into()));
        }
        client.trace.upstream(&self.id, started.elapsed());
        Ok(Answer::Upstream(UpstreamAnswer::new(response)))
    }
}

#[cfg(test)]
mod tests;
