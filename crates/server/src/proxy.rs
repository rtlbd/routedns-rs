//! What the proxies share: who may connect, connections to sites, and copying.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use ipnet::IpNet;
use jiff::Timestamp;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{ClientInfo, Resolver, TenantId, Trace};
use rdns_groups::{LogFormat, LogWriter};
use rdns_upstream::is_public;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::bans::Bans;
use crate::connections::{ConnectionLimits, Permit, Refusal};
use crate::listener::accept_stream;
use crate::sessions::Sessions;

const BUFFER: usize = 64 * 1024;
/// How many addresses of a site to try.
const MAX_ADDRESSES: usize = 4;

/// Where to note what clients use the proxies for.
#[derive(Clone)]
pub struct ProxyLog {
    pub writer: Arc<LogWriter>,
    pub format: LogFormat,
}

/// The connection to a site, which becomes a line of the log at its end.
pub(crate) struct Visit {
    log: Option<ProxyLog>,
    time: Timestamp,
    started: Instant,
    listener: String,
    protocol: &'static str,
    client: SocketAddr,
    pub(crate) user: Option<String>,
    /// Only if clients of the SNI proxy need a subscription.
    pub(crate) tenant: Option<TenantId>,
    pub(crate) pass: &'static str,
    pub(crate) site: Option<String>,
    pub(crate) port: Option<u16>,
    server: Option<SocketAddr>,
    status: &'static str,
    /// Bytes of the client and of the site.
    sent: AtomicU64,
    received: AtomicU64,
}

impl Visit {
    pub(crate) fn sent(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn received(&self, bytes: usize) {
        self.received.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// The connection to the site is there. What happens later isn't a failure
    /// of the proxy.
    pub(crate) fn connected(&mut self, server: &TcpStream) {
        self.server = server.peer_addr().ok();
        self.status = "ok";
    }

    pub(crate) fn failed(&mut self, error: &Closed) {
        if self.server.is_none() {
            self.status = error.reason();
        }
        // Browsers first try it without a login. And many scan the internet for
        // open ports, without asking for a site.
        let is_unknown = self.site.is_none() && self.tenant.is_none();
        let is_nothing = is_unknown && !matches!(error, Closed::Login);
        if is_nothing || matches!(error, Closed::NoLogin) {
            self.ignore();
        }
    }

    pub(crate) fn ignore(&mut self) {
        self.log = None;
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        let Some(log) = self.log.take() else { return };
        let elapsed = self.started.elapsed().as_millis() as u64;
        let event = vec![
            ("time", json!(format!("{:.6}", self.time))),
            ("event", json!("proxy")),
            ("listener", json!(self.listener)),
            ("protocol", json!(self.protocol)),
            ("client_ip", json!(self.client.ip().to_canonical())),
            ("client_port", json!(self.client.port())),
            ("user", json!(self.user.as_deref().unwrap_or_default())),
            (
                "tenant",
                json!(self.tenant.as_ref().map_or("", |t| t.as_str())),
            ),
            ("pass", json!(self.pass)),
            ("site", json!(self.site.as_deref().unwrap_or_default())),
            ("port", json!(self.port.unwrap_or_default())),
            (
                "server",
                json!(self.server.map(|s| s.to_string()).unwrap_or_default()),
            ),
            ("status", json!(self.status)),
            ("sent", json!(self.sent.load(Ordering::Relaxed))),
            ("received", json!(self.received.load(Ordering::Relaxed))),
            ("duration_ms", json!(elapsed)),
        ];
        log.writer.write(log.format.line(event));
    }
}

/// What the listeners of all kinds of proxies have in common.
pub struct ProxyListener {
    pub id: String,
    pub address: SocketAddr,
    /// More ports of this address.
    pub additional_ports: Vec<u16>,
    /// Clients that may connect. Empty means everyone.
    pub allowed_net: Vec<IpNet>,
    pub bans: Option<Arc<Bans>>,
    pub connections: Option<Arc<ConnectionLimits>>,
    pub sessions: Arc<Sessions>,
    pub timeouts: Timeouts,
    /// Connect to sites in local networks as well.
    pub allow_private: bool,
    /// Clients can choose any site, so failures aren't worth a warning.
    pub any_site: bool,
    pub metrics: ProxyMetrics,
    pub log: Option<ProxyLog>,
}

#[derive(Debug, Clone)]
pub struct Timeouts {
    /// For the first message of the client.
    pub hello: Duration,
    /// For the connection to a server.
    pub connect: Duration,
    /// For the answer of an HTTP proxy, which has to connect as well.
    pub tunnel: Duration,
    /// Connections are closed if nothing is sent for this long.
    pub idle: Duration,
    /// How long a server that failed is only used if there is no other.
    pub retry: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(5),
            connect: Duration::from_secs(3),
            tunnel: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            retry: Duration::from_secs(30),
        }
    }
}

pub struct ProxyMetrics {
    /// Connections that were forwarded, for each server or user.
    pub(crate) forwarded: CounterMap,
    /// Failures of each server.
    failed: CounterMap,
    sessions: Counter,
    pub(crate) errors: CounterMap,
}

impl ProxyMetrics {
    pub fn new(id: &str, metrics: &Metrics) -> Self {
        Self {
            forwarded: metrics.map(&format!("listener.{id}.forward")),
            failed: metrics.map(&format!("listener.{id}.failure")),
            sessions: metrics.counter(&format!("listener.{id}.session")),
            errors: metrics.map(&format!("listener.{id}.error")),
        }
    }
}

/// One kind of proxy.
pub(crate) trait Protocol: Send + Sync + Sized + 'static {
    const NAME: &str;

    fn listener(&self) -> &ProxyListener;

    /// Serves a client.
    fn connection(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        shutdown: CancellationToken,
    ) -> impl Future<Output = Result<(), Closed>> + Send;
}

/// A proxy that is ready to accept connections.
pub struct Bound<P> {
    proxy: Arc<P>,
    sockets: Vec<TcpListener>,
}

impl ProxyListener {
    pub(crate) fn visit(&self, protocol: &'static str, client: SocketAddr) -> Visit {
        Visit {
            log: self.log.clone(),
            time: Timestamp::now(),
            started: Instant::now(),
            listener: self.id.clone(),
            protocol,
            client,
            user: None,
            tenant: None,
            pass: "",
            site: None,
            port: None,
            server: None,
            status: "connection",
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
        }
    }

    fn admit(&self, peer: SocketAddr) -> Result<Option<Permit>, &'static str> {
        let ip = peer.ip().to_canonical();
        if self.bans.as_ref().is_some_and(|b| b.contains(ip)) {
            return Err("banned");
        }
        if !self.allowed_net.is_empty() && !self.allowed_net.iter().any(|n| n.contains(&ip)) {
            return Err("acl");
        }
        let connections = self.connections.as_ref();
        let permit = connections.map(|c| c.address(ip, true)).transpose();
        permit.map_err(|refusal| match refusal {
            Refusal::Reason(reason) => reason,
            Refusal::Unproven => unreachable!("TCP proves the address"),
        })
    }

    /// Connects to the site itself, on the port that the client uses.
    pub(crate) async fn site(
        &self,
        resolver: &Arc<dyn Resolver>,
        name: &str,
        port: u16,
        client: IpAddr,
    ) -> Result<TcpStream, Closed> {
        let addresses = self.lookup(resolver, name, client).await;
        let addresses = addresses.inspect_err(|error| self.failed(DIRECT, Some(name), error));
        for ip in addresses.unwrap_or_default() {
            if let Ok(stream) = self.address(SocketAddr::new(ip, port), name).await {
                return Ok(stream);
            }
        }
        Err(Closed::Unavailable)
    }

    /// Connects to an address of a site.
    pub(crate) async fn address(
        &self,
        address: SocketAddr,
        name: &str,
    ) -> Result<TcpStream, Closed> {
        let stream = dial(address, &self.timeouts).await;
        stream.map_err(|error| {
            self.failed(DIRECT, Some(name), &error);
            Closed::Unavailable
        })
    }

    pub(crate) fn may_connect_to(&self, ip: IpAddr) -> bool {
        self.allow_private || is_public(ip)
    }

    async fn lookup(
        &self,
        resolver: &Arc<dyn Resolver>,
        name: &str,
        client: IpAddr,
    ) -> Result<Vec<IpAddr>, Failure> {
        let client = ClientInfo {
            source_ip: client.to_canonical(),
            tenant: None,
            listener: self.id.as_str().into(),
            server_name: None,
            http_path: None,
            trace: Trace::default(),
        };
        let failed = |error: &dyn std::fmt::Display| Failure::Lookup(error.to_string());
        let mut absolute = Name::from_ascii(name).map_err(|error| failed(&error))?;
        absolute.set_fqdn(true);
        for record_type in [RecordType::A, RecordType::AAAA] {
            let mut query = Message::query();
            query.metadata.recursion_desired = true;
            query.add_query(Query::query(absolute.clone(), record_type));
            let answer = timeout(self.timeouts.tunnel, resolver.resolve(&query, &client)).await?;
            let answer = answer.map_err(|error| failed(&error))?;
            // Aliases come with the addresses that they lead to.
            let records = answer.message().map_or(&[][..], |message| &message.answers);
            let addresses = records.iter().filter_map(|record| record.data.ip_addr());
            // Whoever owns the name could lead clients into our own network.
            let allowed = addresses.filter(|ip| self.may_connect_to(*ip));
            let addresses: Vec<_> = allowed.take(MAX_ADDRESSES).collect();
            if !addresses.is_empty() {
                return Ok(addresses);
            }
        }
        Err(Failure::NoAddress)
    }

    pub(crate) fn failed(&self, server: &str, name: Option<&str>, error: &Failure) {
        self.metrics.failed.inc(server);
        // Otherwise clients could fill the log.
        if self.any_site || matches!(error, Failure::Refused(_) | Failure::NoAddress) {
            debug!(listener = %self.id, name, server, %error, "can't forward");
        } else {
            warn!(listener = %self.id, name, server, %error, "can't forward");
        }
    }
}

/// What the metrics call the sites themselves.
pub(crate) const DIRECT: &str = "direct";

#[derive(Debug, thiserror::Error)]
pub(crate) enum Closed {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("this isn't TLS: {0}")]
    Tls(#[from] rustls::Error),
    #[error("there is no route for {0:?}")]
    NoRoute(Option<String>),
    #[error("no server is available")]
    Unavailable,
    #[error("the name leads back to this server")]
    Loop,
    #[error("clients may not connect to this site")]
    Forbidden,
    #[error("the user name or the password is wrong")]
    Login,
    #[error("a user name and a password are needed")]
    NoLogin,
    #[error("invalid request: {0}")]
    Invalid(&'static str),
    #[error("the client was banned")]
    Banned,
    #[error("the client needs a subscription: {0}")]
    Subscription(&'static str),
}

impl Closed {
    /// What the metrics call it.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Io(_) => "connection",
            Self::Tls(_) => "tls",
            Self::NoRoute(_) => "no-route",
            Self::Unavailable => "unavailable",
            Self::Loop => "loop",
            Self::Forbidden => "forbidden",
            Self::Login | Self::NoLogin => "login",
            Self::Invalid(_) => "invalid",
            Self::Banned => "banned",
            Self::Subscription(reason) => reason,
        }
    }
}

/// Names as in blocklists of the format "domain".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamePattern {
    /// `example.com`
    Exact(String),
    /// `.example.com`, which is the domain and everything below it.
    Domain(String),
    /// `*.example.com`, which is only what is below it.
    Below(String),
}

impl NamePattern {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let text = text.to_ascii_lowercase();
        let (kind, name): (fn(String) -> Self, _) = if let Some(name) = text.strip_prefix("*.") {
            (Self::Below, name)
        } else if let Some(name) = text.strip_prefix('.') {
            (Self::Domain, name)
        } else {
            (Self::Exact, text.as_str())
        };
        let is_label = |label: &str| {
            let is_valid = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            !label.is_empty() && label.chars().all(is_valid)
        };
        anyhow::ensure!(
            name.split('.').all(is_label),
            "invalid name {text:?}: use \"a.example\", \".a.example\" with all names below it, \
             or \"*.a.example\" for only those"
        );
        Ok(kind(name.to_owned()))
    }

    /// `name` has to be in lower case.
    pub(crate) fn matches(&self, name: &str) -> bool {
        let is_below = |domain: &str| {
            let rest = name.strip_suffix(domain);
            rest.is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))
        };
        match self {
            Self::Exact(domain) => name == domain,
            Self::Domain(domain) => name == domain || is_below(domain),
            Self::Below(domain) => is_below(domain),
        }
    }
}

pub(crate) async fn dial(address: SocketAddr, timeouts: &Timeouts) -> Result<TcpStream, Failure> {
    let stream = timeout(timeouts.connect, TcpStream::connect(address)).await;
    let late = |_| Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
    let stream = stream.unwrap_or_else(late);
    let stream = stream.map_err(Failure::Unreachable)?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    /// There is no connection to the server.
    #[error("{0}")]
    Unreachable(io::Error),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("the proxy wants a user name and password that it accepts")]
    Login,
    #[error("the HTTP proxy answered with status {0}")]
    Refused(u16),
    #[error("the SOCKS5 proxy answered with code {0}")]
    Socks(u8),
    #[error("the site has no public address")]
    NoAddress,
    #[error("can't look up the site: {0}")]
    Lookup(String),
}

#[expect(private_bounds, reason = "there are no others")]
impl<P: Protocol> Bound<P> {
    pub(crate) async fn new(proxy: P) -> anyhow::Result<Self> {
        let ProxyListener {
            address,
            additional_ports,
            ..
        } = proxy.listener();
        let mut sockets = vec![TcpListener::bind(address).await?];
        for port in additional_ports {
            let socket = TcpListener::bind((address.ip(), *port)).await;
            sockets.push(socket.with_context(|| format!("port {port}"))?);
        }
        Ok(Self {
            proxy: Arc::new(proxy),
            sockets,
        })
    }

    /// The address of each port, in the order of the configuration.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.sockets.iter().map(TcpListener::local_addr).collect()
    }

    /// Serves clients until `shutdown`, and then those that are connected.
    pub async fn serve(self, shutdown: CancellationToken) {
        let mut accepting = JoinSet::new();
        for socket in self.sockets {
            accepting.spawn(accept(self.proxy.clone(), socket, shutdown.clone()));
        }
        accepting.join_all().await;
    }
}

async fn accept<P: Protocol>(proxy: Arc<P>, socket: TcpListener, shutdown: CancellationToken) {
    let listener = proxy.listener();
    if let Ok(address) = socket.local_addr() {
        info!(listener = %listener.id, %address, protocol = P::NAME, "listening");
    }
    let connections = TaskTracker::new();
    while let Some((stream, peer)) = accept_stream(&listener.id, &socket, &shutdown).await {
        // Listed before it is checked, or else a ban could miss it.
        let close = CancellationToken::new();
        let id = listener.id.as_str().into();
        let tracked = listener.sessions.track(peer.ip(), None, id, close.clone());
        let permit = match listener.admit(peer) {
            Ok(permit) => permit,
            Err(reason) => {
                listener.metrics.errors.inc(reason);
                continue;
            }
        };
        listener.metrics.sessions.inc();
        let (proxy, shutdown) = (proxy.clone(), shutdown.clone());
        connections.spawn(async move {
            let (_permit, _tracked) = (permit, tracked);
            let result = tokio::select! {
                result = proxy.connection(stream, peer, shutdown) => result,
                () = close.cancelled() => Err(Closed::Banned),
            };
            let Err(error) = result else { return };
            let ProxyListener { id, metrics, .. } = proxy.listener();
            metrics.errors.inc(error.reason());
            if matches!(error, Closed::Loop) {
                warn!(listener = %id, %error, "connection closed");
            } else {
                debug!(listener = %id, %peer, %error, "connection closed");
            }
        });
    }
    drop(socket);
    connections.close();
    connections.wait().await;
}

/// Copies in both directions until both sides are done.
pub(crate) async fn relay(
    client: TcpStream,
    server: TcpStream,
    idle: Duration,
    visit: &Visit,
) -> io::Result<()> {
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    let activity = Activity::new(idle);
    tokio::try_join!(
        copy(client_read, server_write, &activity, |n| visit.sent(n)),
        copy(server_read, client_write, &activity, |n| visit.received(n)),
    )?;
    Ok(())
}

async fn copy(
    read: OwnedReadHalf,
    mut write: OwnedWriteHalf,
    activity: &Activity,
    count: impl Fn(usize),
) -> io::Result<()> {
    loop {
        activity.during(read.readable()).await?;
        // Only while there is something to copy. Most connections are idle, and
        // buffers would take most of their memory.
        let mut buffer = Vec::with_capacity(BUFFER);
        match read.try_read_buf(&mut buffer) {
            Ok(0) => break,
            Ok(len) => count(len),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
        activity.during(write.write_all(&buffer)).await?;
    }
    write.shutdown().await
}

/// When something was last sent, in either direction.
pub(crate) struct Activity {
    started: Instant,
    /// Milliseconds after `started`.
    last: AtomicU64,
    idle: Duration,
}

impl Activity {
    pub(crate) fn new(idle: Duration) -> Self {
        Self {
            started: Instant::now(),
            last: AtomicU64::new(0),
            idle,
        }
    }

    pub(crate) fn now(&self) {
        let now = self.started.elapsed().as_millis() as u64;
        self.last.fetch_max(now, Ordering::Relaxed);
    }

    /// Waits until nothing has happened for too long.
    pub(crate) async fn end(&self) -> io::Error {
        loop {
            let last = self.last.load(Ordering::Relaxed);
            sleep_until(self.started + Duration::from_millis(last) + self.idle).await;
            // The other direction may have been busy.
            if self.last.load(Ordering::Relaxed) == last {
                return io::ErrorKind::TimedOut.into();
            }
        }
    }

    async fn during(&self, action: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        tokio::select! {
            biased;
            result = action => {
                self.now();
                result
            }
            error = self.end() => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let matches = |pattern: &str, name: &str| {
            let pattern = NamePattern::parse(pattern).unwrap();
            pattern.matches(name)
        };
        assert!(matches("a.example", "a.example"));
        assert!(!matches("a.example", "b.a.example"));
        assert!(matches(".A.example", "a.example"));
        assert!(matches(".a.example", "c.b.a.example"));
        assert!(!matches("*.a.example", "a.example"));
        assert!(matches("*.a.example", "c.b.a.example"));
        for pattern in ["a.example", ".a.example", "*.a.example"] {
            assert!(!matches(pattern, "ba.example"), "{pattern}");
            assert!(!matches(pattern, "a.example.com"), "{pattern}");
            assert!(!matches(pattern, ".a.example"), "{pattern}");
        }
        for invalid in ["", ".", "*.", "*", "a..b", "a.*.b", "a b", "a.example."] {
            assert!(NamePattern::parse(invalid).is_err(), "{invalid:?}");
        }
    }
}
