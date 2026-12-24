//! Forwards TLS connections to other servers, which depend on the server name
//! that the client asks for. It doesn't decrypt anything, so clients see the
//! certificate of the real server.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use ipnet::IpNet;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{ClientInfo, Resolver};
use rdns_proxy_protocol::encode_v2;
use rdns_upstream::is_public;
use rustls::server::Acceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::bans::Bans;
use crate::connections::{ConnectionLimits, Permit, Refusal};
use crate::listener::accept_stream;

/// Far more than clients send, also with post-quantum keys.
const MAX_HELLO: usize = 16 * 1024;
const MAX_CONNECT_RESPONSE: usize = 8 * 1024;
const BUFFER: usize = 64 * 1024;
/// How many addresses of a site to try.
const MAX_ADDRESSES: usize = 4;
/// Where the random number of the client is in its first message.
const RANDOM: std::ops::Range<usize> = 11..43;

pub struct SniProxy {
    pub id: String,
    pub address: SocketAddr,
    /// More ports of this address.
    pub additional_ports: Vec<u16>,
    /// Clients that may connect. Empty means everyone.
    pub allowed_net: Vec<IpNet>,
    pub bans: Option<Arc<Bans>>,
    pub connections: Option<Arc<ConnectionLimits>>,
    /// The first one that matches is used.
    pub routes: Vec<Route>,
    pub timeouts: Timeouts,
    /// Connect to sites in local networks as well.
    pub allow_private: bool,
    pub metrics: SniProxyMetrics,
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

pub struct SniProxyMetrics {
    /// Connections that were forwarded, for each server.
    forwarded: CounterMap,
    /// Failures of each server.
    failed: CounterMap,
    sessions: Counter,
    errors: CounterMap,
}

impl SniProxyMetrics {
    pub fn new(id: &str, metrics: &Metrics) -> Self {
        Self {
            forwarded: metrics.map(&format!("listener.{id}.forward")),
            failed: metrics.map(&format!("listener.{id}.failure")),
            sessions: metrics.counter(&format!("listener.{id}.session")),
            errors: metrics.map(&format!("listener.{id}.error")),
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
    fn matches(&self, name: &str) -> bool {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Balance {
    /// The first server that works.
    FailBack,
    RoundRobin,
}

pub struct Route {
    /// Empty means every name, and clients that don't send one.
    pub names: Vec<NamePattern>,
    pub target: Target,
}

pub enum Target {
    /// The site itself, whose address this resolver knows.
    Site(Arc<dyn Resolver>),
    Servers(Servers),
}

impl Route {
    fn matches(&self, name: Option<&str>) -> bool {
        self.names.is_empty()
            || name.is_some_and(|name| self.names.iter().any(|pattern| pattern.matches(name)))
    }
}

pub struct Servers {
    pub servers: Vec<Server>,
    pub balance: Balance,
    /// Tell the servers the address of the client.
    pub proxy_protocol: bool,
    next: AtomicUsize,
}

impl Servers {
    pub fn new(servers: Vec<Server>, balance: Balance, proxy_protocol: bool) -> Self {
        Self {
            servers,
            balance,
            proxy_protocol,
            next: AtomicUsize::new(0),
        }
    }

    /// The servers in the order in which to try them. Those that failed a
    /// short time ago are last.
    fn order(&self, retry: Duration) -> Vec<&Server> {
        let first = match self.balance {
            Balance::FailBack => 0,
            Balance::RoundRobin => self.next.fetch_add(1, Ordering::Relaxed) % self.servers.len(),
        };
        let (last, start) = self.servers.split_at(first);
        let servers = start.iter().chain(last);
        let (mut order, failed): (Vec<_>, Vec<_>) = servers.partition(|s| s.is_usable(retry));
        order.extend(failed);
        order
    }
}

pub struct Server {
    ip: IpAddr,
    /// `None` is the one that the client has connected to.
    port: Option<u16>,
    /// `None` if it takes TLS connections as they are.
    http: Option<HttpProxy>,
    /// After a failure, when to use it again.
    failed_until: Mutex<Option<Instant>>,
}

/// It has to be asked for a tunnel first.
struct HttpProxy {
    authorization: Option<String>,
}

impl Server {
    /// `ip:port`, `ip` for the port that the client uses, or `http://ip:port`
    /// for an HTTP proxy, which can have `user:password@` before the address. The errors don't repeat the text,
    /// since it may contain a password.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let (http, address) = match text.strip_prefix("http://") {
            None => (None, text),
            Some(rest) => {
                let rest = rest.strip_suffix('/').unwrap_or(rest);
                let (login, address) = match rest.rsplit_once('@') {
                    Some((login, address)) => (Some(login), address),
                    None => (None, rest),
                };
                let authorization = login.map(|l| format!("Basic {}", BASE64_STANDARD.encode(l)));
                (Some(HttpProxy { authorization }), address)
            }
        };
        let (ip, port) = match address.parse::<SocketAddr>() {
            Ok(address) => (Some(address.ip()), Some(address.port())),
            // The port of an HTTP proxy can't be that of the site.
            Err(_) if http.is_some() => (None, None),
            Err(_) => (address.parse().ok(), None),
        };
        let ip = ip.filter(|_| port != Some(0));
        Ok(Self {
            ip: ip.context(
                "must be \"ip:port\", \"ip\", or \"http://ip:port\" for an HTTP proxy, not a name",
            )?,
            port,
            http,
            failed_until: Mutex::new(None),
        })
    }

    pub fn is_http_proxy(&self) -> bool {
        self.http.is_some()
    }

    fn address(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.ip, self.port.unwrap_or(port))
    }

    /// After a failure, only one client at a time finds out whether the server
    /// works again, so that not all of them have to wait for it.
    fn is_usable(&self, retry: Duration) -> bool {
        let mut failed_until = self.failed_until.lock().unwrap();
        let now = Instant::now();
        match *failed_until {
            None => true,
            Some(until) if now < until => false,
            Some(_) => {
                *failed_until = Some(now + retry);
                true
            }
        }
    }

    /// Connects, and returns what the server has already sent to the client.
    async fn connect(
        &self,
        name: Option<&str>,
        port: u16,
        timeouts: &Timeouts,
    ) -> Result<(TcpStream, Vec<u8>), Failure> {
        let result = async {
            let mut stream = dial(self.address(port), timeouts).await?;
            let Some(proxy) = &self.http else {
                return Ok((stream, Vec::new()));
            };
            let name = name.ok_or_else(|| io::Error::other("there is no name to ask for"))?;
            let rest = timeout(timeouts.tunnel, proxy.open(&mut stream, name, port)).await??;
            Ok((stream, rest))
        };
        let result = result.await;
        let failed_until = match &result {
            // It works, but not for this name.
            Ok(_) | Err(Failure::Refused(_)) => None,
            Err(_) => Some(Instant::now() + timeouts.retry),
        };
        *self.failed_until.lock().unwrap() = failed_until;
        result
    }
}

async fn dial(address: SocketAddr, timeouts: &Timeouts) -> Result<TcpStream, Failure> {
    let stream = timeout(timeouts.connect, TcpStream::connect(address)).await??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("the HTTP proxy wants a user name and password that it accepts")]
    Login,
    #[error("the HTTP proxy answered with status {0}")]
    Refused(u16),
    #[error("the site has no public address")]
    NoAddress,
    #[error("can't look up the site: {0}")]
    Lookup(String),
}

impl HttpProxy {
    /// Asks for a tunnel to the name, which rustls has checked, so it can't
    /// contain anything else.
    async fn open(
        &self,
        stream: &mut TcpStream,
        name: &str,
        port: u16,
    ) -> Result<Vec<u8>, Failure> {
        let mut request = format!("CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n");
        if let Some(authorization) = &self.authorization {
            request += &format!("Proxy-Authorization: {authorization}\r\n");
        }
        request += "\r\n";
        stream.write_all(request.as_bytes()).await?;

        let mut response = Vec::new();
        let end = loop {
            if stream.read_buf(&mut response).await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            if response.len() > MAX_CONNECT_RESPONSE {
                return Err(io::Error::other("the response of the HTTP proxy is too long").into());
            }
        };
        match status(&response) {
            Some(200..=299) => Ok(response.split_off(end)),
            Some(407) => Err(Failure::Login),
            Some(status) => Err(Failure::Refused(status)),
            None => Err(io::Error::other("this isn't an HTTP proxy").into()),
        }
    }
}

/// The status in a response like `HTTP/1.1 200 OK`.
fn status(response: &[u8]) -> Option<u16> {
    let rest = response.strip_prefix(b"HTTP/1.")?;
    let [b'0' | b'1', b' ', status @ ..] = rest else {
        return None;
    };
    std::str::from_utf8(status.first_chunk::<3>()?)
        .ok()?
        .parse()
        .ok()
}

/// A listener that is ready to accept connections.
pub struct Bound {
    proxy: Arc<SniProxy>,
    sockets: Vec<TcpListener>,
}

impl SniProxy {
    pub async fn bind(self) -> anyhow::Result<Bound> {
        let mut sockets = vec![TcpListener::bind(self.address).await?];
        for port in &self.additional_ports {
            let address = SocketAddr::new(self.address.ip(), *port);
            let socket = TcpListener::bind(address).await;
            sockets.push(socket.with_context(|| format!("port {port}"))?);
        }
        Ok(Bound {
            proxy: Arc::new(self),
            sockets,
        })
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

    async fn connection(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        passing: &Arc<Passing>,
    ) -> Result<(), Closed> {
        client.set_nodelay(true)?;
        let hello = timeout(self.timeouts.hello, client_hello(&mut client));
        let (hello, name) = hello.await.map_err(io::Error::from)??;
        let _passing = passing.enter(&hello).ok_or(Closed::Loop)?;
        let name = name.as_deref();
        let route = self.routes.iter().find(|route| route.matches(name));
        let route = route.ok_or_else(|| Closed::NoRoute(name.map(Into::into)))?;
        let local = client.local_addr()?;
        let mut first = Vec::new();
        let (mut stream, rest, label) = match &route.target {
            Target::Site(resolver) => {
                let stream = self.site(resolver, name, local.port(), peer.ip()).await?;
                (stream, Vec::new(), DIRECT.to_owned())
            }
            Target::Servers(servers) => {
                if servers.proxy_protocol {
                    let canonical =
                        |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
                    let header = encode_v2(canonical(peer), canonical(local), &[]);
                    first = header.map_err(io::Error::other)?;
                }
                self.server(servers, name, local.port()).await?
            }
        };
        self.metrics.forwarded.inc(&label);
        first.extend(hello);
        let start = async {
            client.write_all(&rest).await?;
            stream.write_all(&first).await
        };
        timeout(self.timeouts.connect, start)
            .await
            .map_err(io::Error::from)??;
        drop((first, rest));
        let (sent, received) = relay(client, stream, self.timeouts.idle).await?;
        debug!(listener = %self.id, %peer, name, server = label, sent, received, "done");
        Ok(())
    }

    /// Connects to one of the servers. Also returns what it has already sent,
    /// and its address.
    async fn server(
        &self,
        servers: &Servers,
        name: Option<&str>,
        port: u16,
    ) -> Result<(TcpStream, Vec<u8>, String), Closed> {
        for server in servers.order(self.timeouts.retry) {
            let label = server.address(port).to_string();
            match server.connect(name, port, &self.timeouts).await {
                Ok((stream, rest)) => return Ok((stream, rest, label)),
                Err(error) => self.failed(&label, name, &error),
            }
        }
        Err(Closed::Unavailable)
    }

    /// Connects to the site itself, on the port that the client uses.
    async fn site(
        &self,
        resolver: &Arc<dyn Resolver>,
        name: Option<&str>,
        port: u16,
        client: IpAddr,
    ) -> Result<TcpStream, Closed> {
        let name = name.ok_or(Closed::NoRoute(None))?;
        let addresses = self.lookup(resolver, name, client).await;
        let addresses = addresses.inspect_err(|error| self.failed(DIRECT, Some(name), error));
        for ip in addresses.unwrap_or_default() {
            match dial(SocketAddr::new(ip, port), &self.timeouts).await {
                Ok(stream) => return Ok(stream),
                Err(error) => self.failed(DIRECT, Some(name), &error),
            }
        }
        Err(Closed::Unavailable)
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
            let allowed = addresses.filter(|ip| self.allow_private || is_public(*ip));
            let addresses: Vec<_> = allowed.take(MAX_ADDRESSES).collect();
            if !addresses.is_empty() {
                return Ok(addresses);
            }
        }
        Err(Failure::NoAddress)
    }

    fn failed(&self, server: &str, name: Option<&str>, error: &Failure) {
        self.metrics.failed.inc(server);
        // Clients can ask for any name below ours, and fill the log.
        if matches!(error, Failure::Refused(_) | Failure::NoAddress) {
            debug!(listener = %self.id, name, server, %error, "can't forward");
        } else {
            warn!(listener = %self.id, name, server, %error, "can't forward");
        }
    }
}

/// What the metrics call the sites themselves.
const DIRECT: &str = "direct";

/// The connections that are being forwarded, by the random number that each
/// client has sent. If one arrives a second time, the name of the site leads
/// back to this server, and forwarding it again would never end.
#[derive(Default)]
struct Passing(Mutex<HashSet<Vec<u8>>>);

struct Pass(Arc<Passing>, Vec<u8>);

impl Passing {
    fn enter(self: &Arc<Self>, hello: &[u8]) -> Option<Pass> {
        let random = hello.get(RANDOM).unwrap_or(hello).to_vec();
        let is_new = self.0.lock().unwrap().insert(random.clone());
        is_new.then(|| Pass(self.clone(), random))
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        self.0.0.lock().unwrap().remove(&self.1);
    }
}

#[derive(Debug, thiserror::Error)]
enum Closed {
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
}

impl Bound {
    /// The address of each port, in the order of the configuration.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.sockets.iter().map(TcpListener::local_addr).collect()
    }

    /// Serves clients until `shutdown`, and then those that are connected.
    pub async fn serve(self, shutdown: CancellationToken) {
        let passing = Arc::new(Passing::default());
        let mut accepting = JoinSet::new();
        for socket in self.sockets {
            let (proxy, passing) = (self.proxy.clone(), passing.clone());
            accepting.spawn(proxy.accept(socket, passing, shutdown.clone()));
        }
        accepting.join_all().await;
    }
}

impl SniProxy {
    async fn accept(
        self: Arc<Self>,
        socket: TcpListener,
        passing: Arc<Passing>,
        shutdown: CancellationToken,
    ) {
        if let Ok(address) = socket.local_addr() {
            info!(listener = %self.id, %address, protocol = "sni-proxy", "listening");
        }
        let connections = TaskTracker::new();
        while let Some((stream, peer)) = accept_stream(&self.id, &socket, &shutdown).await {
            let permit = match self.admit(peer) {
                Ok(permit) => permit,
                Err(reason) => {
                    self.metrics.errors.inc(reason);
                    continue;
                }
            };
            self.metrics.sessions.inc();
            let (proxy, passing) = (self.clone(), passing.clone());
            connections.spawn(async move {
                let _permit = permit;
                if let Err(error) = proxy.connection(stream, peer, &passing).await {
                    let reason = match error {
                        Closed::Io(_) => "connection",
                        Closed::Tls(_) => "tls",
                        Closed::NoRoute(_) => "no-route",
                        Closed::Unavailable => "unavailable",
                        Closed::Loop => "loop",
                    };
                    proxy.metrics.errors.inc(reason);
                    if matches!(error, Closed::Loop) {
                        warn!(listener = %proxy.id, %error, "connection closed");
                    } else {
                        debug!(listener = %proxy.id, %peer, %error, "connection closed");
                    }
                }
            });
        }
        drop(socket);
        connections.close();
        connections.wait().await;
    }
}

/// Reads the first message of the client. Returns everything that was read,
/// and the server name in lower case.
async fn client_hello(client: &mut TcpStream) -> Result<(Vec<u8>, Option<String>), Closed> {
    let mut hello = Vec::with_capacity(2048);
    let mut acceptor = Acceptor::default();
    while hello.len() < MAX_HELLO {
        let start = hello.len();
        if client.read_buf(&mut hello).await? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let mut new = &hello[start..];
        while !new.is_empty() {
            acceptor.read_tls(&mut new)?;
            if let Some(accepted) = acceptor.accept().map_err(|(error, _)| error)? {
                let name = accepted.client_hello().server_name().map(str::to_lowercase);
                return Ok((hello, name));
            }
        }
    }
    Err(io::Error::other("the first message is too long").into())
}

/// Copies in both directions until both sides are done. Returns how many bytes
/// each has sent.
async fn relay(client: TcpStream, server: TcpStream, idle: Duration) -> io::Result<(u64, u64)> {
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    let activity = Activity::new(idle);
    tokio::try_join!(
        copy(client_read, server_write, &activity),
        copy(server_read, client_write, &activity),
    )
}

async fn copy(
    read: OwnedReadHalf,
    mut write: OwnedWriteHalf,
    activity: &Activity,
) -> io::Result<u64> {
    let mut total = 0;
    loop {
        activity.during(read.readable()).await?;
        // Only while there is something to copy. Most connections are idle, and
        // buffers would take most of their memory.
        let mut buffer = Vec::with_capacity(BUFFER);
        match read.try_read_buf(&mut buffer) {
            Ok(0) => break,
            Ok(len) => total += len as u64,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
        activity.during(write.write_all(&buffer)).await?;
    }
    write.shutdown().await?;
    Ok(total)
}

/// When something was last sent, in either direction.
struct Activity {
    started: Instant,
    /// Milliseconds after `started`.
    last: AtomicU64,
    idle: Duration,
}

impl Activity {
    fn new(idle: Duration) -> Self {
        Self {
            started: Instant::now(),
            last: AtomicU64::new(0),
            idle,
        }
    }

    /// Waits for the action, unless nothing happens for too long.
    async fn during(&self, action: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        let mut action = std::pin::pin!(action);
        loop {
            let last = Duration::from_millis(self.last.load(Ordering::Relaxed));
            let deadline = self.started + last + self.idle;
            match timeout_at(deadline, &mut action).await {
                Ok(result) => {
                    let now = self.started.elapsed().as_millis() as u64;
                    self.last.fetch_max(now, Ordering::Relaxed);
                    return result;
                }
                // The other direction may have been busy.
                Err(_) if self.last.load(Ordering::Relaxed) > last.as_millis() as u64 => {}
                Err(error) => return Err(error.into()),
            }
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

    #[test]
    fn servers() {
        let plain = Server::parse("192.0.2.1:443").unwrap();
        assert!(!plain.is_http_proxy());
        assert_eq!(plain.address(20002).port(), 443);
        let any_port = Server::parse("192.0.2.1").unwrap();
        assert_eq!(any_port.address(20002).port(), 20002);
        let server = Server::parse("http://192.0.2.1:3128/").unwrap();
        assert!(server.http.unwrap().authorization.is_none());
        let server = Server::parse("http://me:p@ss@[2001:db8::1]:3128").unwrap();
        assert_eq!(server.address(443).to_string(), "[2001:db8::1]:3128");
        let authorization = server.http.unwrap().authorization.unwrap();
        assert_eq!(authorization, "Basic bWU6cEBzcw==");
        for invalid in [
            "",
            "http://192.0.2.1",
            "192.0.2.1:0",
            "proxy.example:443",
            "https://192.0.2.1:1",
            "http://me:secret@proxy.example:1",
        ] {
            let error = Server::parse(invalid).err().expect(invalid);
            assert!(!format!("{error:#}").contains("secret"));
        }
    }

    #[test]
    fn statuses() {
        assert_eq!(status(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(status(b"HTTP/1.0 407\r\n\r\n"), Some(407));
        for invalid in [
            "",
            "HTTP/1.1",
            "HTTP/2 200\r\n",
            "SSH-2.0-x\r\n\r\n",
            "HTTP/1.1 2x0",
        ] {
            assert_eq!(status(invalid.as_bytes()), None, "{invalid}");
        }
    }
}
