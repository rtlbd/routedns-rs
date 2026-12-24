//! Forwards TLS connections to other servers, which depend on the server name
//! that the client asks for. It doesn't decrypt anything, so clients see the
//! certificate of the real server.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use ipnet::IpNet;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_proxy_protocol::encode_v2;
use rustls::server::Acceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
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
/// HTTP proxies are asked for this port, since only the name is known.
const HTTPS: u16 = 443;

pub struct SniProxy {
    pub id: String,
    pub address: SocketAddr,
    /// Clients that may connect. Empty means everyone.
    pub allowed_net: Vec<IpNet>,
    pub bans: Option<Arc<Bans>>,
    pub connections: Option<Arc<ConnectionLimits>>,
    /// The first one that matches is used.
    pub routes: Vec<Route>,
    pub timeouts: Timeouts,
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
    pub servers: Vec<Server>,
    pub balance: Balance,
    /// Tell the servers the address of the client.
    pub proxy_protocol: bool,
    next: AtomicUsize,
}

impl Route {
    pub fn new(
        names: Vec<NamePattern>,
        servers: Vec<Server>,
        balance: Balance,
        proxy_protocol: bool,
    ) -> Self {
        Self {
            names,
            servers,
            balance,
            proxy_protocol,
            next: AtomicUsize::new(0),
        }
    }

    fn matches(&self, name: Option<&str>) -> bool {
        self.names.is_empty()
            || name.is_some_and(|name| self.names.iter().any(|pattern| pattern.matches(name)))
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
    pub address: SocketAddr,
    /// `None` if it takes TLS connections as they are.
    http: Option<HttpProxy>,
    /// After a failure, when to use it again.
    failed_until: Mutex<Option<Instant>>,
}

/// It has to be asked for a tunnel first.
struct HttpProxy {
    authorization: Option<String>,
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)
    }
}

impl Server {
    /// `ip:port`, or `http://ip:port` for an HTTP proxy, which can have
    /// `user:password@` before the address. The errors don't repeat the text,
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
        let address = address.parse().ok().filter(|a: &SocketAddr| a.port() != 0);
        Ok(Self {
            address: address.context(
                "must be \"ip:port\", or \"http://ip:port\" for an HTTP proxy, not a name",
            )?,
            http,
            failed_until: Mutex::new(None),
        })
    }

    pub fn is_http_proxy(&self) -> bool {
        self.http.is_some()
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
        timeouts: &Timeouts,
    ) -> Result<(TcpStream, Vec<u8>), Failure> {
        let result = async {
            let mut stream = timeout(timeouts.connect, TcpStream::connect(self.address)).await??;
            stream.set_nodelay(true)?;
            let Some(proxy) = &self.http else {
                return Ok((stream, Vec::new()));
            };
            let name = name.ok_or_else(|| io::Error::other("there is no name to ask for"))?;
            let rest = timeout(timeouts.tunnel, proxy.open(&mut stream, name)).await??;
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
}

impl HttpProxy {
    /// Asks for a tunnel to the name, which rustls has checked, so it can't
    /// contain anything else.
    async fn open(&self, stream: &mut TcpStream, name: &str) -> Result<Vec<u8>, Failure> {
        let mut request = format!("CONNECT {name}:{HTTPS} HTTP/1.1\r\nHost: {name}:{HTTPS}\r\n");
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
    socket: TcpListener,
}

impl SniProxy {
    pub async fn bind(self) -> anyhow::Result<Bound> {
        let socket = TcpListener::bind(self.address).await?;
        Ok(Bound {
            proxy: Arc::new(self),
            socket,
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

    async fn connection(&self, mut client: TcpStream, peer: SocketAddr) -> Result<(), Closed> {
        client.set_nodelay(true)?;
        let hello = timeout(self.timeouts.hello, client_hello(&mut client));
        let (hello, name) = hello.await.map_err(io::Error::from)??;
        let name = name.as_deref();
        let route = self.routes.iter().find(|route| route.matches(name));
        let route = route.ok_or_else(|| Closed::NoRoute(name.map(Into::into)))?;
        let mut first = Vec::new();
        if route.proxy_protocol {
            let canonical = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
            let (source, destination) = (canonical(peer), canonical(client.local_addr()?));
            first = encode_v2(source, destination, &[]).map_err(io::Error::other)?;
        }
        first.extend(hello);

        for server in route.order(self.timeouts.retry) {
            let label = server.to_string();
            match server.connect(name, &self.timeouts).await {
                Ok((mut stream, rest)) => {
                    self.metrics.forwarded.inc(&label);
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
                    return Ok(());
                }
                Err(error) => {
                    self.metrics.failed.inc(&label);
                    // Clients can ask for any name below ours, and fill the log.
                    if matches!(error, Failure::Refused(_)) {
                        debug!(listener = %self.id, name, server = label, %error, "can't forward");
                    } else {
                        warn!(listener = %self.id, name, server = label, %error, "can't forward");
                    }
                }
            }
        }
        Err(Closed::Unavailable)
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
}

impl Bound {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Serves clients until `shutdown`, and then those that are connected.
    pub async fn serve(self, shutdown: CancellationToken) {
        let Self { proxy, socket } = self;
        info!(listener = %proxy.id, address = %proxy.address, protocol = "sni-proxy", "listening");
        let connections = TaskTracker::new();
        while let Some((stream, peer)) = accept_stream(&proxy.id, &socket, &shutdown).await {
            let permit = match proxy.admit(peer) {
                Ok(permit) => permit,
                Err(reason) => {
                    proxy.metrics.errors.inc(reason);
                    continue;
                }
            };
            proxy.metrics.sessions.inc();
            let proxy = proxy.clone();
            connections.spawn(async move {
                let _permit = permit;
                if let Err(error) = proxy.connection(stream, peer).await {
                    let reason = match error {
                        Closed::Io(_) => "connection",
                        Closed::Tls(_) => "tls",
                        Closed::NoRoute(_) => "no-route",
                        Closed::Unavailable => "unavailable",
                    };
                    proxy.metrics.errors.inc(reason);
                    debug!(listener = %proxy.id, %peer, %error, "connection closed");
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
        let server = Server::parse("http://192.0.2.1:3128/").unwrap();
        assert!(server.http.unwrap().authorization.is_none());
        let server = Server::parse("http://me:p@ss@[2001:db8::1]:3128").unwrap();
        assert_eq!(server.to_string(), "[2001:db8::1]:3128");
        let authorization = server.http.unwrap().authorization.unwrap();
        assert_eq!(authorization, "Basic bWU6cEBzcw==");
        for invalid in [
            "",
            "192.0.2.1",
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
