//! Forwards TLS connections to other servers, which depend on the server name
//! that the client asks for. It doesn't decrypt anything, so clients see the
//! certificate of the real server.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, ensure};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use jiff::Timestamp;
use rdns_core::Resolver;
use rdns_core::metrics::{CounterMap, Metrics};
use rdns_groups::{Action, BdDomains, OwnNames};
use rdns_proxy_protocol::encode_v2;
use rustls::server::Acceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::alerts::{Alerts, RouteCheck};
use crate::passes::{Entered, Mode, Passes, Verdict};
use crate::proxy::{
    Bound, Closed, DIRECT, Failure, NamePattern, Protocol, ProxyListener, Timeouts, Visit, dial,
    relay,
};
use crate::site_routes::SiteRoutes;
use crate::socks;

/// Far more than clients send, also with post-quantum keys.
const MAX_HELLO: usize = 16 * 1024;
const MAX_CONNECT_RESPONSE: usize = 8 * 1024;
/// Where the random number of the client is in its first message.
const RANDOM: std::ops::Range<usize> = 11..43;

pub struct SniProxy {
    pub listener: ProxyListener,
    /// The first one that matches is used.
    pub routes: Vec<Route>,
    /// Those of the admin API, which come before them.
    site_routes: Option<Arc<SiteRoutes>>,
    /// If set, clients need a subscription for routes with names.
    passes: Option<(Arc<Passes>, CounterMap)>,
    passing: Arc<Passing>,
}

impl SniProxy {
    pub fn new(listener: ProxyListener, routes: Vec<Route>) -> Self {
        Self {
            listener,
            routes,
            site_routes: None,
            passes: None,
            passing: Arc::default(),
        }
    }

    /// Checks the subscription of clients, and counts the results.
    pub fn with_passes(mut self, passes: Arc<Passes>, metrics: &Metrics) -> Self {
        let results = metrics.map(&format!("listener.{}.pass", self.listener.id));
        self.passes = Some((passes, results));
        self
    }

    /// Asks these before its own routes.
    pub fn with_site_routes(mut self, routes: Arc<SiteRoutes>) -> Self {
        self.site_routes = Some(routes);
        self
    }

    /// Tells when one of the routes doesn't work. They have no names of their
    /// own, so these are for the messages.
    pub fn with_alerts(mut self, alerts: &Alerts, names: Vec<String>) -> Self {
        for (route, name) in self.routes.iter_mut().zip(names) {
            let check = Arc::new(RouteCheck::new(&self.listener.id, &name));
            alerts.watch(check.clone());
            route.check = Some(check);
        }
        self
    }

    /// Whether the client has a subscription. Routes for all names are for
    /// something else, such as DNS over HTTPS, and `None` here.
    fn check(
        &self,
        route: &Route,
        name: Option<&str>,
        peer: SocketAddr,
        visit: &mut Visit,
    ) -> Result<Option<Entered>, Closed> {
        let (Some((passes, results)), Some(name)) = (&self.passes, name) else {
            return Ok(None);
        };
        if matches!(route.names, Names::All) || passes.is_for_dns(name) {
            return Ok(None);
        }
        let entered = passes.enter(peer.ip(), Some(name));
        let result = entered.verdict.name();
        results.inc(result);
        visit.tenant.clone_from(&entered.tenant);
        visit.pass = result;
        match entered.is_welcome {
            true => Ok(Some(entered)),
            false => Err(Closed::Subscription(result)),
        }
    }

    /// Turns clients away before they have said anything, if there is nothing
    /// here for them, whatever they ask for.
    fn check_early(&self, peer: SocketAddr, visit: &mut Visit) -> Result<(), Closed> {
        let Some((passes, results)) = &self.passes else {
            return Ok(());
        };
        let is_for_all = |route: &Route| matches!(route.names, Names::All);
        if passes.mode() != Mode::Enforce || self.routes.iter().any(is_for_all) {
            return Ok(());
        }
        let entered = passes.enter(peer.ip(), None);
        if entered.is_welcome {
            // It is checked and counted again with the name.
            return Ok(());
        }
        let result = entered.verdict.name();
        results.inc(result);
        visit.tenant.clone_from(&entered.tenant);
        visit.pass = result;
        Err(Closed::Subscription(result))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Balance {
    /// The first server that works.
    FailBack,
    RoundRobin,
}

pub struct Route {
    pub names: Names,
    pub target: Target,
    /// Whether its connections are in the log, if there is one.
    pub log: bool,
    /// Finds out whether it works, if someone wants to know.
    pub check: Option<Arc<RouteCheck>>,
}

/// Which names a route is for.
pub enum Names {
    /// Also clients that don't send one.
    All,
    These(Vec<NamePattern>),
    /// Those that a group sends to one of its routes at the moment.
    Bd {
        domains: Arc<BdDomains>,
        route: usize,
        /// What someone has blocked by hand isn't forwarded either.
        own_names: Arc<OwnNames>,
    },
}

impl Names {
    fn contain(&self, name: Option<&str>) -> bool {
        let Some(name) = name else {
            return matches!(self, Self::All);
        };
        match self {
            Self::All => true,
            Self::These(patterns) => patterns.iter().any(|pattern| pattern.matches(name)),
            Self::Bd {
                domains,
                route,
                own_names,
            } => {
                let is_listed = domains
                    .find(name)
                    .is_some_and(|found| found.route == *route);
                is_listed && !matches!(own_names.find(name), Some((_, Action::Block)))
            }
        }
    }
}

pub enum Target {
    /// The site itself, whose address this resolver knows.
    Site(Arc<dyn Resolver>),
    Servers(Servers),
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
    kind: Kind,
    health: Mutex<Health>,
}

#[derive(Default)]
struct Health {
    /// After a failure, when to use it again.
    failed_until: Option<Instant>,
    /// What the last connection has shown.
    seen: Option<Seen>,
}

#[derive(Clone)]
struct Seen {
    at: Timestamp,
    /// How long it took to connect.
    connected_in: Option<Duration>,
    error: Option<String>,
}

/// What is known about a server, for the admin API.
pub(crate) struct ServerStatus {
    /// `None` if nobody knows, since it wasn't tried, or not again since it failed.
    pub(crate) up: Option<bool>,
    pub(crate) checked_at: Option<Timestamp>,
    pub(crate) connected_in: Option<Duration>,
    pub(crate) error: Option<String>,
}

enum Kind {
    /// It takes TLS connections as they are.
    Plain,
    /// These have to be asked for a tunnel first.
    Http(HttpProxy),
    Socks(Option<socks::Login>),
    /// No server, but the site itself, whose address this resolver knows.
    Site(Arc<dyn Resolver>),
}

struct HttpProxy {
    authorization: Option<String>,
}

impl Server {
    /// `ip:port`, `ip` for the port that the client uses, or `http://ip:port`
    /// for an HTTP proxy and `socks5://ip:port` for a SOCKS5 proxy, which can
    /// have `user:password@` before the address.
    /// The errors don't repeat the text, since it may contain a password.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let (kind, address) = if let Some(rest) = text.strip_prefix("http://") {
            let (login, address) = with_login(rest);
            let authorization = login.map(|l| format!("Basic {}", BASE64_STANDARD.encode(l)));
            (Kind::Http(HttpProxy { authorization }), address)
        } else if let Some(rest) = text.strip_prefix("socks5://") {
            let (login, address) = with_login(rest);
            let login = login.map(|login| {
                let (name, password) = login.split_once(':')?;
                socks::Login::new(name, password)
            });
            ensure!(
                !matches!(login, Some(None)),
                "a SOCKS5 proxy needs \"user:password\" with 1 to 255 bytes each, or none"
            );
            (Kind::Socks(login.flatten()), address)
        } else {
            (Kind::Plain, text)
        };
        let (ip, port) = match address.parse::<SocketAddr>() {
            Ok(address) => (Some(address.ip()), Some(address.port())),
            // The port of a proxy can't be that of the site.
            Err(_) if !matches!(kind, Kind::Plain) => (None, None),
            Err(_) => (address.parse().ok(), None),
        };
        let ip = ip.filter(|_| port != Some(0));
        Ok(Self {
            ip: ip.context(
                "must be \"ip:port\", \"ip\", \"http://ip:port\" for an HTTP proxy, or \
                 \"socks5://ip:port\" for a SOCKS5 proxy, not a name",
            )?,
            port,
            kind,
            health: Mutex::default(),
        })
    }

    /// Stands for the site itself among servers.
    pub(crate) fn site(resolver: Arc<dyn Resolver>) -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED.into(),
            port: None,
            kind: Kind::Site(resolver),
            health: Mutex::default(),
        }
    }

    /// Whether it has to be told the name, and can't get the PROXY protocol.
    pub fn is_proxy(&self) -> bool {
        !matches!(self.kind, Kind::Plain)
    }

    pub(crate) fn address(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.ip, self.port.unwrap_or(port))
    }

    /// After a failure, only one client at a time finds out whether the server
    /// works again, so that not all of them have to wait for it.
    fn is_usable(&self, retry: Duration) -> bool {
        let failed_until = &mut self.health.lock().unwrap().failed_until;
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

    pub(crate) fn status(&self) -> ServerStatus {
        let health = self.health.lock().unwrap();
        let is_failing = health.failed_until.is_some_and(|t| Instant::now() < t);
        let seen = health.seen.clone();
        let is_fine = seen.as_ref().is_some_and(|seen| seen.error.is_none());
        ServerStatus {
            up: (is_failing || is_fine).then_some(!is_failing),
            checked_at: seen.as_ref().map(|seen| seen.at),
            connected_in: seen.as_ref().and_then(|seen| seen.connected_in),
            error: seen.and_then(|seen| seen.error),
        }
    }

    /// Finds out whether the server accepts connections, so that clients don't
    /// have to. After a failure, they don't use it for `pause`. Returns `None`
    /// if this has shown nothing: a proxy that refuses the login, or doesn't
    /// answer, still accepts connections.
    pub(crate) async fn probe(
        &self,
        port: u16,
        timeouts: &Timeouts,
        pause: Duration,
    ) -> Option<Result<(), Failure>> {
        if matches!(self.kind, Kind::Site(_)) {
            return None;
        }
        let started = Instant::now();
        let result = dial(self.address(port), timeouts).await.map(drop);
        let connected_in = result.is_ok().then(|| started.elapsed());
        let mut health = self.health.lock().unwrap();
        let is_worse = |seen: &Seen| seen.error.is_some() && seen.connected_in.is_some();
        if result.is_ok() && health.seen.as_ref().is_some_and(is_worse) {
            return None;
        }
        let failed_until = result.is_err().then(|| Instant::now() + pause);
        *health = Health {
            failed_until,
            seen: Some(Seen {
                at: Timestamp::now(),
                connected_in,
                error: result.as_ref().err().map(ToString::to_string),
            }),
        };
        Some(result)
    }

    /// Connects, and returns what the server has already sent to the client.
    pub(crate) async fn connect(
        &self,
        name: Option<&str>,
        port: u16,
        timeouts: &Timeouts,
    ) -> Result<(TcpStream, Vec<u8>), Failure> {
        let started = Instant::now();
        let mut connected_in = None;
        let result = async {
            let mut stream = dial(self.address(port), timeouts).await?;
            connected_in = Some(started.elapsed());
            let name = name.ok_or_else(|| io::Error::other("there is no name to ask for"));
            let rest = match &self.kind {
                Kind::Plain | Kind::Site(_) => Vec::new(),
                Kind::Http(proxy) => {
                    let tunnel = proxy.open(&mut stream, name?, port);
                    timeout(timeouts.tunnel, tunnel).await??
                }
                Kind::Socks(login) => {
                    let tunnel = socks::open(&mut stream, login.as_ref(), name?, port);
                    timeout(timeouts.tunnel, tunnel).await??;
                    Vec::new()
                }
            };
            Ok((stream, rest))
        };
        let result = result.await;
        let error = match &result {
            // It works, but not for this name.
            Ok(_) | Err(Failure::Refused(_) | Failure::Socks(_)) => None,
            Err(error) => Some(error.to_string()),
        };
        *self.health.lock().unwrap() = Health {
            failed_until: error.as_ref().map(|_| Instant::now() + timeouts.retry),
            seen: Some(Seen {
                at: Timestamp::now(),
                connected_in,
                error,
            }),
        };
        result
    }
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

/// Splits `user:password@ip:port`, where the first part may be missing.
fn with_login(text: &str) -> (Option<&str>, &str) {
    let text = text.strip_suffix('/').unwrap_or(text);
    match text.rsplit_once('@') {
        Some((login, address)) => (Some(login), address),
        None => (None, text),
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

impl SniProxy {
    pub async fn bind(self) -> anyhow::Result<Bound<Self>> {
        Bound::new(self).await
    }
}

impl Protocol for SniProxy {
    const NAME: &str = "sni-proxy";

    fn listener(&self) -> &ProxyListener {
        &self.listener
    }

    /// Open connections go on after a shutdown, since nobody could tell the
    /// client about it.
    async fn connection(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        _shutdown: CancellationToken,
    ) -> Result<(), Closed> {
        let mut visit = self.listener.visit(Self::NAME, peer);
        let result = self.forward(client, peer, &mut visit).await;
        result.inspect_err(|error| visit.failed(error))
    }
}

impl SniProxy {
    async fn forward(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        visit: &mut Visit,
    ) -> Result<(), Closed> {
        let listener = &self.listener;
        visit.port = Some(client.local_addr()?.port());
        self.check_early(peer, visit)?;
        client.set_nodelay(true)?;
        let hello = timeout(listener.timeouts.hello, client_hello(&mut client));
        let (hello, name) = hello.await.map_err(io::Error::from)??;
        visit.site = name.clone();
        let _passing = self.passing.enter(&hello).ok_or(Closed::Loop)?;
        let name = name.as_deref();
        let site_routes = self.site_routes.as_ref();
        let own = name.and_then(|name| site_routes?.find(name));
        let configured = || self.routes.iter().find(|route| route.names.contain(name));
        let route = own.as_ref().map(|own| &own.route).or_else(configured);
        let route = route.ok_or_else(|| Closed::NoRoute(name.map(Into::into)))?;
        if !route.log {
            visit.ignore();
        }
        let entered = self.check(route, name, peer, visit)?;
        let ended = entered.as_ref().map(|entered| entered.close.clone());
        let ended = ended.unwrap_or_default();
        tokio::select! {
            result = self.connect(client, peer, hello, name, route, visit) => result,
            () = ended.cancelled() => Err(Closed::Subscription("ended")),
        }
    }

    /// Forwards a client that has sent `hello` until now.
    async fn connect(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        hello: Vec<u8>,
        name: Option<&str>,
        route: &Route,
        visit: &mut Visit,
    ) -> Result<(), Closed> {
        let listener = &self.listener;
        let local = client.local_addr()?;
        let mut first = Vec::new();
        let reached = match &route.target {
            Target::Site(resolver) => {
                let name = name.ok_or(Closed::NoRoute(None))?;
                let stream = listener.site(resolver, name, local.port(), peer.ip());
                let stream = stream.await;
                stream.map(|stream| (stream, Vec::new(), DIRECT.to_owned()))
            }
            Target::Servers(servers) => {
                if servers.proxy_protocol {
                    let canonical =
                        |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
                    let header = encode_v2(canonical(peer), canonical(local), &[]);
                    first = header.map_err(io::Error::other)?;
                }
                self.server(servers, route, name, local.port(), peer).await
            }
        };
        // Whoever has no subscription may be up to anything.
        if let Some(check) = &route.check
            && (visit.pass.is_empty() || visit.pass == Verdict::Ok.name())
        {
            check.note(peer.ip(), name, reached.is_ok());
        }
        let (mut stream, rest, label) = reached?;
        visit.connected(&stream);
        listener.metrics.forwarded.inc(&label);
        visit.sent(hello.len());
        visit.received(rest.len());
        first.extend(hello);
        let start = async {
            client.write_all(&rest).await?;
            stream.write_all(&first).await
        };
        timeout(listener.timeouts.connect, start)
            .await
            .map_err(io::Error::from)??;
        drop((first, rest));
        relay(client, stream, listener.timeouts.idle, visit).await?;
        debug!(listener = %listener.id, %peer, name, server = label, "done");
        Ok(())
    }

    /// Connects to one of the servers. Also returns what it has already sent,
    /// and its address.
    async fn server(
        &self,
        servers: &Servers,
        route: &Route,
        name: Option<&str>,
        port: u16,
        peer: SocketAddr,
    ) -> Result<(TcpStream, Vec<u8>, String), Closed> {
        for server in servers.order(self.listener.timeouts.retry) {
            if let Kind::Site(resolver) = &server.kind {
                let name = name.ok_or(Closed::NoRoute(None))?;
                let stream = self.listener.site(resolver, name, port, peer.ip()).await;
                match stream {
                    Ok(stream) => return Ok((stream, Vec::new(), DIRECT.to_owned())),
                    // It has told why.
                    Err(_) => continue,
                }
            }
            let label = server.address(port).to_string();
            let result = server.connect(name, port, &self.listener.timeouts).await;
            if let Some(check) = &route.check {
                check.note_server(&label, result.as_ref().map(|_| ()));
            }
            match result {
                Ok((stream, rest)) => return Ok((stream, rest, label)),
                Err(error) => self.listener.failed(&label, name, &error),
            }
        }
        Err(Closed::Unavailable)
    }
}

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

#[cfg(test)]
mod tests {
    use rdns_groups::BdTable;

    use super::*;

    #[test]
    fn servers() {
        let plain = Server::parse("192.0.2.1:443").unwrap();
        assert!(!plain.is_proxy());
        assert_eq!(plain.address(20002).port(), 443);
        let any_port = Server::parse("192.0.2.1").unwrap();
        assert_eq!(any_port.address(20002).port(), 20002);
        let server = Server::parse("http://192.0.2.1:3128/").unwrap();
        assert!(server.is_proxy());
        let server = Server::parse("http://me:p@ss@[2001:db8::1]:3128").unwrap();
        assert_eq!(server.address(443).to_string(), "[2001:db8::1]:3128");
        let Kind::Http(HttpProxy { authorization }) = server.kind else {
            panic!("isn't an HTTP proxy");
        };
        assert_eq!(authorization.unwrap(), "Basic bWU6cEBzcw==");
        for (text, has_login) in [
            ("socks5://192.0.2.1:1080", false),
            ("socks5://me:p@s:s@[2001:db8::1]:1080/", true),
        ] {
            let server = Server::parse(text).unwrap();
            assert_eq!(server.address(443).port(), 1080);
            assert!(matches!(server.kind, Kind::Socks(login) if login.is_some() == has_login));
        }
        for invalid in [
            "",
            "http://192.0.2.1",
            "192.0.2.1:0",
            "proxy.example:443",
            "https://192.0.2.1:1",
            "http://me:secret@proxy.example:1",
            "socks5://192.0.2.1",
            "socks5://proxy.example:1080",
            "socks5://me:secret@proxy.example:1",
            "socks5://secret@192.0.2.1:1080",
            "socks5://secret:@192.0.2.1:1080",
            "socks5h://192.0.2.1:1080",
        ] {
            let error = Server::parse(invalid).err().expect(invalid);
            assert!(!format!("{error:#}").contains("secret"));
        }
    }

    #[test]
    fn names_follow_the_list() {
        let domains = Arc::new(BdDomains::default());
        let own_names = Arc::new(OwnNames::default());
        let of = |route| Names::Bd {
            domains: domains.clone(),
            route,
            own_names: own_names.clone(),
        };
        let (first, second) = (of(0), of(1));
        let routes = |name| (first.contain(Some(name)), second.contain(Some(name)));
        assert_eq!(routes("a.example"), (false, false));

        let table = BdTable::default();
        table
            .own
            .replace([("a.example".into(), 0), ("b.example".into(), 1)]);
        domains.replace(table);
        assert_eq!(routes("a.example"), (true, false));
        assert_eq!(routes("www.b.example"), (false, true));
        assert_eq!(routes("other.example"), (false, false));
        assert!(!first.contain(None) && Names::All.contain(None));

        own_names.replace([
            ("www.b.example".into(), Action::Block),
            ("a.example".into(), Action::Allow),
        ]);
        assert_eq!(routes("x.www.b.example"), (false, false));
        assert_eq!(routes("b.example"), (false, true));
        assert_eq!(routes("a.example"), (true, false));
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
