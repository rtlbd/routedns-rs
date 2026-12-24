//! HTTP and SOCKS5 proxies, for clients that are set to use them. They only
//! serve those who can log in or have a known address, since anyone else would
//! act in the name of this server.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, ensure};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use http_body_util::{Either, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    CONNECTION, EXPECT, HOST, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use hyper::http::uri::{PathAndQuery, Scheme};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use rdns_core::Resolver;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::proxy::{Activity, Bound, Closed, NamePattern, Protocol, ProxyListener, Visit, relay};

/// The one for sending mail, which spammers would use.
const SMTP: u16 = 25;
/// How long those who guess passwords have to wait for each.
const WRONG_LOGIN: Duration = Duration::from_secs(1);
/// What the metrics call clients that don't have to log in.
const NO_LOGIN: &str = "no-login";

/// What both kinds of proxies have.
pub struct Options {
    pub listener: ProxyListener,
    /// Finds the addresses of the sites.
    pub resolver: Arc<dyn Resolver>,
    pub users: Users,
    /// The only sites that clients may use. Empty means all.
    pub names: Vec<NamePattern>,
    /// The only ports that clients may use. Empty means all but that for mail.
    pub ports: Vec<u16>,
}

pub struct HttpProxy(pub Options);
pub struct Socks5(pub Options);

impl HttpProxy {
    pub async fn bind(self) -> anyhow::Result<Bound<Self>> {
        Bound::new(self).await
    }
}

impl Socks5 {
    pub async fn bind(self) -> anyhow::Result<Bound<Self>> {
        Bound::new(self).await
    }
}

/// The passwords by user name. If it is empty, nobody has to log in.
#[derive(Default)]
pub struct Users(HashMap<String, String>);

impl Users {
    /// Adds `name:password`. The errors don't repeat it.
    pub fn add(&mut self, login: &str) -> anyhow::Result<()> {
        let (name, password) = login.split_once(':').context("must be \"name:password\"")?;
        // SOCKS5 can't have others.
        let is_valid = |text: &str| (1..=255).contains(&text.len());
        ensure!(
            is_valid(name) && is_valid(password),
            "the name and the password must have 1 to 255 characters"
        );
        let old = self.0.insert(name.to_owned(), password.to_owned());
        ensure!(old.is_none(), "there are two users {name:?}");
        Ok(())
    }

    /// The name of the user, if the password is right.
    async fn login(&self, name: &[u8], password: &[u8]) -> Result<&str, Closed> {
        let name = std::str::from_utf8(name).unwrap_or_default();
        if let Some((name, expected)) = self.0.get_key_value(name)
            && verify_slices_are_equal(expected.as_bytes(), password).is_ok()
        {
            return Ok(name);
        }
        sleep(WRONG_LOGIN).await;
        Err(Closed::Login)
    }
}

/// The site that a client asks for.
#[derive(Debug, PartialEq, Eq)]
enum Host {
    Address(IpAddr),
    /// In lower case, without a dot at the end.
    Name(String),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Name(name) => name.fmt(f),
        }
    }
}

impl Host {
    /// As in a URL, where IPv6 addresses have brackets.
    fn parse(text: &str) -> Option<Self> {
        let in_brackets = text.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
        if let Some(address) = in_brackets {
            return Some(Self::Address(address.parse::<Ipv6Addr>().ok()?.into()));
        }
        if let Ok(address) = text.parse::<Ipv4Addr>() {
            return Some(Self::Address(address.into()));
        }
        let name = text.strip_suffix('.').unwrap_or(text);
        let is_valid = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
        let is_name = !name.is_empty() && name.bytes().all(is_valid);
        is_name.then(|| Self::Name(name.to_ascii_lowercase()))
    }
}

impl Options {
    /// Connects to a site, if the client may use it.
    async fn open(&self, host: &Host, port: u16, client: IpAddr) -> Result<TcpStream, Closed> {
        let is_port_allowed = match self.ports.as_slice() {
            [] => port != SMTP && port != 0,
            ports => ports.contains(&port),
        };
        // An address has no name that could be on the list.
        let is_host_allowed = self.names.is_empty()
            || matches!(host, Host::Name(name) if self.names.iter().any(|n| n.matches(name)));
        if !is_port_allowed || !is_host_allowed {
            return Err(Closed::Forbidden);
        }
        match host {
            Host::Name(name) => self.listener.site(&self.resolver, name, port, client).await,
            Host::Address(ip) if self.listener.may_connect_to(*ip) => {
                let address = SocketAddr::new(ip.to_canonical(), port);
                self.listener.address(address, &ip.to_string()).await
            }
            Host::Address(_) => Err(Closed::Forbidden),
        }
    }

    /// Connects for a user, and notes it.
    async fn visit(
        &self,
        host: &Host,
        port: u16,
        peer: SocketAddr,
        visit: &mut Visit,
    ) -> Result<TcpStream, Closed> {
        visit.site = Some(host.to_string());
        visit.port = Some(port);
        let server = self.open(host, port, peer.ip()).await?;
        visit.connected(&server);
        let user = visit.user.as_deref().unwrap_or(NO_LOGIN);
        self.listener.metrics.forwarded.inc(user);
        debug!(listener = %self.listener.id, %peer, user, %host, port, "connected");
        Ok(server)
    }
}

impl Protocol for Socks5 {
    const NAME: &str = "socks5";

    fn listener(&self) -> &ProxyListener {
        &self.0.listener
    }

    /// Open connections go on after a shutdown, since nobody could tell the
    /// client about it.
    async fn connection(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        _shutdown: CancellationToken,
    ) -> Result<(), Closed> {
        let mut visit = self.0.listener.visit(Self::NAME, peer);
        let result = self.serve(client, peer, &mut visit).await;
        result.inspect_err(|error| visit.failed(error))
    }
}

impl Socks5 {
    async fn serve(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        visit: &mut Visit,
    ) -> Result<(), Closed> {
        let timeouts = &self.0.listener.timeouts;
        client.set_nodelay(true)?;
        let request = timeout(timeouts.hello, socks_request(&mut client, &self.0.users));
        let (user, host, port) = request.await.map_err(io::Error::from)??;
        visit.user = user.map(Into::into);
        let server = match self.0.visit(&host, port, peer, visit).await {
            Ok(server) => server,
            Err(error) => {
                let code = match error {
                    Closed::Forbidden => socks::NOT_ALLOWED,
                    _ => socks::UNREACHABLE,
                };
                client.write_all(&socks::reply(code)).await?;
                return Err(error);
            }
        };
        client.write_all(&socks::reply(socks::SUCCEEDED)).await?;
        relay(client, server, timeouts.idle, visit).await?;
        Ok(())
    }
}

/// The numbers of RFC 1928 and RFC 1929.
mod socks {
    pub const VERSION: u8 = 5;
    pub const NO_LOGIN: u8 = 0;
    pub const PASSWORD: u8 = 2;
    pub const NO_METHOD: u8 = 0xff;
    pub const PASSWORD_VERSION: u8 = 1;
    pub const CONNECT: u8 = 1;
    pub const IPV4: u8 = 1;
    pub const NAME: u8 = 3;
    pub const IPV6: u8 = 4;

    pub const SUCCEEDED: u8 = 0;
    pub const NOT_ALLOWED: u8 = 2;
    pub const UNREACHABLE: u8 = 4;
    pub const UNKNOWN_COMMAND: u8 = 7;
    pub const UNKNOWN_ADDRESS: u8 = 8;

    /// Clients don't need the address that it ends with.
    pub fn reply(code: u8) -> [u8; 10] {
        [VERSION, code, 0, IPV4, 0, 0, 0, 0, 0, 0]
    }
}

/// Lets the client log in, and returns what it asks for. This never reads more
/// than that, since what follows is for the site.
async fn socks_request<'a>(
    client: &mut TcpStream,
    users: &'a Users,
) -> Result<(Option<&'a str>, Host, u16), Closed> {
    if client.read_u8().await? != socks::VERSION {
        return Err(Closed::Invalid("this isn't SOCKS5"));
    }
    let methods = short(client).await?;
    let method = match users.0.is_empty() {
        true => socks::NO_LOGIN,
        false => socks::PASSWORD,
    };
    if !methods.contains(&method) {
        let answer = [socks::VERSION, socks::NO_METHOD];
        client.write_all(&answer).await?;
        return Err(Closed::NoLogin);
    }
    client.write_all(&[socks::VERSION, method]).await?;
    let mut user = None;
    if method == socks::PASSWORD {
        if client.read_u8().await? != socks::PASSWORD_VERSION {
            return Err(Closed::Invalid("unknown version of the login"));
        }
        let (name, password) = (short(client).await?, short(client).await?);
        let result = users.login(&name, &password).await;
        let answer = [socks::PASSWORD_VERSION, result.is_err().into()];
        client.write_all(&answer).await?;
        user = Some(result?);
    }

    let mut head = [0; 4];
    client.read_exact(&mut head).await?;
    let [version, command, _, kind] = head;
    if version != socks::VERSION {
        return Err(Closed::Invalid("this isn't SOCKS5"));
    }
    let host = match kind {
        socks::IPV4 => Some(Host::Address(client.read_u32().await?.to_be_bytes().into())),
        socks::IPV6 => Some(Host::Address(
            client.read_u128().await?.to_be_bytes().into(),
        )),
        socks::NAME => {
            let name = String::from_utf8(short(client).await?);
            name.ok().and_then(|name| Host::parse(&name))
        }
        _ => None,
    };
    let Some(host) = host else {
        let reply = socks::reply(socks::UNKNOWN_ADDRESS);
        client.write_all(&reply).await?;
        return Err(Closed::Invalid("unknown kind of address"));
    };
    let port = client.read_u16().await?;
    if command != socks::CONNECT {
        let reply = socks::reply(socks::UNKNOWN_COMMAND);
        client.write_all(&reply).await?;
        return Err(Closed::Invalid("only CONNECT is supported"));
    }
    Ok((user, host, port))
}

/// Up to 255 bytes, with their number before them.
async fn short(client: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut data = vec![0; client.read_u8().await?.into()];
    client.read_exact(&mut data).await?;
    Ok(data)
}

type Body = Either<Incoming, Full<Bytes>>;

/// The connection to the site, its entry in the log, and what gives the one to the client back once
/// it isn't used for HTTP anymore.
type Tunnel = Mutex<Option<(TcpStream, Visit, OnUpgrade)>>;

impl Protocol for HttpProxy {
    const NAME: &str = "http-proxy";

    fn listener(&self) -> &ProxyListener {
        &self.0.listener
    }

    async fn connection(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        shutdown: CancellationToken,
    ) -> Result<(), Closed> {
        let timeouts = &self.0.listener.timeouts;
        client.set_nodelay(true)?;
        let activity = Arc::new(Activity::new(timeouts.idle));
        let client = Watched {
            stream: client,
            watcher: activity.clone(),
        };
        let tunnel = Tunnel::default();
        let service = service_fn(|request| self.answer(request, peer, &tunnel));
        let mut connection = std::pin::pin!(
            hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(timeouts.hello)
                .serve_connection(TokioIo::new(client), service)
                .with_upgrades()
        );
        let mut is_closing = false;
        loop {
            tokio::select! {
                result = &mut connection => break result.map_err(io::Error::other)?,
                error = activity.end() => return Err(error.into()),
                () = shutdown.cancelled(), if !is_closing => {
                    is_closing = true;
                    connection.as_mut().graceful_shutdown();
                }
            }
        }
        let tunnel = tunnel.lock().unwrap().take();
        let Some((mut server, visit, upgrade)) = tunnel else {
            return Ok(());
        };
        let upgraded = upgrade.await.map_err(io::Error::other)?;
        let parts = upgraded.downcast::<TokioIo<Watched<Arc<Activity>>>>();
        let parts = parts.expect("is the type from above");
        // What came right after the request.
        visit.sent(parts.read_buf.len());
        timeout(timeouts.connect, server.write_all(&parts.read_buf))
            .await
            .map_err(io::Error::from)??;
        let client = parts.io.into_inner().stream;
        relay(client, server, timeouts.idle, &visit).await?;
        Ok(())
    }
}

impl HttpProxy {
    async fn answer(
        &self,
        request: Request<Incoming>,
        peer: SocketAddr,
        tunnel: &Tunnel,
    ) -> Result<Response<Body>, Infallible> {
        let error = match self.forward(request, peer, tunnel).await {
            Ok(response) => return Ok(response),
            Err(error) => error,
        };
        let listener = &self.0.listener;
        listener.metrics.errors.inc(error.reason());
        debug!(listener = %listener.id, %peer, %error, "request failed");
        let status = match error {
            Closed::Login | Closed::NoLogin => StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            Closed::Forbidden => StatusCode::FORBIDDEN,
            Closed::Invalid(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::BAD_GATEWAY,
        };
        let text = format!("{error}\n");
        let mut response = Response::new(Either::Right(text.into()));
        *response.status_mut() = status;
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            let method = HeaderValue::from_static("Basic realm=\"proxy\", charset=\"UTF-8\"");
            response.headers_mut().insert(PROXY_AUTHENTICATE, method);
        }
        Ok(response)
    }

    async fn forward(
        &self,
        mut request: Request<Incoming>,
        peer: SocketAddr,
        tunnel: &Tunnel,
    ) -> Result<Response<Body>, Closed> {
        let mut visit = self.0.listener.visit(Self::NAME, peer);
        let result = self.open(&request, peer, &mut visit).await;
        let (server, authority) = result.inspect_err(|error| visit.failed(error))?;
        if request.method() == Method::CONNECT {
            let upgrade = hyper::upgrade::on(&mut request);
            *tunnel.lock().unwrap() = Some((server, visit, upgrade));
            return Ok(Response::new(Either::Right(Full::default())));
        }

        let (mut head, body) = request.into_parts();
        remove_own_headers(&mut head.headers);
        // Clients can't use another site than the one that was checked.
        head.headers.insert(HOST, authority);
        let path = head.uri.path_and_query().cloned();
        head.uri = path.unwrap_or(PathAndQuery::from_static("/")).into();
        head.version = Version::HTTP_11;
        let handshake = hyper::client::conn::http1::handshake(TokioIo::new(Watched {
            stream: server,
            watcher: visit,
        }));
        let (mut sender, connection) = handshake.await.map_err(io::Error::other)?;
        // It ends with the response, or if the client leaves.
        tokio::spawn(connection);
        let response = sender.send_request(Request::from_parts(head, body)).await;
        let mut response = response.map_err(io::Error::other)?;
        remove_own_headers(response.headers_mut());
        *response.version_mut() = Version::HTTP_11;
        Ok(response.map(Either::Left))
    }

    /// Connects to the site of a request. Also returns the header `Host`.
    async fn open(
        &self,
        request: &Request<Incoming>,
        peer: SocketAddr,
        visit: &mut Visit,
    ) -> Result<(TcpStream, HeaderValue), Closed> {
        visit.user = self.login(request.headers()).await?.map(Into::into);
        let is_tunnel = request.method() == Method::CONNECT;
        let (host, port, authority) = site(request.uri(), is_tunnel)?;
        let server = self.0.visit(&host, port, peer, visit).await?;
        Ok((server, authority))
    }

    async fn login(&self, headers: &HeaderMap) -> Result<Option<&str>, Closed> {
        let users = &self.0.users;
        if users.0.is_empty() {
            return Ok(None);
        }
        // Browsers only send it after they were asked for it.
        let login = headers.get(PROXY_AUTHORIZATION).ok_or(Closed::NoLogin)?;
        let (name, password) = basic(login).ok_or(Closed::Login)?;
        users.login(&name, &password).await.map(Some)
    }
}

/// The user name and password in `Basic <base64>`.
fn basic(value: &HeaderValue) -> Option<(Vec<u8>, Vec<u8>)> {
    let (scheme, login) = value.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let mut name = BASE64_STANDARD.decode(login.trim()).ok()?;
    let colon = name.iter().position(|b| *b == b':')?;
    let password = name.split_off(colon + 1);
    name.pop();
    Some((name, password))
}

/// The site in a request like `CONNECT a.example:443` or
/// `GET http://a.example/path`, and what to write into the header `Host`.
fn site(uri: &Uri, is_tunnel: bool) -> Result<(Host, u16, HeaderValue), Closed> {
    let invalid = Closed::Invalid("this is a proxy, which needs the name of a site");
    if !is_tunnel && uri.scheme() != Some(&Scheme::HTTP) {
        return Err(invalid);
    }
    let default_port = if is_tunnel { None } else { Some(80) };
    let parts = uri.authority().and_then(|authority| {
        let host = Host::parse(authority.host())?;
        // Without a user name, which some have before it.
        let (_, host_and_port) = authority
            .as_str()
            .rsplit_once('@')
            .unwrap_or(("", authority.as_str()));
        let value = HeaderValue::from_str(host_and_port).ok()?;
        let port = port(authority.host(), host_and_port, default_port)?;
        Some((host, port, value))
    });
    parts.ok_or(invalid)
}

/// `host` is the part of `host_and_port` before the port.
fn port(host: &str, host_and_port: &str, default: Option<u16>) -> Option<u16> {
    match host_and_port.strip_prefix(host)?.strip_prefix(':') {
        None | Some("") => default,
        Some(port) => port.parse().ok(),
    }
}

/// Those that are only for the next server, not for the site or the client.
fn remove_own_headers(headers: &mut HeaderMap) {
    let listed: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect();
    let fixed = [
        CONNECTION,
        // It was already answered.
        EXPECT,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        // hyper adds it again where it is needed.
        TRANSFER_ENCODING,
        UPGRADE,
    ];
    for name in listed.iter().chain(&fixed) {
        headers.remove(name);
    }
}

/// Tells a watcher what is sent and received.
struct Watched<W> {
    stream: TcpStream,
    watcher: W,
}

trait Watcher: Unpin {
    fn read(&self, bytes: usize);
    fn written(&self, bytes: usize);
}

/// For the connection to a client.
impl Watcher for Arc<Activity> {
    fn read(&self, _: usize) {
        self.now();
    }

    fn written(&self, _: usize) {
        self.now();
    }
}

/// For the connection to a site.
impl Watcher for Visit {
    fn read(&self, bytes: usize) {
        self.received(bytes);
    }

    fn written(&self, bytes: usize) {
        self.sent(bytes);
    }
}

impl<W: Watcher> AsyncRead for Watched<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(context, buffer);
        if result.is_ready() {
            self.watcher.read(buffer.filled().len() - before);
        }
        result
    }
}

impl<W: Watcher> AsyncWrite for Watched<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        if let Poll::Ready(Ok(len)) = result {
            self.watcher.written(len);
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(context, data);
        if let Poll::Ready(Ok(len)) = result {
            self.watcher.written(len);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        let name = |text: &str| Some(Host::Name(text.into()));
        assert_eq!(Host::parse("A.example."), name("a.example"));
        assert_eq!(Host::parse("xn--p1ai"), name("xn--p1ai"));
        // Not an address, as it would be for the C library.
        assert_eq!(Host::parse("127.1"), name("127.1"));
        let address = |text: &str| Some(Host::Address(text.parse().unwrap()));
        assert_eq!(Host::parse("192.0.2.1"), address("192.0.2.1"));
        assert_eq!(Host::parse("[2001:db8::1]"), address("2001:db8::1"));
        for invalid in ["", ".", "a b", "a\r\nb", "[a.example]", "::1", "a/b", "ü"] {
            assert_eq!(Host::parse(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn sites_of_requests() {
        let site = |uri: &str, is_tunnel| {
            let (host, port, header) = site(&uri.parse().unwrap(), is_tunnel).ok()?;
            Some((host, port, header.to_str().unwrap().to_owned()))
        };
        let expected = |port, header: &str| {
            let host = Host::Name("a.example".into());
            Some((host, port, header.to_owned()))
        };
        assert_eq!(site("a.example:443", true), expected(443, "a.example:443"));
        assert_eq!(site("http://a.example", false), expected(80, "a.example"));
        assert_eq!(
            site("http://me:secret@A.example:81/b?c", false),
            expected(81, "A.example:81")
        );
        for (uri, is_tunnel) in [
            ("a.example", true),
            ("a.example:99999", true),
            ("a.example:", true),
            ("/b", false),
            ("*", false),
            ("https://a.example/", false),
            ("ftp://a.example/", false),
            ("http://a.example:99999/", false),
        ] {
            assert_eq!(site(uri, is_tunnel), None, "{uri}");
        }
    }

    #[test]
    fn users() {
        let mut users = Users::default();
        users.add("a:b:c").unwrap();
        assert_eq!(users.0["a"], "b:c");
        let long = format!("b:{}", "x".repeat(256));
        for invalid in ["", "a", "a:", ":secret", "a:secret", &long] {
            let error = users.add(invalid).expect_err(invalid).to_string();
            assert!(!error.contains("secret"));
        }
    }

    #[test]
    fn logins() {
        let login = |text: &'static str| basic(&HeaderValue::from_static(text));
        let expected = Some((b"me".to_vec(), b"p:ss".to_vec()));
        assert_eq!(login("Basic bWU6cDpzcw=="), expected);
        assert_eq!(login("basic  bWU6cDpzcw=="), expected);
        for invalid in ["", "Basic", "Basic !", "Bearer bWU6cDpzcw==", "Basic bWU="] {
            assert_eq!(login(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn headers() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", "close, X-Own"),
            ("connection", "keep-alive"),
            ("proxy-connection", "keep-alive"),
            ("proxy-authorization", "Basic bWU6cDpzcw=="),
            ("x-own", "1"),
            ("accept", "*/*"),
        ] {
            headers.append(name, HeaderValue::from_static(value));
        }
        remove_own_headers(&mut headers);
        assert_eq!(headers.keys().collect::<Vec<_>>(), ["accept"]);
    }
}
