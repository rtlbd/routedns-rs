//! TLS clients and servers with the SNI proxy between them.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rdns_core::metrics::Metrics;
use routedns_rs::config::Config;
use routedns_rs::pipeline::build;
use routedns_rs::proxy::{ProxyListener, ProxyMetrics};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

const NAMES: [&str; 3] = ["app.one.test", "two.test", "other.test"];

/// A certificate for all names, and those who trust it.
struct Tls {
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
}

impl Tls {
    fn new() -> Self {
        let names = NAMES.map(String::from);
        let CertifiedKey { cert, signing_key } = generate_simple_self_signed(names).unwrap();
        let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth();
        let server = server.with_single_cert(vec![cert.der().clone()], key);
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        Self {
            server: Arc::new(server.unwrap()),
            client: Arc::new(client.with_no_client_auth()),
        }
    }

    /// A TLS server that sends its name, and then what it receives. It keeps
    /// what came before TLS.
    async fn server(&self, name: &'static str, before: usize) -> (SocketAddr, Seen) {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(self.server.clone());
        let seen = Seen::default();
        let result = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = socket.accept().await {
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut header = vec![0; before];
                    stream.read_exact(&mut header).await?;
                    seen.lock().unwrap().push(header);
                    let mut stream = acceptor.accept(stream).await?;
                    stream.write_all(name.as_bytes()).await?;
                    let mut buffer = vec![0; 4096];
                    loop {
                        let len = stream.read(&mut buffer).await?;
                        if len == 0 {
                            return stream.shutdown().await;
                        }
                        stream.write_all(&buffer[..len]).await?;
                    }
                });
            }
        });
        (address, result)
    }

    /// Connects, and returns the name that the server sends.
    async fn ask(&self, proxy: SocketAddr, name: &str) -> io::Result<String> {
        let mut stream = self.connect(proxy, name).await?;
        let mut buffer = vec![0; 100];
        let len = stream.read(&mut buffer).await?;
        Ok(String::from_utf8(buffer[..len].to_vec()).unwrap())
    }

    async fn connect(
        &self,
        proxy: SocketAddr,
        name: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let stream = TcpStream::connect(proxy).await?;
        let connector = TlsConnector::from(self.client.clone());
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let connecting = connector.connect(name, stream);
        timeout(Duration::from_secs(5), connecting).await?
    }
}

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// An HTTP proxy that answers CONNECT with this status, and connects to one
/// address, whatever it is asked for.
async fn http_proxy(status: &'static str, to: SocketAddr) -> (SocketAddr, Seen) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let seen = Seen::default();
    let result = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                if stream.read_buf(&mut request).await.unwrap() == 0 {
                    break;
                }
            }
            seen.lock().unwrap().push(request);
            // In two parts, as from a slow one
            let response = format!("{status}\r\nVia: test\r\n\r\n");
            let (start, end) = response.split_at(12);
            stream.write_all(start.as_bytes()).await.unwrap();
            sleep(Duration::from_millis(20)).await;
            stream.write_all(end.as_bytes()).await.unwrap();
            if status.contains(" 200") {
                tokio::spawn(async move {
                    let mut server = TcpStream::connect(to).await?;
                    copy_bidirectional(&mut stream, &mut server).await
                });
            }
        }
    });
    (address, result)
}

/// What a SOCKS5 proxy answers in each of its steps.
#[derive(Clone, Copy)]
struct Steps {
    method: &'static [u8],
    login: &'static [u8],
    connect: &'static [u8],
}

const OPEN: Steps = Steps {
    method: &[5, 0],
    login: &[],
    connect: &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
};
const WITH_LOGIN: Steps = Steps {
    method: &[5, 2],
    login: &[1, 0],
    connect: &[5, 0, 0, 3, 1, b'x', 0, 0],
};

/// A SOCKS5 proxy that connects to one address, whatever it is asked for. Seen
/// is everything up to there.
async fn socks_proxy(steps: Steps, to: SocketAddr) -> (SocketAddr, Seen) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let seen = Seen::default();
    let result = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut asked = Vec::new();
                for answer in [steps.method, steps.login, steps.connect] {
                    if answer.is_empty() {
                        continue;
                    }
                    stream.read_buf(&mut asked).await?;
                    // One byte at a time, as from a slow one
                    for byte in answer {
                        stream.write_all(&[*byte]).await?;
                        sleep(Duration::from_millis(1)).await;
                    }
                }
                seen.lock().unwrap().push(asked);
                let mut server = TcpStream::connect(to).await?;
                copy_bidirectional(&mut stream, &mut server).await
            });
        }
    });
    (address, result)
}

/// An address that refuses connections, as long as the socket is there. Nobody
/// else can get it.
fn closed_port() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

struct Proxy {
    address: SocketAddr,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    async fn start(routes: &str, edit: impl FnOnce(&mut ProxyListener)) -> Self {
        let config = format!(
            "[listeners.dns]\nprotocol = 'udp'\naddress = '127.0.0.1:0'\nresolver = 'drop'\n\
             [groups.drop]\ntype = 'drop'\n\
             [groups.site]\ntype = 'static-responder'\nanswer = ['IN A 127.0.0.1']\n\
             [groups.itself]\ntype = 'static-responder'\nanswer = ['IN A 127.0.0.2']\n\
             [groups.nothing]\ntype = 'static-responder'\n\
             [listeners.sni]\nprotocol = 'sni-proxy'\naddress = '127.0.0.1:0'\n\
             routes = [{routes}]"
        );
        let mut pipeline = build(Config::parse(&config).unwrap()).unwrap();
        let mut proxy = pipeline.sni_proxies.pop().unwrap();
        let metrics = Arc::new(Metrics::default());
        proxy.listener.metrics = ProxyMetrics::new("sni", &metrics);
        edit(&mut proxy.listener);
        let bound = proxy.bind().await.unwrap();
        let address = bound.local_addrs().unwrap()[0];
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(bound.serve(shutdown.clone()));
        Self {
            address,
            metrics,
            shutdown,
            task,
        }
    }

    fn count(&self, kind: &str, label: &str) -> i64 {
        self.metrics.map(&format!("listener.sni.{kind}")).get(label)
    }

    /// Waits until this was counted, which can be after the client is done.
    async fn has_error(&self, reason: &str) {
        for _ in 0..100 {
            if self.count("error", reason) > 0 {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("no error {reason}");
    }
}

#[tokio::test]
async fn forwards_by_name() {
    let tls = Tls::new();
    let (one, _) = tls.server("one", 0).await;
    let (two, _) = tls.server("two", 0).await;
    let (other, _) = tls.server("other", 0).await;
    let (http, seen) = http_proxy("HTTP/1.1 200 Connection established", two).await;
    let routes = format!(
        "{{ names = ['.one.test'], servers = ['{one}'] }},
         {{ names = ['two.test'], servers = ['http://me:secret@{http}'] }},
         {{ servers = ['{other}'] }}"
    );
    let proxy = Proxy::start(&routes, |_| {}).await;
    assert_eq!(tls.ask(proxy.address, "app.one.test").await.unwrap(), "one");
    assert_eq!(tls.ask(proxy.address, "APP.One.test").await.unwrap(), "one");
    assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "two");
    assert_eq!(tls.ask(proxy.address, "other.test").await.unwrap(), "other");
    let request = String::from_utf8(seen.lock().unwrap()[0].clone()).unwrap();
    let port = proxy.address.port();
    assert_eq!(
        request,
        format!(
            "CONNECT two.test:{port} HTTP/1.1\r\nHost: two.test:{port}\r\n\
             Proxy-Authorization: Basic bWU6c2VjcmV0\r\n\r\n"
        )
    );
    assert_eq!(proxy.count("forward", &one.to_string()), 2);
    assert_eq!(proxy.count("forward", &http.to_string()), 1);
}

#[tokio::test]
async fn copies_much_data_and_the_end() {
    let tls = Tls::new();
    let (server, _) = tls.server("", 0).await;
    let proxy = Proxy::start(&format!("{{ servers = ['{server}'] }}"), |_| {}).await;
    let stream = tls.connect(proxy.address, "two.test").await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let data: Vec<u8> = (0..3_000_000_u32).map(|i| (i % 251) as u8).collect();
    let sent = data.clone();
    let writing = tokio::spawn(async move {
        write.write_all(&sent).await.unwrap();
        write.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    let reading = read.read_to_end(&mut received);
    timeout(Duration::from_secs(20), reading)
        .await
        .unwrap()
        .unwrap();
    writing.await.unwrap();
    assert!(received == data);
}

#[tokio::test]
async fn tells_servers_the_client() {
    let tls = Tls::new();
    let (server, seen) = tls.server("own", 28).await;
    let route = format!("{{ servers = ['{server}'], proxy-protocol = true }}");
    let proxy = Proxy::start(&route, |_| {}).await;
    assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "own");
    let seen = seen.lock().unwrap();
    let (header, len) = rdns_proxy_protocol::parse(&seen[0]).unwrap().unwrap();
    assert_eq!(len, 28);
    assert!(header.source.unwrap().ip().is_loopback());
}

#[tokio::test]
async fn uses_another_server_after_a_failure() {
    let tls = Tls::new();
    let (second, _) = tls.server("second", 0).await;
    let (reserved, first) = closed_port();
    let route = format!("{{ servers = ['{first}', '{second}'] }}");
    let retry = Duration::from_millis(300);
    let proxy = Proxy::start(&route, |p| p.timeouts.retry = retry).await;
    for _ in 0..3 {
        assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "second");
    }
    // The others didn't try it.
    assert_eq!(proxy.count("failure", &first.to_string()), 1);
    sleep(retry).await;
    assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "second");
    assert_eq!(proxy.count("failure", &first.to_string()), 2);

    // It works again.
    let socket = reserved.listen(8).unwrap();
    sleep(retry).await;
    let _client = TcpStream::connect(proxy.address).await.unwrap();
    let asking = tls.ask(proxy.address, "two.test");
    let accepted = tokio::select! {
        accepted = timeout(Duration::from_secs(5), socket.accept()) => accepted.unwrap().is_ok(),
        _ = asking => false,
    };
    assert!(accepted);
}

#[tokio::test]
async fn takes_turns() {
    let tls = Tls::new();
    let (first, _) = tls.server("first", 0).await;
    let (second, _) = tls.server("second", 0).await;
    let route = format!("{{ servers = ['{first}', '{second}'], balance = 'round-robin' }}");
    let proxy = Proxy::start(&route, |_| {}).await;
    let mut answers = Vec::new();
    for _ in 0..4 {
        answers.push(tls.ask(proxy.address, "two.test").await.unwrap());
    }
    assert_eq!(answers, ["first", "second", "first", "second"]);
}

#[tokio::test]
async fn http_proxies_that_fail() {
    let tls = Tls::new();
    let (server, _) = tls.server("two", 0).await;
    for (status, is_down) in [
        ("HTTP/1.1 407 Proxy Authentication Required", true),
        ("HTTP/1.1 502 Bad Gateway", false),
        ("SSH-2.0-OpenSSH", true),
    ] {
        let (bad, asked) = http_proxy(status, server).await;
        let (good, _) = http_proxy("HTTP/1.0 200 OK", server).await;
        let route =
            format!("{{ names = ['two.test'], servers = ['http://{bad}', 'http://{good}'] }}");
        let proxy = Proxy::start(&route, |_| {}).await;
        for _ in 0..2 {
            assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "two");
        }
        let expected = if is_down { 1 } else { 2 };
        assert_eq!(asked.lock().unwrap().len(), expected, "{status}");
    }
}

#[tokio::test]
async fn asks_socks_proxies() {
    let tls = Tls::new();
    let (one, _) = tls.server("one", 0).await;
    let (two, _) = tls.server("two", 0).await;
    let (open, open_seen) = socks_proxy(OPEN, one).await;
    let (login, login_seen) = socks_proxy(WITH_LOGIN, two).await;
    let routes = format!(
        "{{ names = ['.one.test'], servers = ['socks5://{open}'] }},
         {{ names = ['two.test'], servers = ['socks5://me:p:w@{login}'] }}"
    );
    let proxy = Proxy::start(&routes, |_| {}).await;
    assert_eq!(tls.ask(proxy.address, "app.one.test").await.unwrap(), "one");
    assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "two");
    let request = |name: &str| {
        let head = [5, 1, 0, 3, name.len() as u8];
        let port = proxy.address.port().to_be_bytes();
        [&head[..], name.as_bytes(), &port].concat()
    };
    // The proxy gets the name, and looks it up itself.
    let expected = [&[5, 1, 0][..], &request("app.one.test")].concat();
    assert_eq!(open_seen.lock().unwrap()[0], expected);
    let expected = [&b"\x05\x01\x02\x01\x02me\x03p:w"[..], &request("two.test")].concat();
    assert_eq!(login_seen.lock().unwrap()[0], expected);
    assert_eq!(proxy.count("forward", &open.to_string()), 1);
}

#[tokio::test]
async fn socks_proxies_that_fail() {
    let tls = Tls::new();
    let (server, _) = tls.server("two", 0).await;
    for (what, login, steps, is_down) in [
        (
            "no method",
            "",
            Steps {
                method: &[5, 255],
                ..OPEN
            },
            true,
        ),
        (
            "login",
            "me:x@",
            Steps {
                login: &[1, 1],
                ..WITH_LOGIN
            },
            true,
        ),
        (
            "other method",
            "",
            Steps {
                method: &[5, 2],
                ..OPEN
            },
            true,
        ),
        (
            "not SOCKS5",
            "",
            Steps {
                method: b"HT",
                ..OPEN
            },
            true,
        ),
        (
            "refused",
            "",
            Steps {
                connect: &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
                ..OPEN
            },
            false,
        ),
    ] {
        let (bad, _) = socks_proxy(steps, server).await;
        let (good, _) = socks_proxy(OPEN, server).await;
        let route = format!(
            "{{ names = ['two.test'], servers = ['socks5://{login}{bad}', 'socks5://{good}'] }}"
        );
        let proxy = Proxy::start(&route, |_| {}).await;
        for _ in 0..2 {
            assert_eq!(tls.ask(proxy.address, "two.test").await.unwrap(), "two");
        }
        let expected = if is_down { 1 } else { 2 };
        assert_eq!(proxy.count("failure", &bad.to_string()), expected, "{what}");
    }
}

/// The proxy is at 127.0.0.2, and the sites are at 127.0.0.1 with the ports
/// that clients use.
#[tokio::test]
async fn connects_to_sites_on_the_same_port() {
    let tls = Tls::new();
    let (first, _) = tls.server("first", 0).await;
    let (second, _) = tls.server("second", 0).await;
    let (http, seen) = http_proxy("HTTP/1.1 200 OK", second).await;
    let routes = format!(
        "{{ names = ['.one.test'], resolver = 'site' }},
         {{ names = ['two.test'], servers = ['127.0.0.1'] }},
         {{ names = ['other.test'], servers = ['http://{http}'] }}"
    );
    let on = |port| SocketAddr::from(([127, 0, 0, 2], port));
    let proxy = Proxy::start(&routes, |p| {
        p.address = on(first.port());
        p.additional_ports = vec![second.port()];
        p.allow_private = true;
    })
    .await;
    assert_eq!(proxy.address, on(first.port()));
    for name in ["app.one.test", "two.test"] {
        for (port, expected) in [(first.port(), "first"), (second.port(), "second")] {
            assert_eq!(tls.ask(on(port), name).await.unwrap(), expected, "{name}");
        }
    }
    assert_eq!(proxy.count("forward", "direct"), 2);
    let port = second.port();
    assert_eq!(tls.ask(on(port), "other.test").await.unwrap(), "second");
    let request = String::from_utf8(seen.lock().unwrap()[0].clone()).unwrap();
    assert!(request.starts_with(&format!("CONNECT other.test:{port} HTTP/1.1\r\n")));
}

#[tokio::test]
async fn sites_that_have_no_usable_address() {
    let tls = Tls::new();
    let (site, _) = tls.server("inside", 0).await;
    for resolver in ["site", "nothing", "drop"] {
        let route = format!("{{ names = ['two.test'], resolver = '{resolver}' }}");
        // The address is a private one.
        let proxy = Proxy::start(&route, |p| {
            p.address = SocketAddr::from(([127, 0, 0, 2], site.port()));
        })
        .await;
        assert!(tls.ask(proxy.address, "two.test").await.is_err());
        proxy.has_error("unavailable").await;
        assert_eq!(proxy.count("failure", "direct"), 1, "{resolver}");
        proxy.shutdown.cancel();
        proxy.task.await.unwrap();
    }
}

#[tokio::test]
async fn notices_names_that_lead_back() {
    let tls = Tls::new();
    let route = "{ names = ['two.test'], resolver = 'itself' }";
    let (_reserved, address) = closed_port();
    let port = address.port();
    let proxy = Proxy::start(route, |p| {
        p.address = SocketAddr::from(([127, 0, 0, 2], port));
        p.allow_private = true;
    })
    .await;
    for connections in [2, 4] {
        assert!(tls.ask(proxy.address, "two.test").await.is_err());
        proxy.has_error("loop").await;
        let sessions = proxy.metrics.counter("listener.sni.session");
        assert_eq!(sessions.get(), connections);
    }
}

#[tokio::test]
async fn turns_clients_away() {
    let tls = Tls::new();
    let (_reserved, down) = closed_port();
    let route = format!("{{ names = ['two.test'], servers = ['{down}'] }}");
    let proxy = Proxy::start(&route, |p| p.timeouts.hello = Duration::from_millis(200)).await;
    assert!(tls.ask(proxy.address, "other.test").await.is_err());
    proxy.has_error("no-route").await;
    assert!(tls.ask(proxy.address, "two.test").await.is_err());
    proxy.has_error("unavailable").await;

    let closes = async |message: &[u8]| {
        let mut client = TcpStream::connect(proxy.address).await.unwrap();
        client.write_all(message).await.unwrap();
        let mut rest = Vec::new();
        let reading = client.read_to_end(&mut rest);
        let _ = timeout(Duration::from_secs(5), reading).await.unwrap();
        assert!(rest.is_empty());
    };
    closes(b"GET / HTTP/1.1\r\nHost: two.test\r\n\r\n").await;
    proxy.has_error("tls").await;
    // Nothing, and the start of a message that never ends
    closes(b"").await;
    closes(b"\x16\x03\x01\x02\x00\x01").await;
    proxy.has_error("connection").await;

    let route = format!("{{ servers = ['{down}'] }}");
    let net = "192.0.2.0/24".parse().unwrap();
    let proxy = Proxy::start(&route, |p| p.allowed_net = vec![net]).await;
    assert!(tls.ask(proxy.address, "two.test").await.is_err());
    proxy.has_error("acl").await;
}

#[tokio::test]
async fn closes_idle_connections() {
    let tls = Tls::new();
    let (server, _) = tls.server("own", 0).await;
    let idle = Duration::from_millis(400);
    let route = format!("{{ servers = ['{server}'] }}");
    let proxy = Proxy::start(&route, |p| p.timeouts.idle = idle).await;
    let mut stream = tls.connect(proxy.address, "two.test").await.unwrap();
    let mut buffer = [0; 100];
    assert_eq!(stream.read(&mut buffer).await.unwrap(), 3);
    // Longer than that, but not idle
    for _ in 0..6 {
        sleep(idle / 4).await;
        stream.write_all(b"a").await.unwrap();
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 1);
    }
    let started = Instant::now();
    let read = timeout(Duration::from_secs(5), stream.read(&mut buffer)).await;
    assert!(!matches!(read.unwrap(), Ok(1..)));
    assert!(started.elapsed() > idle / 2);
}

#[tokio::test]
async fn finishes_connections_on_shutdown() {
    let tls = Tls::new();
    let (server, _) = tls.server("own", 0).await;
    let proxy = Proxy::start(&format!("{{ servers = ['{server}'] }}"), |_| {}).await;
    let mut stream = tls.connect(proxy.address, "two.test").await.unwrap();
    proxy.shutdown.cancel();
    sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(proxy.address).await.is_err());
    assert!(!proxy.task.is_finished());
    let mut buffer = [0; 3];
    stream.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"own");
    drop(stream);
    timeout(Duration::from_secs(5), proxy.task)
        .await
        .unwrap()
        .unwrap();
}
