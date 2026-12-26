//! Clients of the HTTP and the SOCKS5 proxy, and the sites that they use.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rdns_core::metrics::Metrics;
use routedns_rs::config::Config;
use routedns_rs::pipeline::build;
use routedns_rs::proxy::{ProxyListener, ProxyMetrics};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const USERS: &str = "users = ['me:secret']";
const LOGIN: &str = "Proxy-Authorization: Basic bWU6c2VjcmV0\r\n";

struct Proxy {
    address: SocketAddr,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    /// Its resolver says that every site is at 127.0.0.1.
    async fn start(protocol: &str, options: &str, edit: impl FnOnce(&mut ProxyListener)) -> Self {
        let config = format!(
            "[listeners.dns]\nprotocol = 'udp'\naddress = '127.0.0.1:0'\nresolver = 'site'\n\
             [groups.site]\ntype = 'static-responder'\nanswer = ['IN A 127.0.0.1']\n\
             [listeners.p]\nprotocol = '{protocol}'\naddress = '127.0.0.1:0'\nresolver = 'site'\n\
             {options}"
        );
        let mut pipeline = build(Config::parse(&config).unwrap()).unwrap();
        let metrics = Arc::new(Metrics::default());
        let shutdown = CancellationToken::new();
        let prepare = |listener: &mut ProxyListener| {
            listener.metrics = ProxyMetrics::new("p", &metrics);
            listener.allow_private = true;
            edit(listener);
        };
        let (address, task) = if let Some(mut proxy) = pipeline.http_proxies.pop() {
            prepare(&mut proxy.0.listener);
            let bound = proxy.bind().await.unwrap();
            let address = bound.local_addrs().unwrap()[0];
            (address, tokio::spawn(bound.serve(shutdown.clone())))
        } else {
            let mut proxy = pipeline.socks_proxies.pop().unwrap();
            prepare(&mut proxy.0.listener);
            let bound = proxy.bind().await.unwrap();
            let address = bound.local_addrs().unwrap()[0];
            (address, tokio::spawn(bound.serve(shutdown.clone())))
        };
        Self {
            address,
            metrics,
            shutdown,
            task,
        }
    }

    fn count(&self, kind: &str, label: &str) -> i64 {
        self.metrics.map(&format!("listener.p.{kind}")).get(label)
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

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.address).await.unwrap()
    }

    /// Sends this, and returns all until the connection is closed.
    async fn send(&self, message: impl AsRef<[u8]>) -> Vec<u8> {
        let mut client = self.connect().await;
        client.write_all(message.as_ref()).await.unwrap();
        rest(&mut client).await
    }

    async fn http(&self, request: &str) -> String {
        String::from_utf8(self.send(request).await).unwrap()
    }
}

async fn rest(client: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    let read = client.read_to_end(&mut rest);
    let _ = timeout(Duration::from_secs(5), read).await.unwrap();
    rest
}

async fn read(client: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    let read = client.read_exact(&mut data);
    timeout(Duration::from_secs(5), read)
        .await
        .unwrap()
        .unwrap();
    data
}

/// An address that refuses connections, as long as the socket is there. Nobody
/// else can get it.
fn closed_port() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

/// Sends back what it receives.
async fn echo() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                tokio::io::copy(&mut read, &mut write).await?;
                write.shutdown().await
            });
        }
    });
    address
}

type Seen = Arc<Mutex<Vec<String>>>;

/// A web server that always gives the same response, and keeps the requests.
/// Requests have to end with an empty line or a chunked body.
async fn web(response: &'static str) -> (SocketAddr, Seen) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let seen = Seen::default();
    let result = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n")
                    || (request.windows(7).any(|w| w == b"chunked")
                        && !request.ends_with(b"0\r\n\r\n"))
                {
                    if stream.read_buf(&mut request).await? == 0 {
                        break;
                    }
                }
                let text = String::from_utf8(request).unwrap().to_lowercase();
                seen.lock().unwrap().push(text);
                stream.write_all(response.as_bytes()).await
            });
        }
    });
    (address, result)
}

#[tokio::test]
async fn http_tunnels() {
    let site = echo().await;
    let proxy = Proxy::start("http-proxy", USERS, |_| {}).await;
    for host in ["A.test", "127.0.0.1"] {
        let target = format!("{host}:{}", site.port());
        // The first data of the tunnel comes with the request.
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{LOGIN}\r\nfirst");
        let mut client = proxy.connect().await;
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(read(&mut client, 1).await[0]);
        }
        let response = String::from_utf8(response).unwrap().to_lowercase();
        assert!(response.starts_with("http/1.1 200 "), "{response}");
        // Clients would take it for a body.
        assert!(!response.contains("content-length"), "{response}");
        assert!(!response.contains("transfer-encoding"), "{response}");
        assert_eq!(read(&mut client, 5).await, b"first");
        let data: Vec<u8> = (0..1_000_000u32).map(|n| n as u8).collect();
        let (mut reading, mut writing) = client.split();
        let mut received = Vec::new();
        let (sent, len) = tokio::join!(
            async {
                writing.write_all(&data).await?;
                writing.shutdown().await
            },
            reading.read_to_end(&mut received)
        );
        sent.unwrap();
        assert_eq!(len.unwrap(), data.len());
        assert!(received == data);
    }
    assert_eq!(proxy.count("forward", "me"), 2);
}

#[tokio::test]
async fn http_requests() {
    let (site, seen) = web(
        "HTTP/1.1 200 OK\r\nConnection: X-Own, close\r\nX-Own: 1\r\nX-Site: 1\r\n\
         Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await;
    let proxy = Proxy::start("http-proxy", USERS, |_| {}).await;
    let host = format!("a.test:{}", site.port());
    // The header Host is of another site, which would get around `names`.
    let response = proxy
        .http(&format!(
            "POST http://you:there@{host}/path?query HTTP/1.1\r\nHost: b.test\r\n{LOGIN}\
             Connection: close, X-Hop\r\nX-Hop: 1\r\nX-End: 1\r\nProxy-Connection: close\r\n\
             Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        ))
        .await
        .to_lowercase();
    assert!(response.starts_with("http/1.1 200 ok\r\n"), "{response}");
    assert!(response.contains("\r\nx-site: 1\r\n"), "{response}");
    assert!(!response.contains("x-own"), "{response}");
    assert!(response.contains("5\r\nhello\r\n0\r\n\r\n"), "{response}");
    let request = seen.lock().unwrap()[0].clone();
    assert!(
        request.starts_with("post /path?query http/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains(&format!("\r\nhost: {host}\r\n")),
        "{request}"
    );
    assert!(request.contains("\r\nx-end: 1\r\n"), "{request}");
    assert!(request.ends_with("3\r\nabc\r\n0\r\n\r\n"), "{request}");
    for own in ["b.test", "x-hop", "proxy-", "you", "secret", "bwu6"] {
        assert!(!request.contains(own), "{own}: {request}");
    }

    // Several over one connection, of an old client
    let mut client = proxy.connect().await;
    for _ in 0..2 {
        let request = format!("GET http://{host} HTTP/1.1\r\n{LOGIN}\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n0\r\n\r\n") {
            response.push(read(&mut client, 1).await[0]);
        }
    }
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    assert!(requests[2].starts_with("get / http/1.1\r\n"));
}

#[tokio::test]
async fn http_errors() {
    let site = echo().await.port();
    let proxy = Proxy::start("http-proxy", USERS, |_| {}).await;
    let request = |target: &str, login: &str| {
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{login}Connection: close\r\n\r\n")
    };
    let target = format!("a.test:{site}");
    let response = proxy.http(&request(&target, "")).await.to_lowercase();
    assert!(response.starts_with("http/1.1 407 "), "{response}");
    assert!(
        response.contains("\r\nproxy-authenticate: basic realm="),
        "{response}"
    );
    // "me:wrong" and "you:secret"
    for login in ["bWU6d3Jvbmc=", "eW91OnNlY3JldA=="] {
        let started = Instant::now();
        let login = format!("Proxy-Authorization: Basic {login}\r\n");
        let response = proxy.http(&request(&target, &login)).await;
        assert!(response.starts_with("HTTP/1.1 407 "), "{response}");
        assert!(started.elapsed() > Duration::from_millis(900));
    }
    assert_eq!(proxy.count("error", "login"), 3);
    assert_eq!(proxy.count("forward", "me"), 0);

    let (_reserved, closed) = closed_port();
    let closed = closed.port();
    let response = proxy
        .http(&request(&format!("a.test:{closed}"), LOGIN))
        .await;
    assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
    let response = proxy.http(&request("a.test:25", LOGIN)).await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    let path = format!("GET / HTTP/1.1\r\nHost: a.test\r\n{LOGIN}Connection: close\r\n\r\n");
    let response = proxy.http(&path).await;
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
}

#[tokio::test]
async fn logs_connections() {
    let path = std::env::temp_dir().join(format!("rdns-proxy-log-{}", std::process::id()));
    let log = format!(
        "[proxy-log]\noutput-format = 'json'\noutput-file = '{}'",
        path.display()
    );
    let site = echo().await.port();
    let (web, _) = web("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let me = Some(("me", "secret"));
    let start = Instant::now();

    let http = Proxy::start("http-proxy", &format!("{USERS}\n{log}"), |_| {}).await;
    let end = "Connection: close\r\n\r\n";
    let mut client = http.connect().await;
    let request = format!("CONNECT A.test:{site} HTTP/1.1\r\n{LOGIN}\r\nabc");
    client.write_all(request.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    rest(&mut client).await;
    let target = format!("http://b.test:{}/path", web.port());
    http.http(&format!("GET {target} HTTP/1.1\r\n{LOGIN}{end}"))
        .await;
    http.http(&format!("CONNECT a.test:25 HTTP/1.1\r\n{LOGIN}{end}"))
        .await;
    // Not in the log: nothing, no login, and no site
    drop(http.connect().await);
    http.http(&format!("CONNECT a.test:25 HTTP/1.1\r\n{end}"))
        .await;
    http.http(&format!("GET / HTTP/1.1\r\n{LOGIN}{end}")).await;
    let socks5 = Proxy::start("socks5", &format!("{USERS}\n{log}"), |_| {}).await;
    socks5
        .send(socks(Some(("me", "wrong")), "a.test", site))
        .await;
    let (_reserved, closed) = closed_port();
    let closed = closed.port();
    socks5.send(socks(me, "127.0.0.1", closed)).await;
    for proxy in [http, socks5] {
        proxy.shutdown.cancel();
        proxy.task.await.unwrap();
    }

    let mut lines = Vec::new();
    while lines.len() < 5 && start.elapsed() < Duration::from_secs(20) {
        sleep(Duration::from_millis(20)).await;
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("path") && !text.contains("wrong"), "{text}");
        lines = text.lines().map(str::to_owned).collect();
    }
    std::fs::remove_file(&path).unwrap();
    let mut entries: Vec<serde_json::Value> = Vec::new();
    for line in &lines {
        entries.push(serde_json::from_str(line).unwrap());
    }
    let brief = |entry: &serde_json::Value| {
        let names = ["protocol", "user", "site", "port", "status"];
        names
            .map(|name| entry[name].to_string().replace('"', ""))
            .join(" ")
    };
    let mut briefs: Vec<_> = entries.iter().map(brief).collect();
    briefs.sort();
    let mut expected = [
        format!("http-proxy me a.test {site} ok"),
        format!("http-proxy me b.test {} ok", web.port()),
        "http-proxy me a.test 25 forbidden".into(),
        "socks5   0 login".into(),
        format!("socks5 me 127.0.0.1 {closed} unavailable"),
    ];
    expected.sort();
    assert_eq!(briefs, expected);
    let tunnel = entries.iter().find(|e| e["port"] == site).unwrap();
    assert_eq!(
        (&tunnel["sent"], &tunnel["received"]),
        (&3.into(), &3.into())
    );
    assert_eq!(tunnel["listener"], "p");
    assert_eq!(tunnel["client_ip"], "127.0.0.1");
    assert_eq!(tunnel["server"], format!("127.0.0.1:{site}"));
    assert!(tunnel["client_port"].as_u64().unwrap() > 1000);
    let request = entries.iter().find(|e| e["site"] == "b.test").unwrap();
    assert_eq!(request["received"], 40);
}

/// What a client sends to log in, and to ask for a name.
fn socks(login: Option<(&str, &str)>, name: &str, port: u16) -> Vec<u8> {
    let short = |text: &str| [&[text.len() as u8], text.as_bytes()].concat();
    let mut message = match login {
        None => vec![5, 1, 0],
        Some((name, password)) => [vec![5, 2, 0, 2, 1], short(name), short(password)].concat(),
    };
    message.extend([5, 1, 0, 3]);
    message.extend(short(name));
    message.extend(port.to_be_bytes());
    message
}

const REPLY: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

#[tokio::test]
async fn socks_tunnels() {
    let site = echo().await;
    let proxy = Proxy::start("socks5", USERS, |_| {}).await;
    // Everything at once, with the first data of the tunnel
    let mut message = socks(Some(("me", "secret")), "a.test", site.port());
    message.extend(b"first");
    let mut client = proxy.connect().await;
    client.write_all(&message).await.unwrap();
    assert_eq!(read(&mut client, 4).await, [5, 2, 1, 0]);
    assert_eq!(read(&mut client, 10).await, REPLY);
    assert_eq!(read(&mut client, 5).await, b"first");
    client.shutdown().await.unwrap();
    assert!(rest(&mut client).await.is_empty());
    assert_eq!(proxy.count("forward", "me"), 1);

    // Without a login, for addresses
    let proxy = Proxy::start("socks5", "allowed-net = ['127.0.0.0/8']", |_| {}).await;
    let port = site.port().to_be_bytes();
    let mapped = [[0; 10].as_slice(), &[255, 255, 127, 0, 0, 1]].concat();
    for address in [
        [&[1][..], &[127, 0, 0, 1]].concat(),
        [&[4], &mapped[..]].concat(),
    ] {
        let mut client = proxy.connect().await;
        let message = [&[5, 1, 0, 5, 1, 0], &address[..], &port, b"data"].concat();
        client.write_all(&message).await.unwrap();
        assert_eq!(read(&mut client, 2).await, [5, 0]);
        assert_eq!(read(&mut client, 10).await, REPLY);
        assert_eq!(read(&mut client, 4).await, b"data");
    }
    assert_eq!(proxy.count("forward", "no-login"), 2);
}

#[tokio::test]
async fn socks_errors() {
    let site = echo().await.port();
    let proxy = Proxy::start("socks5", USERS, |_| {}).await;
    let refused = |code: u8| [&[5, 2, 1, 0, 5, code][..], &REPLY[2..]].concat();
    let me = Some(("me", "secret"));
    let (_reserved, closed) = closed_port();
    let closed = closed.port();

    assert_eq!(proxy.send(socks(None, "a.test", site)).await, [5, 0xff]);
    let wrong = socks(Some(("me", "wrong")), "a.test", site);
    assert_eq!(proxy.send(wrong).await, [5, 2, 1, 1]);
    assert_eq!(proxy.count("error", "login"), 2);
    assert_eq!(proxy.send(socks(me, "a.test", 25)).await, refused(2));
    assert_eq!(proxy.send(socks(me, "a.test", closed)).await, refused(4));
    assert_eq!(proxy.send(socks(me, "a b", site)).await, refused(8));
    // BIND and UDP ASSOCIATE
    for command in [2, 3] {
        let mut message = socks(me, "a.test", site);
        let position = message.len() - "a.test".len() - 7;
        assert_eq!(message[position..][..3], [5, 1, 0]);
        message[position + 1] = command;
        assert_eq!(proxy.send(message).await, refused(7));
    }
    // SOCKS4, HTTP
    for message in [
        &b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00"[..],
        b"GET / HTTP/1.1\r\n\r\n",
    ] {
        assert!(proxy.send(message).await.is_empty());
    }
    proxy.has_error("invalid").await;
}

#[tokio::test]
async fn only_what_is_allowed() {
    let site = echo().await.port();
    let options = format!("{USERS}\nnames = ['.a.test']\nports = [{site}]");
    let proxy = Proxy::start("socks5", &options, |_| {}).await;
    let ask = async |proxy: &Proxy, name: &str, port| {
        let mut client = proxy.connect().await;
        let message = socks(Some(("me", "secret")), name, port);
        client.write_all(&message).await.unwrap();
        read(&mut client, 6).await[5]
    };
    assert_eq!(ask(&proxy, "a.test", site).await, 0);
    assert_eq!(ask(&proxy, "B.A.test.", site).await, 0);
    for (name, port) in [("ba.test", site), ("127.0.0.1", site), ("a.test", 443)] {
        assert_eq!(ask(&proxy, name, port).await, 2, "{name}:{port}");
    }
    proxy.has_error("forbidden").await;

    // Local networks, by address and by name
    let proxy = Proxy::start("socks5", USERS, |p| p.allow_private = false).await;
    assert_eq!(ask(&proxy, "127.0.0.1", site).await, 2);
    assert_eq!(ask(&proxy, "a.test", site).await, 4);
    let http = Proxy::start("http-proxy", USERS, |p| p.allow_private = false).await;
    for (host, status) in [("127.0.0.1", 403), ("[::1]", 403), ("a.test", 502)] {
        let request = format!(
            "GET http://{host}:{site}/ HTTP/1.1\r\nHost: a.test\r\n{LOGIN}Connection: close\r\n\r\n"
        );
        let response = http.http(&request).await;
        assert!(response.starts_with(&format!("HTTP/1.1 {status} ")));
    }

    let net = "allowed-net = ['192.0.2.0/24']";
    for protocol in ["socks5", "http-proxy"] {
        let proxy = Proxy::start(protocol, &format!("{USERS}\n{net}"), |_| {}).await;
        assert!(proxy.send(b"\x05\x01\x00").await.is_empty());
        proxy.has_error("acl").await;
    }
}

#[tokio::test]
async fn closes_idle_connections() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site = silent.local_addr().unwrap().port();
    let short = |p: &mut ProxyListener| {
        p.timeouts.hello = Duration::from_millis(200);
        p.timeouts.idle = Duration::from_millis(300);
    };
    let http = Proxy::start("http-proxy", USERS, short).await;
    let socks5 = Proxy::start("socks5", USERS, short).await;
    // Neither a request nor a login
    http.send("").await;
    socks5.send("").await;
    http.send("GET http://a.test/ HTTP/1.1\r\n").await;
    socks5.send([5, 1]).await;
    // A site that doesn't answer
    let target = format!("a.test:{site}");
    let started = Instant::now();
    http.http(&format!("GET http://{target}/ HTTP/1.1\r\n{LOGIN}\r\n"))
        .await;
    let (mut stream, _) = silent.accept().await.unwrap();
    assert!(started.elapsed() > Duration::from_millis(250));
    // The connection to it ends as well.
    assert!(!rest(&mut stream).await.is_empty());
    let request = format!("CONNECT {target} HTTP/1.1\r\n{LOGIN}\r\n");
    assert!(http.http(&request).await.starts_with("HTTP/1.1 200 "));
    socks5
        .send(socks(Some(("me", "secret")), "a.test", site))
        .await;
}

#[tokio::test]
async fn finishes_connections_on_shutdown() {
    let site = echo().await.port();
    let me = Some(("me", "secret"));
    let connect = format!("CONNECT a.test:{site} HTTP/1.1\r\n{LOGIN}\r\n");
    for (protocol, message) in [
        ("http-proxy", connect.into_bytes()),
        ("socks5", socks(me, "a.test", site)),
    ] {
        let proxy = Proxy::start(protocol, USERS, |_| {}).await;
        let mut client = proxy.connect().await;
        client.write_all(&message).await.unwrap();
        read(&mut client, 14).await;
        while proxy.count("forward", "me") == 0 {
            sleep(Duration::from_millis(5)).await;
        }
        sleep(Duration::from_millis(50)).await;
        proxy.shutdown.cancel();
        sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(proxy.address).await.is_err());
        client.write_all(b"last").await.unwrap();
        client.shutdown().await.unwrap();
        assert!(rest(&mut client).await.ends_with(b"last"), "{protocol}");
        timeout(Duration::from_secs(5), proxy.task)
            .await
            .unwrap()
            .unwrap();
    }
    // One that is open between two requests is closed at once.
    let (web, _) = web("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let proxy = Proxy::start("http-proxy", USERS, |_| {}).await;
    let mut client = proxy.connect().await;
    let request = format!("GET http://a.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n", web.port());
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"ok") {
        response.push(read(&mut client, 1).await[0]);
    }
    proxy.shutdown.cancel();
    let closed = timeout(Duration::from_secs(1), proxy.task).await;
    closed.unwrap().unwrap();
}
