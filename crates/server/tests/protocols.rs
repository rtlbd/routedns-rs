//! Every listener, asked by the clients for the same protocols.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, Service, reply};
use rdns_proxy_protocol::TENANT_TLV;
use rdns_proxy_protocol::{Tlv, encode_v2};
use rdns_upstream::{
    HttpMethod, HttpsClient, HttpsOptions, ODOH_MEDIA_TYPE, OdohClient, OdohForwarder, OdohOptions,
    QuicClient, QuicOptions, StreamClient, Tls, UdpClient, UdpOptions, dtls_settings, tls_config,
};
use reqwest::StatusCode;
use routedns_rs::admin::{AdminListener, DeviceReset};
use routedns_rs::bans::Bans;
use routedns_rs::certificate::Certificate;
use routedns_rs::connections::{ConnectionLimits, Limit};
use routedns_rs::control::Control;
use routedns_rs::device_lock::DeviceLock;
use routedns_rs::device_report::Report;
use routedns_rs::http::Http;
use routedns_rs::listener::{Limits, Listener, ListenerMetrics, Transport};
use routedns_rs::odoh::{Odoh, Target};
use routedns_rs::passes::{Mode, Passes};
use routedns_rs::reports::Reports;
use routedns_rs::sessions::Sessions;
use routedns_rs::tenants::{TenantAccess, Tenants};
use routedns_rs::tls::TlsFiles;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const TIMEOUT: Duration = Duration::from_secs(2);

/// Certificates for the server `dns.test` and for a client.
struct Files {
    directory: PathBuf,
    certificate: Arc<Certificate>,
}

impl Files {
    fn new() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        static NUMBER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("rdns-protocols-{}-{number}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).unwrap();
        let path = |name: &str| directory.join(name);
        let (chain, key) = (path("dns.test.pem"), path("dns.test.key"));
        let certificate = Certificate::new(chain, key, &Metrics::default());
        let files = Self {
            directory,
            certificate: certificate.into(),
        };

        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        std::fs::write(files.path("ca.pem"), ca.self_signed(&ca_key).unwrap().pem()).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        for name in ["dns.test", "client.test"] {
            let mut names = vec![name.to_owned(), format!("*.{name}")];
            if name == "dns.test" {
                names.push("localhost".into());
            }
            // DTLS can't use every kind.
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let leaf = CertificateParams::new(names).unwrap();
            let leaf = leaf.signed_by(&key, &issuer).unwrap();
            std::fs::write(files.path(&format!("{name}.pem")), leaf.pem()).unwrap();
            std::fs::write(files.path(&format!("{name}.key")), key.serialize_pem()).unwrap();
        }
        files
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn server(&self, client_ca: bool) -> TlsFiles {
        TlsFiles {
            certificate: self.certificate.clone(),
            client_ca: client_ca.then(|| self.path("ca.pem")),
        }
    }

    /// There are three, which differ in what they say in TLS.
    fn device(&self, number: usize) -> Arc<rustls::ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.rotate_left(number);
        let mut roots = rustls::RootCertStore::empty();
        let ca = CertificateDer::from_pem_file(self.path("ca.pem")).unwrap();
        roots.add(ca).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap();
        let config = config.with_root_certificates(roots).with_no_client_auth();
        Arc::new(config)
    }

    fn client(&self, certificate: bool) -> Arc<rustls::ClientConfig> {
        let files = (self.path("client.test.pem"), self.path("client.test.key"));
        let files = certificate.then_some((files.0.as_path(), files.1.as_path()));
        tls_config(Some(&self.path("ca.pem")), files).unwrap()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Records who asked, and acts on the first label of the name.
#[derive(Default)]
struct Probe {
    clients: Mutex<Vec<ClientInfo>>,
}

#[async_trait]
impl Resolver for Probe {
    fn id(&self) -> &str {
        "probe"
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        self.clients.lock().unwrap().push(client.clone());
        let name = query.queries[0].name().clone();
        let mut response = reply(query, ResponseCode::NoError);
        let records = match name.to_string().split('.').next().unwrap() {
            "slow" => {
                sleep(Duration::from_millis(300)).await;
                1
            }
            "drop" => return Ok(Answer::Drop),
            "long" => 200,
            _ => 1,
        };
        for _ in 0..records {
            let data = RData::A(A::new(192, 0, 2, 1));
            response.add_answer(Record::from_rdata(name.clone(), 60, data));
        }
        Ok(Answer::Policy(response))
    }
}

struct Server {
    address: SocketAddr,
    probe: Arc<Probe>,
    metrics: Metrics,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

async fn start(address: &str, transport: impl FnOnce(&Metrics) -> Transport) -> Server {
    start_with(address, transport, |_| {}).await
}

async fn start_with(
    address: &str,
    transport: impl FnOnce(&Metrics) -> Transport,
    edit: impl FnOnce(&mut Listener),
) -> Server {
    let probe = Arc::new(Probe::default());
    let metrics = Metrics::default();
    let mut listener = listener(address, probe.clone(), &metrics, transport(&metrics));
    edit(&mut listener);
    let listener = listener.bind().await.unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    Server {
        address,
        probe,
        metrics,
        task: tokio::spawn(listener.serve(shutdown.clone())),
        shutdown,
    }
}

fn listener(
    address: &str,
    resolver: Arc<dyn Resolver>,
    metrics: &Metrics,
    transport: Transport,
) -> Listener {
    Listener {
        id: "test".into(),
        address: address.parse().unwrap(),
        resolver,
        allowed_net: vec![],
        front: None,
        tenants: None,
        bans: None,
        connections: None,
        device_lock: None,
        sessions: Arc::default(),
        limits: Limits::default(),
        metrics: ListenerMetrics::new("test", metrics),
        history: None,
        transport,
    }
}

const ANY: &str = "127.0.0.1:0";

fn tcp(tls: Option<TlsFiles>, http: Option<Http>, proxy_protocol: bool) -> Transport {
    Transport::Tcp {
        proxy_protocol,
        tls,
        http,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Protocol {
    Udp,
    Dot,
    Https(HttpMethod),
    Http3(HttpMethod),
    Doq,
}

const ENCRYPTED: [Protocol; 6] = [
    Protocol::Dot,
    Protocol::Https(HttpMethod::Get),
    Protocol::Https(HttpMethod::Post),
    Protocol::Http3(HttpMethod::Get),
    Protocol::Http3(HttpMethod::Post),
    Protocol::Doq,
];

impl Protocol {
    async fn server(self, files: &Files, client_ca: bool) -> Server {
        let tls = files.server(client_ca);
        start(ANY, |metrics| self.transport(tls, metrics)).await
    }

    fn transport(self, tls: TlsFiles, metrics: &Metrics) -> Transport {
        let http = Some(Http::new("test", None, metrics));
        match self {
            Self::Udp => Transport::Udp,
            Self::Dot => tcp(Some(tls), None, false),
            Self::Https(_) => tcp(Some(tls), http, false),
            Self::Http3(_) => Transport::Quic { tls, http },
            Self::Doq => Transport::Quic { tls, http: None },
        }
    }

    fn client(self, server: SocketAddr, tls: Arc<rustls::ClientConfig>) -> Box<dyn Resolver> {
        self.client_for("dns.test", server, tls)
    }

    fn client_for(
        self,
        name: &str,
        server: SocketAddr,
        tls: Arc<rustls::ClientConfig>,
    ) -> Box<dyn Resolver> {
        let metrics = Metrics::default();
        let (host, port) = (server.ip().to_string(), server.port());
        let timeout = TIMEOUT;
        match self {
            Self::Udp => {
                let options = UdpOptions {
                    host,
                    port,
                    timeout,
                    payload: None,
                };
                Box::new(UdpClient::new("up", options, &metrics))
            }
            Self::Dot => {
                let transport = rdns_upstream::Transport::Tls(Tls {
                    server_name: ServerName::try_from(name.to_owned()).unwrap(),
                    config: tls,
                });
                let options = rdns_upstream::Options {
                    host,
                    port,
                    timeout,
                    transport,
                    proxy_protocol: false,
                };
                Box::new(StreamClient::new("up", options, &metrics))
            }
            Self::Https(method) | Self::Http3(method) => {
                let options = HttpsOptions {
                    url: format!("https://{name}:{port}/dns-query{{?dns}}"),
                    bootstrap: Some(server.ip()),
                    method,
                    timeout,
                    idle_timeout: None,
                    tls,
                    quic: matches!(self, Self::Http3(_)),
                };
                Box::new(HttpsClient::new("up", options, &metrics).unwrap())
            }
            Self::Doq => {
                let options = QuicOptions {
                    host,
                    port,
                    timeout,
                    server_name: name.into(),
                    tls,
                    early_data: true,
                };
                Box::new(QuicClient::new("up", options, &metrics).unwrap())
            }
        }
    }
}

fn query(name: &str) -> Message {
    let mut query = Message::query();
    query.metadata.id = 7;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    query.set_edns(Edns::new());
    query
}

async fn ask(client: &dyn Resolver, name: &str) -> Result<Message, ResolveError> {
    let info = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        tenant: None,
        listener: "none".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
    };
    let answer = client.resolve(&query(name), &info).await?;
    let message = answer.into_message().unwrap();
    assert_eq!(message.metadata.id, 7);
    Ok(message)
}

#[tokio::test]
async fn answers_with_every_protocol() {
    let files = Files::new();
    for protocol in ENCRYPTED.into_iter().chain([Protocol::Udp]) {
        let server = protocol.server(&files, false).await;
        let client = protocol.client(server.address, files.client(false));
        let (a, b) = tokio::join!(ask(&*client, "a."), ask(&*client, "b."));
        let a = a.unwrap_or_else(|error| panic!("{protocol:?}: {error}"));
        assert_eq!(a.answers.len(), 1, "{protocol:?}");
        b.unwrap();
        if protocol != Protocol::Udp {
            let long = ask(&*client, "long.").await.unwrap();
            assert_eq!(long.answers.len(), 200, "{protocol:?}");
            assert!(ask(&*client, "drop.").await.is_err(), "{protocol:?}");
            // Only that query failed, or a new connection was made.
            ask(&*client, "a.").await.unwrap();
            assert!(server.metrics.counter("listener.test.drop").get() >= 1);
        }
        let clients = server.probe.clients.lock().unwrap();
        assert_eq!(clients[0].source_ip, server.address.ip());
        assert_eq!(&*clients[0].listener, "test");
        // Routes can depend on both.
        let is_http = matches!(protocol, Protocol::Https(_) | Protocol::Http3(_));
        let path = is_http.then_some("/dns-query");
        assert_eq!(clients[0].http_path.as_deref(), path, "{protocol:?}");
        let name = (protocol != Protocol::Udp).then_some("dns.test");
        assert_eq!(clients[0].server_name.as_deref(), name, "{protocol:?}");
        assert!(server.metrics.counter("listener.test.query").get() >= 2);
        let method = match protocol {
            Protocol::Https(method) | Protocol::Http3(method) => method,
            Protocol::Doq => {
                assert_eq!(server.metrics.counter("listener.test.session").get(), 1);
                assert_eq!(server.metrics.counter("listener.test.stream").get(), 5);
                continue;
            }
            _ => continue,
        };
        let (get, post) = match method {
            HttpMethod::Get => (5, 0),
            HttpMethod::Post => (0, 5),
        };
        assert_eq!(server.metrics.counter("listener.test.get").get(), get);
        assert_eq!(server.metrics.counter("listener.test.post").get(), post);
    }
}

#[tokio::test]
async fn uses_a_renewed_certificate_without_a_restart() {
    for protocol in ENCRYPTED.map(Some).into_iter().chain([None]) {
        // Another authority signs the new one, so clients know them apart.
        let (files, new) = (Files::new(), Files::new());
        let server = match protocol {
            Some(protocol) => protocol.server(&files, false).await,
            None => dtls_server(&files, false, |_| {}).await,
        };
        let client = |files: &Files| match protocol {
            Some(protocol) => protocol.client(server.address, files.client(false)),
            None => dtls_client(files, &server, "dns.test", false),
        };
        let connected = client(&files);
        ask(&*connected, "a.").await.unwrap();
        assert!(ask(&*client(&new), "a.").await.is_err(), "{protocol:?}");

        for name in ["dns.test.pem", "dns.test.key"] {
            std::fs::copy(new.path(name), files.path(name)).unwrap();
        }
        files.certificate.read().unwrap();
        let answer = ask(&*client(&new), "a.").await;
        assert!(answer.is_ok(), "{protocol:?}: {answer:?}");
        assert!(ask(&*client(&files), "a.").await.is_err(), "{protocol:?}");
        // This one keeps its connection.
        let answer = ask(&*connected, "a.").await;
        assert!(answer.is_ok(), "{protocol:?}: {answer:?}");
    }
}

#[tokio::test]
async fn finishes_queries_on_shutdown() {
    let files = Files::new();
    for protocol in ENCRYPTED.into_iter().chain([Protocol::Udp]) {
        let server = protocol.server(&files, false).await;
        let client = protocol.client(server.address, files.client(false));
        ask(&*client, "a.").await.unwrap();
        let (answer, ()) = tokio::join!(ask(&*client, "slow."), async {
            sleep(Duration::from_millis(100)).await;
            server.shutdown.cancel();
        });
        assert_eq!(answer.unwrap().answers.len(), 1, "{protocol:?}");
        let stopped = timeout(Duration::from_secs(1), server.task).await;
        stopped
            .unwrap_or_else(|_| panic!("{protocol:?} still runs"))
            .unwrap();
    }
}

/// Such a socket sees IPv4 clients with an address like `::ffff:127.0.0.1`.
#[tokio::test]
async fn listens_on_every_address() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        assert!(std::env::var_os("CI").is_none(), "CI needs IPv6 for this");
        eprintln!("skipped: this machine has no IPv6");
        return;
    }
    let files = Files::new();
    let tls = || files.server(false);
    let probe = async |protocol: Protocol, transport: Transport| {
        let server = start("[::]:0", |_| transport).await;
        for ip in ["127.0.0.1", "127.0.0.2", "::1"] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            let address = SocketAddr::new(ip, server.address.port());
            let client = protocol.client(address, files.client(false));
            let answer = ask(&*client, "a.").await;
            answer.unwrap_or_else(|error| panic!("{protocol:?} {ip}: {error}"));
            let client = server.probe.clients.lock().unwrap().pop().unwrap();
            assert_eq!(
                client.source_ip.is_ipv4(),
                ip.is_ipv4(),
                "{protocol:?} {ip}"
            );
        }
    };
    probe(Protocol::Udp, Transport::Udp).await;
    probe(Protocol::Dot, tcp(Some(tls()), None, false)).await;
    let quic = Transport::Quic {
        tls: tls(),
        http: None,
    };
    probe(Protocol::Doq, quic).await;
}

#[tokio::test]
async fn can_require_client_certificates() {
    let files = Files::new();
    for protocol in ENCRYPTED {
        let server = protocol.server(&files, true).await;
        let with = protocol.client(server.address, files.client(true));
        ask(&*with, "a.").await.unwrap();
        let without = protocol.client(server.address, files.client(false));
        assert!(ask(&*without, "a.").await.is_err(), "{protocol:?}");
        assert_eq!(server.probe.clients.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn tenants_over_encrypted_connections() {
    let files = Files::new();
    let tlv = Tlv {
        kind: TENANT_TLV,
        value: b"ACME".to_vec(),
    };
    let client: SocketAddr = "192.0.2.9:4000".parse().unwrap();
    for http in [false, true] {
        let server = start(ANY, |metrics| {
            let http = http.then(|| Http::new("test", None, metrics));
            tcp(Some(files.server(false)), http, true)
        })
        .await;
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        let header = encode_v2(client, server.address, std::slice::from_ref(&tlv)).unwrap();
        stream.write_all(&header).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(files.client(false));
        let name = ServerName::try_from("dns.test").unwrap();
        let mut stream = connector.connect(name, stream).await.unwrap();
        let wire = query("a.").to_vec().unwrap();
        let mut request = if http {
            let head = "POST / HTTP/1.1\r\nHost: dns.test\r\nConnection: close\r\nContent-Length:";
            format!("{head} {}\r\n\r\n", wire.len()).into_bytes()
        } else {
            (wire.len() as u16).to_be_bytes().to_vec()
        };
        request.extend(wire);
        stream.write_all(&request).await.unwrap();
        let mut start = [0; 2];
        stream.read_exact(&mut start).await.unwrap();
        let clients = server.probe.clients.lock().unwrap();
        assert_eq!(clients[0].source_ip, client.ip());
        assert_eq!(clients[0].tenant.as_ref().unwrap().as_str(), "acme");
    }
}

#[tokio::test]
async fn rejects_bad_http_requests() {
    let trusted = Some("127.0.0.0/8".parse().unwrap());
    let server = start(ANY, |metrics| {
        tcp(None, Some(Http::new("test", trusted, metrics)), false)
    })
    .await;
    let url = format!("http://{}/any/path", server.address);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let status = async |request: reqwest::RequestBuilder| request.send().await.unwrap().status();
    for query in ["", "?other=1", "?dns=***", "?dns=AAAA"] {
        let status = status(client.get(format!("{url}{query}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    assert_eq!(
        status(client.put(&url)).await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        status(client.post(&url).body(vec![0; 65_536])).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let drop = query("drop.").to_vec().unwrap();
    assert_eq!(
        status(client.post(&url).body(drop)).await,
        StatusCode::FORBIDDEN
    );

    let request = client.post(&url).body(query("a.").to_vec().unwrap());
    let request = request.header("X-Forwarded-For", "6.6.6.6, 192.0.2.5");
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/dns-message"
    );
    // Padded, since the query had EDNS.
    assert_eq!(response.bytes().await.unwrap().len(), 468);
    let clients = server.probe.clients.lock().unwrap();
    assert_eq!(clients.last().unwrap().source_ip.to_string(), "192.0.2.5");
}

#[tokio::test]
async fn closes_idle_http_connections() {
    let probe = Arc::new(Probe::default());
    let metrics = Metrics::default();
    let limits = Limits {
        session_idle: Duration::from_millis(200),
        ..Limits::default()
    };
    let listener = Listener {
        id: "test".into(),
        address: ANY.parse().unwrap(),
        resolver: probe,
        allowed_net: vec![],
        front: None,
        tenants: None,
        bans: None,
        connections: None,
        device_lock: None,
        sessions: Arc::default(),
        limits,
        metrics: ListenerMetrics::new("test", &metrics),
        history: None,
        transport: tcp(None, Some(Http::new("test", None, &metrics)), false),
    };
    let listener = listener.bind().await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(CancellationToken::new()));
    // One that never says anything, and one that stops after the HTTP/2 preface.
    for preface in [
        &b""[..],
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
    ] {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(preface).await.unwrap();
        let started = Instant::now();
        let mut rest = Vec::new();
        let closed = timeout(Duration::from_secs(8), stream.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "still open after {:?}", started.elapsed());
        assert!(started.elapsed() >= Duration::from_millis(150));
    }
}

#[tokio::test]
async fn udp_answers_from_the_address_that_was_asked() {
    let server = start("0.0.0.0:0", |_| Transport::Udp).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let asked: SocketAddr = format!("127.0.0.2:{}", server.address.port())
        .parse()
        .unwrap();
    let mut buffer = [0; 2048];
    for (name, truncated) in [("a.", false), ("long.", true)] {
        let wire = query(name).to_vec().unwrap();
        socket.send_to(&wire, asked).await.unwrap();
        let received = timeout(TIMEOUT, socket.recv_from(&mut buffer)).await;
        let (len, from) = received.unwrap().unwrap();
        assert_eq!(from, asked);
        let message = Message::from_vec(&buffer[..len]).unwrap();
        assert_eq!(message.metadata.truncation, truncated);
    }
    // Not a query, so there is no answer, and the server goes on.
    socket.send_to(b"x", asked).await.unwrap();
    socket
        .send_to(&query("b.").to_vec().unwrap(), asked)
        .await
        .unwrap();
    let received = timeout(TIMEOUT, socket.recv_from(&mut buffer)).await;
    let (len, _) = received.unwrap().unwrap();
    let message = Message::from_vec(&buffer[..len]).unwrap();
    assert_eq!(message.queries[0].name().to_string(), "b.");
}

/// Two servers in one: `probe` for active tenants and `inactive` for others.
async fn tenant_server(files: &Files, protocol: Protocol) -> (Server, Arc<Probe>) {
    tenant_server_with(files, protocol, |_| {}).await
}

async fn tenant_server_with(
    files: &Files,
    protocol: Protocol,
    edit: impl FnOnce(&mut Listener),
) -> (Server, Arc<Probe>) {
    let sessions = Arc::<Sessions>::default();
    let (map, suspended) = (files.path("tenants.map"), files.path("suspended.map"));
    std::fs::write(&map, "acme 1\nold 0\nbad 1\n").unwrap();
    std::fs::write(&suspended, "bad 1\n").unwrap();
    let refresh = Duration::from_millis(20);
    let tenants = Arc::new(Tenants::new(
        "dns.test",
        map,
        suspended,
        refresh,
        None,
        &Metrics::default(),
        sessions.clone(),
    ));
    tenants.clone().start().await.unwrap();
    let inactive = Arc::new(Probe::default());
    let access = TenantAccess {
        tenants,
        inactive: inactive.clone(),
        passes: None,
    };
    let transport = |metrics: &Metrics| protocol.transport(files.server(false), metrics);
    let server = start_with(ANY, transport, |listener| {
        listener.tenants = Some(access);
        listener.sessions = sessions;
        edit(listener);
    })
    .await;
    (server, inactive)
}

#[tokio::test]
async fn finds_the_tenant_by_the_server_name() {
    for protocol in ENCRYPTED {
        let files = Files::new();
        let (server, inactive) = tenant_server(&files, protocol).await;
        let tls = files.client(false);
        let client = |name| protocol.client_for(name, server.address, tls.clone());
        let seen = |probe: &Probe| probe.clients.lock().unwrap().pop();

        let acme = client("ACME.dns.test");
        ask(&*acme, "a.").await.unwrap();
        let tenant = seen(&server.probe).unwrap().tenant.unwrap();
        assert_eq!(tenant.as_str(), "acme", "{protocol:?}");
        ask(&*client("old.dns.test"), "a.").await.unwrap();
        let tenant = seen(&inactive).unwrap().tenant.unwrap();
        assert_eq!(tenant.as_str(), "old", "{protocol:?}");
        for (name, reason) in [
            ("bad.dns.test", "tenant-suspended"),
            ("nobody.dns.test", "tenant-unknown"),
            ("dns.test", "tenant-missing"),
        ] {
            let started = Instant::now();
            let answer = ask(&*client(name), "a.").await;
            assert!(answer.is_err(), "{protocol:?} {name}");
            // The client is told, and doesn't have to wait.
            assert!(started.elapsed() < TIMEOUT / 2, "{protocol:?} {name}");
            let errors = server.metrics.map("listener.test.error");
            assert!(errors.get(reason) >= 1, "{protocol:?} {name}");
        }

        // What changes in the files also counts for open connections.
        std::fs::write(files.path("tenants.map"), "acme 0\n").unwrap();
        let started = Instant::now();
        while seen(&inactive).is_none() {
            assert!(started.elapsed() < Duration::from_secs(5), "{protocol:?}");
            ask(&*acme, "a.").await.unwrap();
        }
        std::fs::write(files.path("suspended.map"), "acme 1\n").unwrap();
        while ask(&*acme, "a.").await.is_ok() {
            assert!(started.elapsed() < Duration::from_secs(5), "{protocol:?}");
        }
        for probe in [&server.probe, &inactive] {
            probe.clients.lock().unwrap().clear();
        }
        assert!(ask(&*acme, "a.").await.is_err(), "{protocol:?}");
        assert!(seen(&server.probe).is_none() && seen(&inactive).is_none());
    }
}

/// A connection of one tenant can't be used for another.
#[tokio::test]
async fn http_host_has_to_be_the_server_name() {
    let files = Files::new();
    let (server, _) = tenant_server(&files, Protocol::Https(HttpMethod::Post)).await;
    let connector = tokio_rustls::TlsConnector::from(files.client(false));
    let port = server.address.port();
    for (host, expected) in [
        ("acme.dns.test".to_owned(), "200"),
        (format!("ACME.dns.test:{port}"), "200"),
        ("old.dns.test".to_owned(), "421"),
        ("a b".to_owned(), "421"),
    ] {
        let stream = TcpStream::connect(server.address).await.unwrap();
        let name = ServerName::try_from("acme.dns.test").unwrap();
        let mut stream = connector.connect(name, stream).await.unwrap();
        let wire = query("a.").to_vec().unwrap();
        let mut request = format!(
            "POST / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            wire.len()
        )
        .into_bytes();
        request.extend(wire);
        stream.write_all(&request).await.unwrap();
        let mut start = [0; 12];
        stream.read_exact(&mut start).await.unwrap();
        assert_eq!(&start[9..], expected.as_bytes(), "{host}");
    }
}

fn connection_limits(total: u32, address: u32, tenant: u32) -> Arc<ConnectionLimits> {
    let limit = |open| Limit {
        open,
        new: 1000,
        window: Duration::from_secs(60),
    };
    Arc::new(ConnectionLimits::new(total, limit(address), limit(tenant)))
}

/// Asks with new clients until `expected` of them have an open connection and
/// the next one is refused, then closes them and expects that others can
/// connect again.
async fn expect_limit(
    server: &Server,
    client: impl Fn() -> Box<dyn Resolver>,
    expected: usize,
    reason: &str,
    context: &str,
) {
    let errors = server.metrics.map("listener.test.error");
    let mut open = Vec::new();
    for _ in 0..expected {
        let client = client();
        ask(&*client, "a.").await.unwrap();
        open.push(client);
    }
    assert_eq!(errors.get(reason), 0, "{context}");
    let started = Instant::now();
    assert!(ask(&*client(), "a.").await.is_err(), "{context}");
    assert!(started.elapsed() < TIMEOUT / 2, "{context}: has to wait");
    assert!(errors.get(reason) >= 1, "{context}");
    // Those that are connected don't notice.
    for client in &open {
        ask(&**client, "b.").await.unwrap();
    }
    drop(open);
    let started = Instant::now();
    while ask(&*client(), "a.").await.is_err() {
        assert!(started.elapsed() < Duration::from_secs(5), "{context}");
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn limits_connections_with_every_protocol() {
    let files = Files::new();
    let tls = files.client(false);
    for protocol in ENCRYPTED {
        // The third one over QUIC has to prove its address.
        for (limits, reason) in [
            (connection_limits(100, 4, 100), "address-connections"),
            (connection_limits(4, 100, 100), "connections"),
        ] {
            let transport = |metrics: &Metrics| protocol.transport(files.server(false), metrics);
            let server = start_with(ANY, transport, |l| l.connections = Some(limits)).await;
            let client = || protocol.client(server.address, tls.clone());
            expect_limit(&server, client, 4, reason, &format!("{protocol:?}")).await;
        }

        let limits = connection_limits(100, 100, 2);
        let (server, _) =
            tenant_server_with(&files, protocol, |l| l.connections = Some(limits)).await;
        let client = |name| protocol.client_for(name, server.address, tls.clone());
        let old = client("old.dns.test");
        ask(&*old, "a.").await.unwrap();
        let acme = || client("acme.dns.test");
        let context = format!("{protocol:?}");
        expect_limit(&server, acme, 2, "tenant-connections", &context).await;
    }
}

/// The proxy has many clients, and limits them itself.
#[tokio::test]
async fn does_not_limit_proxies() {
    let limit = |listener: &mut Listener| listener.connections = Some(connection_limits(1, 1, 1));
    let server = start_with(ANY, |_| tcp(None, None, true), limit).await;
    let mut header = encode_v2("192.0.2.7:1".parse().unwrap(), server.address, &[]).unwrap();
    let wire = query("a.").to_vec().unwrap();
    header.extend((wire.len() as u16).to_be_bytes());
    header.extend(wire);
    let mut open = Vec::new();
    for _ in 0..3 {
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        stream.write_all(&header).await.unwrap();
        assert!(stream.read_u16().await.unwrap() > 0);
        open.push(stream);
    }
}

#[tokio::test]
async fn banned_addresses_get_no_answers() {
    let files = Files::new();
    let tls = files.client(false);
    let file = files.path("bans.json");
    let write = |address: &str| {
        let text = format!(r#"{{"version": 1, "bans": [{{"ip": "{address}"}}]}}"#);
        let new = files.path("new");
        std::fs::write(&new, text).unwrap();
        std::fs::rename(new, &file).unwrap();
    };
    for protocol in [Protocol::Udp].into_iter().chain(ENCRYPTED) {
        write("192.0.2.1");
        let bans = Arc::new(Bans::new(
            file.clone(),
            Duration::from_millis(20),
            Arc::default(),
        ));
        bans.clone().start().await.unwrap();
        let transport = |metrics: &Metrics| protocol.transport(files.server(false), metrics);
        let server = start_with(ANY, transport, |l| l.bans = Some(bans)).await;
        let client = || protocol.client(server.address, tls.clone());
        let connected = client();
        ask(&*connected, "a.").await.unwrap();

        write("127.0.0.1");
        let errors = server.metrics.map("listener.test.error");
        let started = Instant::now();
        while ask(&*connected, "a.").await.is_ok() {
            assert!(started.elapsed() < Duration::from_secs(5), "{protocol:?}");
            sleep(Duration::from_millis(5)).await;
        }
        assert!(errors.get("banned") >= 1, "{protocol:?}");
        server.probe.clients.lock().unwrap().clear();
        assert!(ask(&*client(), "a.").await.is_err(), "{protocol:?}");
        assert!(server.probe.clients.lock().unwrap().is_empty());

        write("192.0.2.1");
        let started = Instant::now();
        while ask(&*client(), "a.").await.is_err() {
            assert!(started.elapsed() < Duration::from_secs(5), "{protocol:?}");
        }
    }
}

/// The address counts that the proxy reports, not that of the proxy.
#[tokio::test]
async fn bans_clients_behind_a_proxy() {
    let files = Files::new();
    let file = files.path("bans.json");
    std::fs::write(&file, r#"{"version": 1, "bans": [{"ip": "192.0.2.7"}]}"#).unwrap();
    let bans = Arc::new(Bans::new(file, Duration::MAX, Arc::default()));
    bans.clone().start().await.unwrap();
    let server = start_with(ANY, |_| tcp(None, None, true), |l| l.bans = Some(bans)).await;
    for (address, answered) in [("192.0.2.7:1", false), ("192.0.2.8:1", true)] {
        let mut data = encode_v2(address.parse().unwrap(), server.address, &[]).unwrap();
        let wire = query("a.").to_vec().unwrap();
        data.extend((wire.len() as u16).to_be_bytes());
        data.extend(wire);
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        stream.write_all(&data).await.unwrap();
        assert_eq!(stream.read_u16().await.is_ok(), answered, "{address}");
    }
}

/// An API that notes the bodies of requests, and answers when it may.
async fn device_api() -> (String, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
    let socket = tokio::net::TcpListener::bind(ANY).await.unwrap();
    let url = format!("http://{}/bind", socket.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let result = (url, seen.clone());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = socket.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"}") {
                stream.read_buf(&mut request).await.unwrap();
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.contains("x-api-key: k\r\n"), "{request}");
            let body = request.split("\r\n\r\n").nth(1).unwrap();
            seen.lock()
                .unwrap()
                .push(serde_json::from_str(body).unwrap());
            let answer = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 16\r\n\r\n{\"allowed\":true}";
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    result
}

#[tokio::test]
async fn reports_the_devices_of_a_tenant() {
    for protocol in ENCRYPTED {
        let files = Files::new();
        let (url, seen) = device_api().await;
        let interval = Duration::from_millis(500);
        let report = Report::new(&url, "k", interval, &Metrics::default()).unwrap();
        let lock = DeviceLock::new(2, Duration::from_secs(600)).with_report(report);
        let lock = Arc::new(lock);
        lock.clone().start().await.unwrap();
        let edit = |listener: &mut Listener| listener.device_lock = Some(lock);
        let (server, _) = tenant_server_with(&files, protocol, edit).await;
        let client = |name, device| protocol.client_for(name, server.address, files.device(device));
        let started = Instant::now();
        let connected = client("ACME.dns.test", 0);
        ask(&*connected, "a.").await.unwrap();
        for device in [0, 1, 1] {
            ask(&*client("acme.dns.test", device), "a.").await.unwrap();
        }
        assert!(ask(&*client("acme.dns.test", 2), "a.").await.is_err());
        ask(&*client("old.dns.test", 2), "a.").await.unwrap();

        // The first one is reported again while it is connected.
        let devices = |code: &str| -> Vec<String> {
            let seen = seen.lock().unwrap();
            let bodies = seen.iter().filter(|body| body["code"] == code);
            bodies
                .map(|body| {
                    assert_eq!(body["ip"], "127.0.0.1");
                    body["ja3"].as_str().unwrap().to_owned()
                })
                .collect()
        };
        while devices("acme").len() < 3 {
            assert!(started.elapsed() < Duration::from_secs(10), "{protocol:?}");
            ask(&*connected, "a.").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(started.elapsed() >= interval, "{protocol:?}");
        let mut acme = devices("acme");
        acme.sort();
        acme.dedup();
        assert_eq!(acme.len(), 2, "{protocol:?}: {acme:?}");
        assert_eq!(devices("old").len(), 1, "{protocol:?}");
        for device in acme {
            assert!(device.starts_with("-,48"), "{device}");
        }
    }
}

#[tokio::test]
async fn the_admin_api_closes_connections() {
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    for protocol in ENCRYPTED {
        let files = Files::new();
        let mut control = None;
        let edit = |listener: &mut Listener| {
            let (file, sessions) = (files.path("bans.json"), listener.sessions.clone());
            let bans = Arc::new(Bans::new(file, Duration::MAX, sessions.clone()));
            let lock = Arc::new(DeviceLock::new(2, Duration::from_secs(600)));
            listener.bans = Some(bans.clone());
            listener.device_lock = Some(lock.clone());
            control = Some(Control {
                key: Some(KEY.into()),
                read_key: None,
                panel: None,
                reports: Reports::default(),
                tenants: listener.tenants.as_ref().map(|t| t.tenants.clone()),
                bans: Some(bans),
                lists: None,
                bd: None,
                device_lock: Some(lock),
                passes: listener.tenants.as_mut().map(|access| {
                    let (mode, hour) = (Mode::Log, Duration::from_secs(3600));
                    let passes = Passes::new(access.tenants.clone(), mode, hour, None);
                    access.passes.insert(Arc::new(passes)).clone()
                }),
                site_routes: None,
                links: None,
                incoming: Arc::default(),
                serves_tenants: true,
                alerts: None,
                sessions,
                metrics: Arc::default(),
                started: jiff::Timestamp::now(),
                denied: Metrics::default().counter("denied"),
            });
        };
        let (server, _) = tenant_server_with(&files, protocol, edit).await;
        let admin = AdminListener {
            id: "admin".into(),
            address: ANY.parse().unwrap(),
            allowed_net: vec![],
            tls: None,
            metrics: Arc::default(),
            reset: None,
            control,
        };
        let admin = admin.bind().await.unwrap();
        let url = format!("http://{}/api/v1/", admin.local_addr().unwrap());
        tokio::spawn(admin.serve(CancellationToken::new()));
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let call = async |method: &str, path: &str| {
            let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
            let request = http.request(method, format!("{url}{path}"));
            let response = request.header("X-API-Key", KEY).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = response.text().await.unwrap();
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        };
        let connections = async |code: &str| {
            let tenant = call("GET", &format!("tenants/{code}")).await;
            tenant["connections"].as_array().unwrap().len()
        };
        let client = |name| protocol.client_for(name, server.address, files.device(0));
        let connect = async || {
            let (acme, old) = (client("acme.dns.test"), client("old.dns.test"));
            ask(&*acme, "a.").await.unwrap();
            ask(&*old, "a.").await.unwrap();
            let open = (connections("acme").await, connections("old").await);
            assert!(open.0 >= 1 && open.1 >= 1, "{protocol:?} {open:?}");
            (acme, old)
        };
        // What is wrong, and where the customer was seen and turned away last.
        let diagnose = async |code: &str| {
            let answer = call("GET", &format!("tenants/{code}/diagnose")).await;
            let problems = answer["problems"].as_array().unwrap().iter();
            let problems: Vec<_> = problems.map(|p| p["id"].as_str().unwrap()).collect();
            let (seen, refused) = (&answer["last_seen"], &answer["last_refused"]);
            json!([problems, seen["ip"], refused["reason"]])
        };
        // Without another query.
        let is_closed = async |code| {
            let closed = async {
                while connections(code).await > 0 {
                    sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(TIMEOUT, closed).await.is_ok()
        };

        assert_eq!(call("GET", "passes").await["passes"], json!([]));
        assert!(ask(&*client("nobody.dns.test"), "a.").await.is_err());
        assert_eq!(diagnose("nobody").await, json!([["unknown"], null, null]));
        assert_eq!(diagnose("acme").await[0], json!(["not-seen", "no-pass"]));
        let (acme, _old) = connect().await;
        assert_eq!(diagnose("ACME").await, json!([[], "127.0.0.1", null]));
        let old = diagnose("old").await;
        assert_eq!(old, json!([["expired"], "127.0.0.1", null]));
        // They have one before the first answer.
        let list = call("GET", "passes").await["passes"].clone();
        let list = list.as_array().unwrap().iter();
        let list: Vec<_> = list
            .map(|p| json!([p["ip"], p["tenant"], p["verdict"], p["connected"]]))
            .collect();
        let expected = [
            json!(["127.0.0.1", "acme", "ok", true]),
            json!(["127.0.0.1", "old", "inactive", true]),
        ];
        assert_eq!(list, expected, "{protocol:?}");
        call("POST", "tenants/ACME/suspend").await;
        assert!(is_closed("acme").await, "{protocol:?}");
        assert!(connections("old").await >= 1, "{protocol:?}");
        assert!(ask(&*acme, "a.").await.is_err(), "{protocol:?}");
        let suspended = json!([["suspended"], "127.0.0.1", "tenant-suspended"]);
        assert_eq!(diagnose("acme").await, suspended, "{protocol:?}");
        call("POST", "tenants/acme/unsuspend").await;

        let (_acme, _old) = connect().await;
        let device = call("GET", "tenants/acme").await["devices"][0]["id"].clone();
        let path = format!("tenants/acme/devices/{}", device.as_str().unwrap());
        call("DELETE", &path).await;
        assert!(is_closed("acme").await, "{protocol:?}");
        assert!(connections("old").await >= 1, "{protocol:?}");

        let (acme, _old) = connect().await;
        call("PUT", "bans/127.0.0.1").await;
        assert!(is_closed("acme").await, "{protocol:?}");
        assert!(is_closed("old").await, "{protocol:?}");
        assert!(ask(&*acme, "a.").await.is_err(), "{protocol:?}");
        assert_eq!(diagnose("acme").await[0], json!(["banned"]));
        call("DELETE", "bans/127.0.0.1").await;
        connect().await;

        call("DELETE", "tenants/acme/devices").await;
        for device in 0..3 {
            let client = protocol.client_for("acme.dns.test", server.address, files.device(device));
            assert_eq!(ask(&*client, "a.").await.is_err(), device == 2);
        }
        let devices = json!([["devices"], "127.0.0.1", "device-lock"]);
        assert_eq!(diagnose("acme").await, devices, "{protocol:?}");
    }
}

#[tokio::test]
async fn limits_the_devices_of_a_tenant() {
    for protocol in ENCRYPTED {
        let files = Files::new();
        let lock = Arc::new(DeviceLock::new(2, Duration::from_secs(600)));
        let admin = AdminListener {
            id: "admin".into(),
            address: ANY.parse().unwrap(),
            allowed_net: vec![],
            tls: None,
            metrics: Arc::default(),
            reset: Some(DeviceReset {
                lock: lock.clone(),
                token: "secret".into(),
            }),
            control: None,
        };
        let admin = admin.bind().await.unwrap();
        let url = format!(
            "http://{}/internal/v1/tenant/ACME/device-lock/reset",
            admin.local_addr().unwrap()
        );
        tokio::spawn(admin.serve(CancellationToken::new()));
        let edit = |listener: &mut Listener| listener.device_lock = Some(lock);
        let (server, _) = tenant_server_with(&files, protocol, edit).await;
        let client = |name, device| protocol.client_for(name, server.address, files.device(device));
        let acme = |device| client("acme.dns.test", device);
        let refused = async |device| {
            let started = Instant::now();
            let answer = ask(&*acme(device), "a.").await;
            // The client is told, and doesn't have to wait.
            assert!(started.elapsed() < TIMEOUT / 2, "{protocol:?}");
            answer.is_err()
        };

        let first = acme(0);
        ask(&*first, "a.").await.unwrap();
        ask(&*acme(1), "a.").await.unwrap();
        assert!(refused(2).await, "{protocol:?}");
        let errors = server.metrics.map("listener.test.error");
        assert!(errors.get("device-lock") >= 1, "{protocol:?}");
        // Known devices can connect again, also after they were gone.
        for device in [0, 1, 1] {
            ask(&*acme(device), "a.").await.unwrap();
        }
        ask(&*client("old.dns.test", 2), "a.").await.unwrap();

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        for (token, method, expected) in [
            ("", reqwest::Method::POST, StatusCode::FORBIDDEN),
            ("secreT", reqwest::Method::POST, StatusCode::FORBIDDEN),
            (
                "secret",
                reqwest::Method::GET,
                StatusCode::METHOD_NOT_ALLOWED,
            ),
        ] {
            let request = http.request(method, &url).header("X-Internal-Token", token);
            let status = request.send().await.unwrap().status();
            assert_eq!(status, expected);
        }
        assert!(refused(2).await, "{protocol:?}");
        let request = http.post(&url).header("X-Internal-Token", "secret");
        let body = request.send().await.unwrap().text().await.unwrap();
        let expected = serde_json::json!({
            "status": "ok", "tenant": "acme", "slots_cleared": 2, "ips": ["127.0.0.1"],
        });
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            expected
        );
        ask(&*acme(2), "a.").await.unwrap();
        ask(&*acme(1), "a.").await.unwrap();
        // Its connection was closed, and now others have the places.
        assert!(ask(&*first, "a.").await.is_err(), "{protocol:?}");
    }
}

/// Anyone can send packets with the address of someone else, and the name of a
/// tenant. They don't see the answers.
#[tokio::test]
async fn forged_packets_do_not_count_for_a_tenant() {
    for protocol in [Protocol::Doq, Protocol::Http3(HttpMethod::Post)] {
        let files = Files::new();
        let (server, _) = tenant_server_with(&files, protocol, |listener| {
            listener.connections = Some(connection_limits(100, 100, 1));
            listener.device_lock = Some(Arc::new(DeviceLock::new(1, Duration::from_secs(600))));
        })
        .await;
        let mut forged = Vec::new();
        for _ in 0..3 {
            // The client talks to this socket, which only passes on its side.
            let blackhole = UdpSocket::bind(ANY).await.unwrap();
            let mut tls = Arc::unwrap_or_clone(files.device(1));
            let alpn: &[u8] = if protocol == Protocol::Doq {
                b"doq"
            } else {
                b"h3"
            };
            tls.alpn_protocols = vec![alpn.to_vec()];
            let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
            let endpoint = quinn::Endpoint::client(ANY.parse().unwrap()).unwrap();
            let config = quinn::ClientConfig::new(Arc::new(tls));
            let address = blackhole.local_addr().unwrap();
            let connecting = endpoint.connect_with(config, address, "acme.dns.test");
            let sender = UdpSocket::bind(ANY).await.unwrap();
            let mut buffer = [0; 2048];
            while let Ok(received) =
                timeout(Duration::from_millis(100), blackhole.recv_from(&mut buffer)).await
            {
                let (len, _) = received.unwrap();
                sender
                    .send_to(&buffer[..len], server.address)
                    .await
                    .unwrap();
            }
            // The server did accept it.
            let (len, _) = timeout(TIMEOUT, sender.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert!(len > 0);
            forged.push((endpoint, connecting, sender));
        }
        let client = protocol.client_for("acme.dns.test", server.address, files.device(0));
        ask(&*client, "a.").await.unwrap();
        let errors = server.metrics.map("listener.test.error");
        assert_eq!(errors.get("tenant-connections"), 0, "{protocol:?}");
        assert_eq!(errors.get("device-lock"), 0, "{protocol:?}");
    }
}

fn odoh(files: &Files, metrics: &Metrics, odoh: Odoh) -> Transport {
    let http = Http::oblivious("test", odoh, metrics);
    tcp(Some(files.server(false)), Some(http), false)
}

async fn odoh_target(files: &Files, address: &str, seed: u8, allow_doh: bool) -> Server {
    let target = Target::new(&[seed; 32], allow_doh).unwrap();
    let parts = Odoh {
        target: Some(target),
        proxy: None,
    };
    start(address, |metrics| odoh(files, metrics, parts)).await
}

async fn odoh_proxy(files: &Files, target: &str, edit: impl FnOnce(&mut Listener)) -> Server {
    let proxy = OdohForwarder::new(vec![target.into()], &files.client(false)).unwrap();
    let parts = Odoh {
        target: None,
        proxy: Some(proxy),
    };
    start_with(ANY, |metrics| odoh(files, metrics, parts), edit).await
}

fn odoh_client(
    files: &Files,
    proxy: Option<&Server>,
    target: SocketAddr,
    config: Option<Vec<u8>>,
) -> OdohClient {
    let target = format!("https://localhost:{}/dns-query", target.port());
    let url = match proxy {
        Some(proxy) => format!("https://localhost:{}/proxy", proxy.address.port()),
        None => target.clone(),
    };
    let http = HttpsOptions {
        url,
        bootstrap: Some("127.0.0.1".parse().unwrap()),
        method: HttpMethod::Post,
        timeout: TIMEOUT,
        idle_timeout: None,
        tls: files.client(true),
        quic: false,
    };
    let options = OdohOptions {
        target,
        target_config: config,
        target_tls: files.client(false),
        proxied: proxy.is_some(),
        http,
    };
    OdohClient::new("up", options, &Metrics::default()).unwrap()
}

#[tokio::test]
async fn odoh_works_with_and_without_a_proxy() {
    let files = Files::new();
    let target = odoh_target(&files, ANY, 1, false).await;
    let host = format!("localhost:{}", target.address.port());
    let proxy = odoh_proxy(&files, &host, |_| ()).await;
    for proxy in [None, Some(&proxy)] {
        let client = odoh_client(&files, proxy, target.address, None);
        let (a, b) = tokio::join!(ask(&client, "a."), ask(&client, "b."));
        assert_eq!(a.unwrap().answers.len(), 1);
        b.unwrap();
        assert_eq!(ask(&client, "long.").await.unwrap().answers.len(), 200);
        let error = ask(&client, "drop.").await.unwrap_err().to_string();
        assert!(error.contains("403"), "{error}");
        let clients = std::mem::take(&mut *target.probe.clients.lock().unwrap());
        assert_eq!(clients.len(), 4);
        assert_eq!(clients[0].server_name.as_deref(), Some("localhost"));
    }
    // It only forwards, and the key comes from the target itself.
    assert!(proxy.probe.clients.lock().unwrap().is_empty());
    assert_eq!(proxy.metrics.counter("listener.test.query").get(), 4);
    let errors = proxy.metrics.map("listener.test.error");
    assert_eq!(errors.get("target403"), 1);
}

#[tokio::test]
async fn odoh_client_notices_a_new_key() {
    let files = Files::new();
    let target = odoh_target(&files, ANY, 1, false).await;
    let address = target.address;
    let client = odoh_client(&files, None, address, None);
    ask(&client, "a.").await.unwrap();
    let url = format!("https://localhost:{}", address.port());
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(rustls::ClientConfig::clone(&files.client(false)))
        .no_proxy()
        .build()
        .unwrap();
    let config = http.get(format!("{url}/.well-known/odohconfigs"));
    let old = config.send().await.unwrap().bytes().await.unwrap();
    assert_eq!(old.len(), 46);
    let fixed = odoh_client(&files, None, address, Some(old.into()));
    ask(&fixed, "a.").await.unwrap();

    target.shutdown.cancel();
    target.task.await.unwrap();
    let _target = odoh_target(&files, &address.to_string(), 2, false).await;
    ask(&client, "a.").await.unwrap();
    let error = ask(&fixed, "a.").await.unwrap_err().to_string();
    assert!(error.contains("401"), "{error}");
}

#[tokio::test]
async fn odoh_rejects_other_requests() {
    let files = Files::new();
    let strict = odoh_target(&files, ANY, 1, false).await;
    let open = odoh_target(&files, ANY, 1, true).await;
    let host = format!("localhost:{}", strict.address.port());
    let proxy = odoh_proxy(&files, &host, |_| ()).await;
    let private = |listener: &mut Listener| {
        listener.allowed_net = vec!["192.0.2.0/24".parse().unwrap()];
    };
    let private = odoh_proxy(&files, &host, private).await;
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(rustls::ClientConfig::clone(&files.client(false)))
        .no_proxy()
        .build()
        .unwrap();
    let send = async |server: &Server, path: &str, media_type: &str, body: Vec<u8>| {
        let url = format!("https://localhost:{}{path}", server.address.port());
        let request = http.post(url).header("content-type", media_type);
        request.body(body).send().await.unwrap().status().as_u16()
    };
    let doh = "application/dns-message";
    let wire = query("a.").to_vec().unwrap();
    for (server, path, media_type, body, expected) in [
        (&strict, "/dns-query", doh, wire.clone(), 405),
        (&open, "/dns-query", doh, wire.clone(), 200),
        (&open, "/dns-query", ODOH_MEDIA_TYPE, wire.clone(), 400),
        (&strict, "/dns-query", ODOH_MEDIA_TYPE, vec![], 400),
        (&strict, "/dns-query", ODOH_MEDIA_TYPE, vec![1; 4097], 413),
        // Well-formed, but for an unknown key
        (
            &strict,
            "/dns-query",
            ODOH_MEDIA_TYPE,
            vec![1, 0, 1, 7, 0, 1, 7],
            401,
        ),
        (&strict, "/dns-query", "text/plain", wire.clone(), 415),
        (&strict, "/proxy", ODOH_MEDIA_TYPE, wire.clone(), 404),
        (&strict, "/", doh, wire.clone(), 404),
        (&proxy, "/dns-query", ODOH_MEDIA_TYPE, wire.clone(), 404),
        (&proxy, "/proxy", ODOH_MEDIA_TYPE, wire.clone(), 400),
    ] {
        let status = send(server, path, media_type, body).await;
        assert_eq!(status, expected, "{path} {media_type}");
    }
    let get = |server: &Server, path: &str| {
        let port = server.address.port();
        http.get(format!("https://localhost:{port}{path}")).send()
    };
    assert_eq!(get(&strict, "/dns-query").await.unwrap().status(), 405);
    assert_eq!(get(&proxy, "/proxy").await.unwrap().status(), 405);
    let dns = URL_SAFE_NO_PAD.encode(&wire);
    let response = get(&open, &format!("/dns-query?dns={dns}")).await.unwrap();
    assert_eq!(response.status(), 200);

    let ok = format!("targethost={host}&targetpath=/dns-query");
    for (server, query, media_type, expected) in [
        // The target doesn't understand it.
        (&proxy, ok.clone(), ODOH_MEDIA_TYPE, 400),
        (&proxy, ok.clone(), doh, 400),
        (&private, ok.clone(), ODOH_MEDIA_TYPE, 403),
        (
            &proxy,
            ok.replace("/dns-query", "/other"),
            ODOH_MEDIA_TYPE,
            404,
        ),
        (
            &proxy,
            ok.replace("/dns-query", "/a/../b"),
            ODOH_MEDIA_TYPE,
            400,
        ),
        (
            &proxy,
            ok.replace("localhost", "127.0.0.1"),
            ODOH_MEDIA_TYPE,
            400,
        ),
        (&proxy, "targetpath=/".into(), ODOH_MEDIA_TYPE, 400),
    ] {
        let path = format!("/proxy?{query}");
        let status = send(server, &path, media_type, wire.clone()).await;
        assert_eq!(status, expected, "{query}");
    }
    let errors = proxy.metrics.map("listener.test.error");
    assert_eq!(errors.get("target404"), 1);
    assert_eq!(errors.get("target"), 1);
}

// DTLS isn't one of the protocols above, since it doesn't use rustls. It has
// no server name either.

async fn dtls_server(files: &Files, client_ca: bool, edit: impl FnOnce(&mut Listener)) -> Server {
    let transport = |_: &Metrics| Transport::Dtls(files.server(client_ca));
    start_with(ANY, transport, edit).await
}

fn dtls_client(files: &Files, server: &Server, name: &str, identity: bool) -> Box<dyn Resolver> {
    let identity = identity.then(|| (files.path("client.test.pem"), files.path("client.test.key")));
    let identity = identity.as_ref().map(|(a, b)| (a.as_path(), b.as_path()));
    let settings = dtls_settings(name.into(), Some(&files.path("ca.pem")), identity).unwrap();
    let options = rdns_upstream::Options {
        host: server.address.ip().to_string(),
        port: server.address.port(),
        timeout: TIMEOUT,
        transport: rdns_upstream::Transport::Dtls {
            settings,
            payload: rdns_upstream::MAX_MESSAGE,
        },
        proxy_protocol: false,
    };
    Box::new(StreamClient::new("up", options, &Metrics::default()))
}

#[tokio::test]
async fn dtls_answers() {
    let files = Files::new();
    let server = dtls_server(&files, false, |_| {}).await;
    let client = dtls_client(&files, &server, "dns.test", false);
    // Something else that arrives doesn't matter.
    let other = UdpSocket::bind(ANY).await.unwrap();
    for packet in [&b""[..], b"\x16", &[22; 60], &[0; 9000]] {
        other.send_to(packet, server.address).await.unwrap();
    }
    let (a, b) = tokio::join!(ask(&*client, "a."), ask(&*client, "b."));
    assert_eq!((a.unwrap().answers.len(), b.unwrap().answers.len()), (1, 1));
    let long = ask(&*client, "long.").await.unwrap();
    assert_eq!(long.answers.len(), 200);
    let started = Instant::now();
    assert!(ask(&*client, "drop.").await.is_err());
    assert!(started.elapsed() < TIMEOUT / 2, "has to wait");
    ask(&*client, "a.").await.unwrap();
    {
        let clients = server.probe.clients.lock().unwrap();
        assert_eq!(clients[0].source_ip, server.address.ip());
        assert_eq!(clients[0].server_name, None);
    }
    let wrong = dtls_client(&files, &server, "other.test", false);
    assert!(ask(&*wrong, "a.").await.is_err());

    let (answer, ()) = tokio::join!(ask(&*client, "slow."), async {
        sleep(Duration::from_millis(100)).await;
        server.shutdown.cancel();
    });
    assert_eq!(answer.unwrap().answers.len(), 1);
    let stopped = timeout(Duration::from_secs(1), server.task).await;
    stopped.expect("still runs").unwrap();
}

#[tokio::test]
async fn dtls_can_require_client_certificates() {
    let files = Files::new();
    let server = dtls_server(&files, true, |_| {}).await;
    let with = dtls_client(&files, &server, "dns.test", true);
    ask(&*with, "a.").await.unwrap();
    let without = dtls_client(&files, &server, "dns.test", false);
    assert!(ask(&*without, "a.").await.is_err());
    // One that another authority has signed
    let others = Files::new();
    std::fs::copy(files.path("ca.pem"), others.path("ca.pem")).unwrap();
    let stranger = dtls_client(&others, &server, "dns.test", true);
    assert!(ask(&*stranger, "a.").await.is_err());
    assert_eq!(server.probe.clients.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn dtls_has_limits_and_bans() {
    let files = Files::new();
    for (limits, reason) in [
        (connection_limits(100, 4, 100), "address-connections"),
        (connection_limits(4, 100, 100), "connections"),
    ] {
        let server = dtls_server(&files, false, |l| l.connections = Some(limits)).await;
        let client = || dtls_client(&files, &server, "dns.test", false);
        expect_limit(&server, client, 4, reason, "DTLS").await;
    }
    let net = vec!["192.0.2.0/24".parse().unwrap()];
    let server = dtls_server(&files, false, |l| l.allowed_net = net).await;
    let client = dtls_client(&files, &server, "dns.test", false);
    assert!(ask(&*client, "a.").await.is_err());
    assert_eq!(server.metrics.counter("listener.test.drop").get(), 1);

    let file = files.path("bans.json");
    std::fs::write(&file, r#"{"version": 1, "bans": []}"#).unwrap();
    let bans = Arc::new(Bans::new(
        file.clone(),
        Duration::from_millis(20),
        Arc::default(),
    ));
    bans.clone().start().await.unwrap();
    let server = dtls_server(&files, false, |l| l.bans = Some(bans)).await;
    let connected = dtls_client(&files, &server, "dns.test", false);
    ask(&*connected, "a.").await.unwrap();
    std::fs::write(&file, r#"{"version": 1, "bans": [{"ip": "127.0.0.1"}]}"#).unwrap();
    let started = Instant::now();
    while ask(&*connected, "a.").await.is_ok() {
        assert!(started.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(5)).await;
    }
    server.probe.clients.lock().unwrap().clear();
    let client = dtls_client(&files, &server, "dns.test", false);
    assert!(ask(&*client, "a.").await.is_err());
    assert!(server.probe.clients.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dtls_says_which_keys_it_can_use() {
    use rcgen::{CertificateParams, KeyPair};
    for (algorithm, works) in [
        (&rcgen::PKCS_ECDSA_P256_SHA256, true),
        (&rcgen::PKCS_ED25519, true),
        (&rcgen::PKCS_ECDSA_P384_SHA384, false),
        (&rcgen::PKCS_RSA_SHA256, false),
    ] {
        let files = Files::new();
        let key = KeyPair::generate_for(algorithm).unwrap();
        let certificate = CertificateParams::new(vec!["dns.test".into()]).unwrap();
        let certificate = certificate.self_signed(&key).unwrap().pem();
        std::fs::write(files.path("dns.test.pem"), &certificate).unwrap();
        std::fs::write(files.path("ca.pem"), &certificate).unwrap();
        std::fs::write(files.path("dns.test.key"), key.serialize_pem()).unwrap();
        let transport = Transport::Dtls(files.server(false));
        let (probe, metrics) = (Arc::new(Probe::default()), Metrics::default());
        match listener(ANY, probe, &metrics, transport).bind().await {
            Ok(_) => assert!(works, "{algorithm:?}"),
            Err(error) => {
                assert!(
                    !works && format!("{error:#}").contains("RSA doesn't work"),
                    "{error:#}"
                );
            }
        }
    }
}
