use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use hickory_proto::op::{Edns, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{Name, RecordType};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::net::UdpSocket;

use super::*;

struct Certificate {
    key: rcgen::CertifiedKey<rcgen::KeyPair>,
}

impl Certificate {
    fn new() -> Self {
        let key = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        Self { key }
    }

    fn server(&self) -> quinn::ServerConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.key.cert.der().clone()],
                PrivateKeyDer::try_from(self.key.signing_key.serialize_der()).unwrap(),
            )
            .unwrap();
        config.alpn_protocols = vec![b"doq".to_vec()];
        config.max_early_data_size = u32::MAX;
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(config).unwrap()))
    }

    fn client(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.key.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }
}

#[derive(Default)]
struct Counts {
    connections: AtomicUsize,
    queries: AtomicUsize,
    /// Queries that came before the end of the handshake.
    early: AtomicUsize,
}

/// Answers with the query itself, except for special names.
async fn answer(
    connection: &Connection,
    (mut send, mut receive): (quinn::SendStream, quinn::RecvStream),
    counts: &Counts,
) {
    let early = receive.is_0rtt();
    // The client must finish the stream after its query.
    let Ok(frame) = receive.read_to_end(70_000).await else {
        return;
    };
    counts.queries.fetch_add(1, Ordering::SeqCst);
    counts.early.fetch_add(early.into(), Ordering::SeqCst);
    assert_eq!(usize::from(u16::from_be_bytes([frame[0], frame[1]])), 128);
    let mut message = Message::from_vec(&frame[2..]).unwrap();
    assert_eq!(message.metadata.id, 0);
    message.metadata.message_type = MessageType::Response;
    let edns = message.edns.as_mut().unwrap();
    assert!(edns.option(EdnsCode::Keepalive).is_none());
    match message.queries[0].name().to_string().as_str() {
        "silent." => {
            connection.closed().await;
            return;
        }
        "reset." => {
            send.reset(1u8.into()).unwrap();
            return;
        }
        "close." => return connection.close(0u8.into(), b""),
        "keepalive." => {
            let option = EdnsOption::Unknown(EdnsCode::Keepalive.into(), vec![0, 1]);
            edns.options_mut().insert(option);
        }
        _ => {}
    }
    let wire = message.to_vec().unwrap();
    send.write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .unwrap();
    send.write_all(&wire).await.unwrap();
    send.finish().unwrap();
    let _ = send.stopped().await;
}

async fn serve(endpoint: Endpoint, counts: Arc<Counts>) {
    while let Some(incoming) = endpoint.accept().await {
        let counts = counts.clone();
        tokio::spawn(async move {
            let Ok((connection, _)) = incoming.accept().unwrap().into_0rtt() else {
                panic!("servers can always do this");
            };
            counts.connections.fetch_add(1, Ordering::SeqCst);
            while let Ok(streams) = connection.accept_bi().await {
                let (connection, counts) = (connection.clone(), counts.clone());
                tokio::spawn(async move { answer(&connection, streams, &counts).await });
            }
        });
    }
}

struct Setup {
    certificate: Certificate,
    address: SocketAddr,
    endpoint: Endpoint,
    counts: Arc<Counts>,
    metrics: Metrics,
}

impl Setup {
    fn new() -> Self {
        Self::with_streams(100)
    }

    /// The server allows this many queries at the same time.
    fn with_streams(count: u32) -> Self {
        let certificate = Certificate::new();
        let any = "127.0.0.1:0".parse().unwrap();
        let mut config = certificate.server();
        let transport = Arc::get_mut(&mut config.transport).unwrap();
        transport.max_concurrent_bidi_streams(count.into());
        let endpoint = Endpoint::server(config, any).unwrap();
        let counts = Arc::new(Counts::default());
        tokio::spawn(serve(endpoint.clone(), counts.clone()));
        Self {
            certificate,
            address: endpoint.local_addr().unwrap(),
            endpoint,
            counts,
            metrics: Metrics::default(),
        }
    }

    fn client(&self, server_name: &str, early_data: bool) -> QuicClient {
        let options = QuicOptions {
            host: self.address.ip().to_string(),
            port: self.address.port(),
            timeout: Duration::from_millis(500),
            server_name: server_name.into(),
            tls: self.certificate.client(),
            early_data,
        };
        QuicClient::new("up", options, &self.metrics).unwrap()
    }

    fn connections(&self) -> usize {
        self.counts.connections.load(Ordering::SeqCst)
    }

    fn errors(&self, name: &str) -> i64 {
        self.metrics.map("client.up.error").get(name)
    }
}

async fn ask(client: &QuicClient, name: &str) -> Result<Message, ResolveError> {
    let mut query = Message::query();
    query.metadata.id = 7;
    query.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    let option = EdnsOption::Unknown(EdnsCode::Keepalive.into(), vec![]);
    edns.options_mut().insert(option);
    query.set_edns(edns);
    let info = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        tenant: None,
        listener: "test".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
    };
    let message = client.resolve(&query, &info).await?.into_message().unwrap();
    assert_eq!(message.metadata.id, 7);
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    Ok(message)
}

#[tokio::test]
async fn shares_a_connection() {
    let setup = Setup::new();
    let client = setup.client("dns.test", false);
    // A query without an answer doesn't hold up the others.
    let (silent, a, b) = tokio::join!(
        ask(&client, "silent."),
        ask(&client, "a."),
        ask(&client, "b."),
    );
    assert!(silent.is_err());
    a.unwrap();
    b.unwrap();
    ask(&client, "a.").await.unwrap();
    assert_eq!(setup.connections(), 1);
    assert_eq!(setup.metrics.counter("client.up.query").get(), 4);
    assert_eq!(setup.errors("querytimeout"), 1);
}

#[tokio::test]
async fn opens_a_connection_if_no_stream_is_free() {
    let setup = Setup::with_streams(1);
    let client = setup.client("dns.test", false);
    let (silent, a) = tokio::join!(ask(&client, "silent."), ask(&client, "a."));
    assert!(silent.is_err());
    a.unwrap();
    ask(&client, "b.").await.unwrap();
    assert_eq!(setup.connections(), 2);
}

/// Some servers never see the end of a stream if it comes after the query, and
/// allow fewer and fewer queries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sends_the_end_of_a_stream_with_the_query() {
    let certificate = Certificate::new();
    let any = "127.0.0.1:0".parse().unwrap();
    let endpoint = Endpoint::server(certificate.server(), any).unwrap();
    let address = endpoint.local_addr().unwrap();
    let late = Arc::new(AtomicUsize::new(0));
    let count = late.clone();
    tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        while let Ok((mut send, mut receive)) = connection.accept_bi().await {
            let count = count.clone();
            tokio::spawn(async move {
                let mut frame = [0; 2 + 128];
                receive.read_exact(&mut frame).await.unwrap();
                let mut rest = [0; 1];
                let mut end = pin!(receive.read(&mut rest));
                let end = poll_fn(|context| Poll::Ready(end.as_mut().poll(context))).await;
                count.fetch_add(end.is_pending().into(), Ordering::SeqCst);
                frame[4] |= 0x80; // a response
                send.write_all(&frame).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            });
        }
    });
    let options = QuicOptions {
        host: address.ip().to_string(),
        port: address.port(),
        timeout: Duration::from_secs(10),
        server_name: "dns.test".into(),
        tls: certificate.client(),
        early_data: false,
    };
    let client = Arc::new(QuicClient::new("up", options, &Metrics::default()).unwrap());
    let clients = (0..8).map(|_| {
        let client = client.clone();
        tokio::spawn(async move {
            for _ in 0..1000 {
                ask(&client, "a.").await.unwrap();
            }
        })
    });
    for client in clients.collect::<Vec<_>>() {
        client.await.unwrap();
    }
    assert_eq!(late.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn verifies_the_server() {
    let setup = Setup::new();
    let error = ask(&setup.client("other.test", false), "a.").await;
    assert!(error.unwrap_err().0.contains("can't connect"));
    assert_eq!(setup.errors("getstream"), 1);
}

#[tokio::test]
async fn reports_failures() {
    let setup = Setup::new();
    let client = setup.client("dns.test", false);
    assert!(ask(&client, "reset.").await.is_err());
    assert_eq!(setup.errors("read"), 1);
    ask(&client, "a.").await.unwrap();
    assert_eq!(setup.connections(), 1);
    assert!(ask(&client, "keepalive.").await.is_err());
    assert_eq!(setup.errors("keepalive"), 1);
    ask(&client, "a.").await.unwrap();
    assert_eq!(setup.connections(), 2);
    // Tried on the open connection and on a new one.
    assert!(ask(&client, "close.").await.is_err());
    assert_eq!(setup.connections(), 3);
    assert_eq!(setup.errors("server_term"), 1);
}

#[tokio::test]
async fn sends_early_data_to_a_known_server() {
    let setup = Setup::new();
    for (early_data, expected) in [(false, 0), (true, 1)] {
        let client = setup.client("dns.test", early_data);
        ask(&client, "a.").await.unwrap();
        // The session comes after the handshake.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let open = client.current.lock().await.take().unwrap();
        open.connection.close(NO_ERROR.into(), b"");
        ask(&client, "a.").await.unwrap();
        assert_eq!(setup.counts.early.load(Ordering::SeqCst), expected);
    }
}

#[tokio::test]
async fn retries_when_early_data_is_refused() {
    let setup = Setup::new();
    let client = setup.client("dns.test", true);
    ask(&client, "a.").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let open = client.current.lock().await.take().unwrap();
    open.connection.close(NO_ERROR.into(), b"");
    // A server that restarted doesn't know the session.
    setup
        .endpoint
        .set_server_config(Some(setup.certificate.server()));
    ask(&client, "a.").await.unwrap();
    assert_eq!(setup.counts.early.load(Ordering::SeqCst), 0);
    assert_eq!(setup.counts.queries.load(Ordering::SeqCst), 2);
}

/// Which client a relay serves, and which one it doesn't anymore.
#[derive(Default)]
struct Relayed {
    client: Option<SocketAddr>,
    ignored: Option<SocketAddr>,
}

/// Passes packets on between one client at a time and the server.
async fn relay(socket: UdpSocket, server: SocketAddr, state: Arc<Mutex<Relayed>>) {
    let to_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut a, mut b) = ([0; 2048], [0; 2048]);
    loop {
        tokio::select! {
            packet = socket.recv_from(&mut a) => {
                let (len, from) = packet.unwrap();
                let mut state = state.lock().await;
                if state.ignored != Some(from) {
                    state.client = Some(from);
                    to_server.send_to(&a[..len], server).await.unwrap();
                }
            }
            packet = to_server.recv_from(&mut b) => {
                let (len, _) = packet.unwrap();
                let state = state.lock().await;
                let client = state.client.unwrap();
                if state.ignored != Some(client) {
                    socket.send_to(&b[..len], client).await.unwrap();
                }
            }
        }
    }
}

#[tokio::test]
async fn reconnects_after_the_server_vanished() {
    let mut setup = Setup::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = std::mem::replace(&mut setup.address, socket.local_addr().unwrap());
    let state = Arc::new(Mutex::new(Relayed::default()));
    tokio::spawn(relay(socket, server, state.clone()));
    let client = setup.client("dns.test", false);
    ask(&client, "a.").await.unwrap();

    // From now on nothing of this connection arrives, but a new one works.
    {
        let mut state = state.lock().await;
        state.ignored = state.client;
    }
    assert!(ask(&client, "a.").await.is_err());
    ask(&client, "a.").await.unwrap();
    assert_eq!(setup.connections(), 2);
}
