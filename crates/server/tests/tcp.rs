use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, reply};
use rdns_proxy_protocol::{Tlv, encode_v2};
use routedns_rs::listener::{Limits, Listener, ListenerMetrics, Transport};
use routedns_rs::tcp::TENANT_TLV;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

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
        let name = query.queries[0].name().to_string();
        match name.split('.').next().unwrap() {
            "slow" => sleep(Duration::from_millis(400)).await,
            "fail" => return Err(ResolveError("broken".into())),
            "drop" => return Ok(Answer::Drop),
            "panic" => panic!("requested by the test"),
            _ => {}
        }
        Ok(Answer::Policy(reply(query, ResponseCode::NoError)))
    }
}

struct Server {
    address: SocketAddr,
    probe: Arc<Probe>,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

fn tcp(proxy_protocol: bool) -> Transport {
    Transport::Tcp {
        proxy_protocol,
        tls: None,
        http: None,
    }
}

async fn start(edit: impl FnOnce(&mut Listener)) -> Server {
    let probe = Arc::new(Probe::default());
    let mut listener = Listener {
        id: "test".into(),
        address: "127.0.0.1:0".parse().unwrap(),
        resolver: probe.clone(),
        allowed_net: vec![],
        tenants: None,
        bans: None,
        connections: None,
        device_lock: None,
        sessions: Arc::default(),
        transport: tcp(true),
        limits: Limits {
            handshake: Duration::from_millis(200),
            idle: Duration::from_millis(200),
            ..Limits::default()
        },
        metrics: ListenerMetrics::new("test", &Metrics::default()),
        history: None,
    };
    edit(&mut listener);
    let listener = listener.bind().await.unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(listener.serve(shutdown.clone()));
    Server {
        address,
        probe,
        shutdown,
        task,
    }
}

impl Server {
    async fn connect(&self, first_bytes: &[u8]) -> TcpStream {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        stream.write_all(first_bytes).await.unwrap();
        stream
    }
}

fn header(source: &str, tenant: &[u8]) -> Vec<u8> {
    let tlv = Tlv {
        kind: TENANT_TLV,
        value: tenant.to_vec(),
    };
    encode_v2(
        source.parse().unwrap(),
        "10.0.0.1:5301".parse().unwrap(),
        &[tlv],
    )
    .unwrap()
}

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    frame(&message.to_vec().unwrap())
}

fn frame(wire: &[u8]) -> Vec<u8> {
    [&(wire.len() as u16).to_be_bytes(), wire].concat()
}

async fn read_raw(stream: &mut TcpStream) -> Vec<u8> {
    let read = async {
        let len = stream.read_u16().await.unwrap();
        let mut wire = vec![0; len.into()];
        stream.read_exact(&mut wire).await.unwrap();
        wire
    };
    timeout(Duration::from_secs(3), read)
        .await
        .expect("no response")
}

async fn read(stream: &mut TcpStream) -> Message {
    Message::from_vec(&read_raw(stream).await).unwrap()
}

/// Asserts that the server closes the connection without sending anything.
async fn assert_closed(stream: &mut TcpStream) {
    let mut buf = [0; 16];
    match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(0) | Err(_)) => {}
        Ok(Ok(n)) => panic!("got {n} bytes"),
        Err(_) => panic!("connection is still open"),
    }
}

#[tokio::test]
async fn passes_client_ip_and_tenant() {
    let server = start(|_| {}).await;
    let mut wire = header("203.0.113.9:4242", b"AcMe");
    wire.extend(query(7, "Example.COM."));
    let mut stream = server.connect(&wire).await;
    let response = read(&mut stream).await;
    assert_eq!(response.metadata.id, 7);
    // Clients that randomise the case need it back unchanged.
    assert_eq!(response.queries[0].name().to_string(), "Example.COM.");

    let clients = server.probe.clients.lock().unwrap();
    assert_eq!(clients[0].source_ip.to_string(), "203.0.113.9");
    assert_eq!(clients[0].tenant.as_ref().unwrap().as_str(), "acme");
    assert_eq!(&*clients[0].listener, "test");
}

#[tokio::test]
async fn works_byte_by_byte() {
    let server = start(|l| {
        l.limits.handshake = Duration::from_secs(5);
        l.limits.idle = Duration::from_secs(5);
    })
    .await;
    let mut stream = server.connect(&[]).await;
    stream.set_nodelay(true).unwrap();
    let wire = [header("203.0.113.9:1", b"t"), query(1, "a.")].concat();
    for byte in wire {
        stream.write_all(&[byte]).await.unwrap();
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(read(&mut stream).await.metadata.id, 1);
}

#[tokio::test]
async fn closes_connections_without_a_valid_header() {
    let server = start(|_| {}).await;
    for wire in [
        query(1, "a."),
        [header("203.0.113.9:1", b"\xff\xfe"), query(1, "a.")].concat(),
        // Incomplete, so only the timeout ends it.
        header("203.0.113.9:1", b"t")[..20].to_vec(),
        vec![],
    ] {
        assert_closed(&mut server.connect(&wire).await).await;
    }
    assert!(server.probe.clients.lock().unwrap().is_empty());
}

#[tokio::test]
async fn silent_client_does_not_block_others() {
    let server = start(|l| l.limits.handshake = Duration::from_secs(60)).await;
    let _silent = server.connect(&[]).await;
    let wire = [header("203.0.113.9:1", b"t"), query(1, "a.")].concat();
    read(&mut server.connect(&wire).await).await;
}

#[tokio::test]
async fn slow_query_does_not_block_the_connection() {
    let server = start(|_| {}).await;
    let wire = [
        header("203.0.113.9:1", b"t"),
        query(1, "slow."),
        query(2, "fast."),
    ]
    .concat();
    let mut stream = server.connect(&wire).await;
    assert_eq!(read(&mut stream).await.metadata.id, 2);
    // Takes longer than the idle timeout, which must not cut it off.
    assert_eq!(read(&mut stream).await.metadata.id, 1);
    // Afterwards the connection is idle.
    assert_closed(&mut stream).await;
}

#[tokio::test]
async fn limits_concurrent_queries() {
    let server = start(|l| l.limits.concurrent_queries = 2).await;
    let mut wire = header("203.0.113.9:1", b"t");
    for id in 0..4 {
        wire.extend(query(id, "slow."));
    }
    let mut stream = server.connect(&wire).await;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(server.probe.clients.lock().unwrap().len(), 2);
    for _ in 0..4 {
        read(&mut stream).await;
    }
}

#[tokio::test]
async fn answers_after_half_close() {
    let server = start(|_| {}).await;
    let wire = [header("203.0.113.9:1", b"t"), query(3, "slow.")].concat();
    let mut stream = server.connect(&wire).await;
    stream.shutdown().await.unwrap();
    assert_eq!(read(&mut stream).await.metadata.id, 3);
    assert_closed(&mut stream).await;
}

#[tokio::test]
async fn resolver_failure_drop_and_panic() {
    let server = start(|_| {}).await;
    let mut wire = header("203.0.113.9:1", b"t");
    wire.extend(query(1, "panic."));
    wire.extend(query(2, "fail."));
    let mut stream = server.connect(&wire).await;
    let response = read(&mut stream).await;
    assert_eq!(response.metadata.id, 2);
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    stream.write_all(&query(3, "drop.")).await.unwrap();
    assert_closed(&mut stream).await;
}

#[tokio::test]
async fn allowed_net_applies_to_the_proxied_address() {
    let server = start(|l| l.allowed_net = vec!["203.0.113.0/24".parse().unwrap()]).await;
    for (source, code) in [
        ("203.0.113.9:1", ResponseCode::NoError),
        ("198.51.100.1:1", ResponseCode::Refused),
    ] {
        let wire = [header(source, b"t"), query(1, "a.")].concat();
        let response = read(&mut server.connect(&wire).await).await;
        assert_eq!(response.metadata.response_code, code);
    }
    assert_eq!(server.probe.clients.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn plain_tcp_uses_the_peer_address() {
    let server = start(|l| l.transport = tcp(false)).await;
    read(&mut server.connect(&query(1, "a.")).await).await;
    let clients = server.probe.clients.lock().unwrap();
    assert_eq!(clients[0].source_ip.to_string(), "127.0.0.1");
    assert_eq!(clients[0].tenant, None);
}

#[tokio::test]
async fn invalid_messages() {
    let server = start(|_| {}).await;
    let valid = query(0x0102, "a.")[2..].to_vec();
    let edit = |index: usize, value: u8| {
        let mut wire = valid.clone();
        wire[index] = value;
        frame(&wire)
    };
    let mut wire = header("203.0.113.9:1", b"t");
    wire.extend(frame(b"short"));
    wire.extend(edit(2, 0x81)); // a response: ignored
    let mut stream = server.connect(&wire).await;

    // Opcode UPDATE, two questions, and a name that runs past the end.
    for (bad, flags, code) in [
        (edit(2, 0x29), 0xa9, ResponseCode::NotImp),
        (edit(5, 2), 0x81, ResponseCode::FormErr),
        (edit(12, 63), 0x81, ResponseCode::FormErr),
    ] {
        stream.write_all(&bad).await.unwrap();
        let expected = [1, 2, flags, code.low(), 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_raw(&mut stream).await, expected);
    }
    assert!(server.probe.clients.lock().unwrap().is_empty());
}

#[tokio::test]
async fn shutdown_finishes_queries_in_progress() {
    let server = start(|l| l.limits.idle = Duration::from_secs(60)).await;
    let prefix = header("203.0.113.9:1", b"t");
    let mut idle = server.connect(&prefix).await;
    let mut busy = server
        .connect(&[prefix.clone(), query(5, "slow.")].concat())
        .await;
    sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    server.shutdown.cancel();
    assert_closed(&mut idle).await;
    assert_eq!(read(&mut busy).await.metadata.id, 5);
    timeout(Duration::from_secs(3), server.task)
        .await
        .expect("still running")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(TcpStream::connect(server.address).await.is_err());
}
