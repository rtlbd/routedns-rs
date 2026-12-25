use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_proto::op::{Edns, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

/// Answers with the query itself, except for names with a special first label.
async fn serve(mut stream: impl Stream, received: Arc<AtomicUsize>) {
    let mut held = Vec::new();
    while let Ok(len) = stream.read_u16().await {
        let mut wire = vec![0; len.into()];
        stream.read_exact(&mut wire).await.unwrap();
        received.fetch_add(1, Ordering::SeqCst);
        let mut message = Message::from_vec(&wire).unwrap();
        message.metadata.message_type = MessageType::Response;
        // Report the size of the query, to check its padding.
        message.metadata.response_code = match wire.len() {
            128 => ResponseCode::Refused,
            _ => ResponseCode::NoError,
        };
        let name = message.queries[0].name().to_string();
        match name.split('.').next().unwrap() {
            "close" => return,
            "silent" => continue,
            "wrong" => message.queries = vec![Query::query(Name::root(), RecordType::A)],
            "hold" => {
                held.push(message);
                continue;
            }
            _ => {}
        }
        // Answers in the reverse order of the queries.
        held.push(message);
        while let Some(message) = held.pop() {
            let wire = message.to_vec().unwrap();
            stream.write_u16(wire.len() as u16).await.unwrap();
            stream.write_all(&wire).await.unwrap();
        }
        stream.flush().await.unwrap();
    }
}

struct Server {
    client: Arc<StreamClient>,
    metrics: Metrics,
    connections: Arc<AtomicUsize>,
    received: Arc<AtomicUsize>,
}

async fn start(tls: Option<(TlsAcceptor, Tls)>) -> Server {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (acceptor, tls) = tls.unzip();
    let connections = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));
    let counters = (connections.clone(), received.clone());
    tokio::spawn(async move {
        loop {
            let (stream, _) = socket.accept().await.unwrap();
            counters.0.fetch_add(1, Ordering::SeqCst);
            let (acceptor, received) = (acceptor.clone(), counters.1.clone());
            tokio::spawn(async move {
                match acceptor {
                    None => serve(stream, received).await,
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            serve(stream, received).await;
                        }
                    }
                }
            });
        }
    });
    let metrics = Metrics::default();
    let options = Options {
        host: "127.0.0.1".into(),
        port,
        timeout: Duration::from_millis(300),
        transport: tls.map_or(Transport::Tcp, Transport::Tls),
        proxy_protocol: false,
    };
    Server {
        client: Arc::new(StreamClient::new("up", options, &metrics)),
        metrics,
        connections,
        received,
    }
}

impl Server {
    async fn ask(&self, id: u16, name: &str) -> Result<Message, ResolveError> {
        ask(&self.client, id, name).await
    }
}

async fn ask(client: &StreamClient, id: u16, name: &str) -> Result<Message, ResolveError> {
    let mut query = Message::query();
    query.metadata.id = id;
    query.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
    query.set_edns(Edns::new());
    let info = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        tenant: None,
        listener: "test".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
    };
    let answer = client.resolve(&query, &info).await?;
    assert!(matches!(answer, Answer::Upstream(_)));
    let message = answer.into_message().unwrap();
    assert_eq!(message.metadata.id, id);
    assert_eq!(message.queries, query.queries);
    Ok(message)
}

#[tokio::test]
async fn shares_a_connection_and_matches_answers() {
    let server = start(None).await;
    // Same ID on purpose: queries of different clients often collide.
    let held = tokio::spawn({
        let client = server.client.clone();
        async move { ask(&client, 7, "hold.example.").await }
    });
    while server.received.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    server.ask(7, "a.example.").await.unwrap();
    held.await.unwrap().unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert_eq!(server.metrics.counter("client.up.query").get(), 2);
    assert_eq!(server.metrics.counter("client.up.maxqueue").get(), 2);
}

#[tokio::test]
async fn tells_the_server_who_asks() {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let options = Options {
        host: "127.0.0.1".into(),
        port: socket.local_addr().unwrap().port(),
        timeout: Duration::from_secs(5),
        transport: Transport::Tcp,
        proxy_protocol: true,
    };
    let sources = Arc::new(Mutex::new(Vec::new()));
    let seen = sources.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = socket.accept().await.unwrap();
            let mut wire = vec![0; 16];
            stream.read_exact(&mut wire).await.unwrap();
            let length = usize::from(u16::from_be_bytes([wire[14], wire[15]]));
            wire.resize(16 + length, 0);
            stream.read_exact(&mut wire[16..]).await.unwrap();
            let (header, _) = rdns_proxy_protocol::parse(&wire).unwrap().unwrap();
            let tenant = header
                .tlv(TENANT_TLV)
                .map(|code| String::from_utf8(code.into()));
            let ip = header.source.unwrap().ip().to_string();
            seen.lock().unwrap().push((ip, tenant.map(Result::unwrap)));
            tokio::spawn(serve(stream, Arc::default()));
        }
    });
    let client = StreamClient::new("up", options, &Metrics::default());
    let ask = async |ip: &str, tenant: Option<&str>, name: &str| {
        let mut query = Message::query();
        query.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        let info = ClientInfo {
            source_ip: ip.parse().unwrap(),
            tenant: tenant.and_then(TenantId::new),
            listener: "test".into(),
            server_name: None,
            http_path: None,
            trace: Default::default(),
        };
        client.resolve(&query, &info).await
    };
    let clients = [
        ("192.0.2.1", Some("482913")),
        ("192.0.2.1", Some("117755")),
        ("192.0.2.2", Some("482913")),
        ("2001:db8::1", None),
    ];
    // Those with the same address and tenant share a connection.
    for (ip, tenant) in clients.into_iter().chain(clients) {
        ask(ip, tenant, "a.").await.unwrap();
    }
    // Each new connection says it again.
    assert!(ask("192.0.2.9", Some("1"), "close.").await.is_err());
    let mut expected: Vec<_> = clients.to_vec();
    expected.extend([("192.0.2.9", Some("1")); 2]);
    let expected = expected
        .into_iter()
        .map(|(ip, t)| (ip.to_owned(), t.map(str::to_owned)));
    assert_eq!(*sources.lock().unwrap(), expected.collect::<Vec<_>>());

    // Connections that are closed aren't kept.
    for number in 0..200 {
        let ip = format!("198.51.100.{number}");
        assert!(ask(&ip, None, "close.").await.is_err());
    }
    assert!(client.connections.lock().unwrap().queues.len() <= 64);
}

#[tokio::test]
async fn retries_once_when_the_server_closes() {
    let server = start(None).await;
    server.ask(1, "a.").await.unwrap();
    let started = Instant::now();
    assert!(server.ask(2, "close.").await.is_err());
    assert!(started.elapsed() < Duration::from_millis(200));
    // The query was tried on the open connection and on a new one.
    assert_eq!(server.received.load(Ordering::SeqCst), 3);
    server.ask(3, "a.").await.unwrap();
}

#[tokio::test]
async fn reports_failures() {
    let server = start(None).await;
    assert!(server.ask(1, "silent.").await.is_err());
    assert!(server.ask(1, "wrong.").await.is_err());
    server.ask(1, "a.").await.unwrap();
    let errors = server.metrics.map("client.up.error");
    assert_eq!(errors.get("querytimeout"), 1);
    assert_eq!(errors.get("unexpected_a"), 1);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);

    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    let options = Options {
        host: "127.0.0.1".into(),
        port,
        timeout: Duration::from_secs(5),
        transport: Transport::Tcp,
        proxy_protocol: false,
    };
    let client = StreamClient::new("down", options, &server.metrics);
    let error = ask(&client, 1, "a.").await.unwrap_err();
    assert!(error.0.contains("can't connect"), "{error}");
}

#[tokio::test]
async fn tls_verifies_the_server_and_pads() {
    let key = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
    let cert = key.cert.der().clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            rustls::pki_types::PrivateKeyDer::try_from(key.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let ca = std::env::temp_dir().join(format!("rdns-test-ca-{}.pem", std::process::id()));
    std::fs::write(&ca, key.cert.pem()).unwrap();
    let trusted = tls_config(Some(&ca), None).unwrap();
    std::fs::remove_file(&ca).unwrap();

    for (name, works) in [("dns.test", true), ("other.test", false)] {
        let tls = Tls {
            server_name: ServerName::try_from(name).unwrap(),
            config: trusted.clone(),
        };
        let server = start(Some((acceptor.clone(), tls))).await;
        let result = server.ask(1, "a.").await;
        assert_eq!(result.is_ok(), works, "{name}");
        if let Ok(message) = result {
            assert_eq!(message.metadata.response_code, ResponseCode::Refused);
        }
    }
}
