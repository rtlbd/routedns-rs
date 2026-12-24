//! The whole pipeline of a configuration, with fake upstream servers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rdns_core::reply;
use rdns_proxy_protocol::{Tlv, encode_v2};
use routedns_rs::config::Config;
use routedns_rs::pipeline::{self, Pipeline};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

struct Upstream {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    rcode: Arc<AtomicU8>,
}

/// Answers every query with its own number as the last byte of the address.
async fn upstream(number: u8) -> Upstream {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = Upstream {
        address: socket.local_addr().unwrap(),
        queries: Arc::default(),
        rcode: Arc::default(),
    };
    let (queries, rcode) = (upstream.queries.clone(), upstream.rcode.clone());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = socket.accept().await.unwrap();
            let (queries, rcode) = (queries.clone(), rcode.clone());
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u16().await {
                    let mut wire = vec![0; len.into()];
                    stream.read_exact(&mut wire).await.unwrap();
                    queries.fetch_add(1, Ordering::SeqCst);
                    let query = Message::from_vec(&wire).unwrap();
                    let code = ResponseCode::from_low(rcode.load(Ordering::SeqCst));
                    let mut message = reply(&query, code);
                    if code == ResponseCode::NoError {
                        let name = query.queries[0].name().clone();
                        let data = RData::A(A::new(192, 0, 2, number));
                        message.add_answer(Record::from_rdata(name, 60, data));
                    }
                    let wire = message.to_vec().unwrap();
                    stream.write_u16(wire.len() as u16).await.unwrap();
                    stream.write_all(&wire).await.unwrap();
                }
            });
        }
    });
    upstream
}

/// What a client gets: the response code, and the last byte of the address.
async fn ask(
    server: SocketAddr,
    client: &str,
    tenant: &str,
    name: &str,
    record_type: RecordType,
) -> (ResponseCode, Option<u8>) {
    let tlv = Tlv {
        kind: 0xE1,
        value: tenant.into(),
    };
    let client = SocketAddr::new(client.parse().unwrap(), 4000);
    let mut wire = encode_v2(client, server, &[tlv]).unwrap();
    let mut query = Message::query();
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
    let query = query.to_vec().unwrap();
    wire.extend((query.len() as u16).to_be_bytes());
    wire.extend(query);

    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(&wire).await.unwrap();
    let mut wire = vec![0; stream.read_u16().await.unwrap().into()];
    stream.read_exact(&mut wire).await.unwrap();
    let message = Message::from_vec(&wire).unwrap();
    let address = message.answers.first().map(|record| match &record.data {
        RData::A(a) => a.0.octets()[3],
        other => panic!("unexpected {other}"),
    });
    (message.metadata.response_code, address)
}

async fn serve(pipeline: &mut Pipeline) -> (Vec<SocketAddr>, CancellationToken) {
    for service in &pipeline.services {
        service.clone().start().await.unwrap();
    }
    let shutdown = CancellationToken::new();
    let mut addresses = Vec::new();
    for listener in pipeline.listeners.drain(..) {
        let listener = listener.bind().await.unwrap();
        addresses.push(listener.local_addr().unwrap());
        tokio::spawn(listener.serve(shutdown.clone()));
    }
    (addresses, shutdown)
}

#[tokio::test]
async fn serves_tenants() {
    let [global, mail, bd1, bd2] = [
        upstream(1).await,
        upstream(2).await,
        upstream(3).await,
        upstream(4).await,
    ];
    let text = format!(
        r#"
        [listeners]
        active-tcp = {{ protocol = "tcp", address = "127.0.0.1:0", resolver = "ip-limit", proxy-protocol = true }}
        inactive-tcp = {{ protocol = "tcp", address = "127.0.0.1:0", resolver = "bd-inactive", proxy-protocol = true }}
        admin = {{ protocol = "admin", address = "127.0.0.1:0" }}

        [resolvers]
        global = {{ protocol = "tcp", address = "{}" }}
        mail = {{ protocol = "tcp", address = "{}" }}
        bd1 = {{ protocol = "tcp", address = "{}" }}
        bd2 = {{ protocol = "tcp", address = "{}" }}

        [routers.router]
        routes = [{{ type = "MX", resolver = "mail" }}, {{ resolver = "bd" }}]

        [groups]
        refused = {{ type = "static-responder", rcode = 5 }}
        nxdomain = {{ type = "static-responder", rcode = 3 }}
        ip-limit = {{ type = "rate-limiter", resolvers = ["tenant-limit"], limit-resolver = "refused", requests = 1000, window = 86400 }}
        tenant-limit = {{ type = "tenant-rate-limiter", resolvers = ["ads"], limit-resolver = "refused", requests = 3, window = 86400 }}
        ads = {{ type = "blocklist-v2", resolvers = ["router"], blocklist = ["0.0.0.0 ads.example"], blocklist-format = "hosts" }}
        bd = {{ type = "blocklist-v2", resolvers = ["global-cache"], blocklist-resolver = "bd-cache", blocklist = [".bd"], blocklist-format = "domain" }}
        bd-inactive = {{ type = "blocklist-v2", resolvers = ["global-cache"], blocklist-resolver = "nxdomain", blocklist = [".bd"], blocklist-format = "domain" }}
        global-cache = {{ type = "cache", resolvers = ["global"] }}
        bd-cache = {{ type = "cache", resolvers = ["bd-ttl"] }}
        bd-ttl = {{ type = "ttl-modifier", resolvers = ["bd-lb"], ttl-min = 300 }}
        bd-lb = {{ type = "fail-back", resolvers = ["bd1", "bd2"], servfail-error = true }}
        "#,
        global.address, mail.address, bd1.address, bd2.address
    );
    let mut pipeline = pipeline::build(Config::parse(&text).unwrap()).unwrap();
    let (addresses, shutdown) = serve(&mut pipeline).await;
    let [active, inactive] = addresses[..] else {
        panic!("expected two listeners")
    };

    use RecordType::{A, MX};
    use ResponseCode::{NXDomain, NoError, Refused};
    // Each query from another tenant, to stay below the limit.
    for (tenant, name, record_type, expected) in [
        ("t1", "example.com.", A, (NoError, Some(1))),
        ("t2", "example.com.", MX, (NoError, Some(2))),
        ("t3", "ads.example.", A, (NXDomain, None)),
        ("t4", "www.gov.bd.", A, (NoError, Some(3))),
    ] {
        let answer = ask(active, "203.0.113.1", tenant, name, record_type).await;
        assert_eq!(answer, expected, "{name} {record_type}");
    }
    // The tenant's fourth query is refused, wherever it comes from. The
    // refusal isn't cached for others.
    for i in 1..=5 {
        let client = format!("203.0.113.{i}");
        let (code, _) = ask(active, &client, "busy", "new.example.", A).await;
        assert_eq!(code, if i <= 3 { NoError } else { Refused }, "query {i}");
    }
    assert_eq!(
        ask(active, "203.0.113.1", "t1", "new.example.", A).await,
        (NoError, Some(1))
    );
    // Expired tenants keep the global names only, from the same cache.
    let before = global.queries.load(Ordering::SeqCst);
    assert_eq!(before, 2);
    assert_eq!(
        ask(inactive, "203.0.113.1", "old", "example.com.", A).await,
        (NoError, Some(1))
    );
    assert_eq!(global.queries.load(Ordering::SeqCst), before);
    assert_eq!(
        ask(inactive, "203.0.113.1", "old", "www.gov.bd.", A).await,
        (NXDomain, None)
    );
    // Fail over when the first Bangladeshi server has a problem.
    bd1.rcode.store(2, Ordering::SeqCst);
    assert_eq!(
        ask(active, "203.0.113.1", "t5", "other.gov.bd.", A).await,
        (NoError, Some(4))
    );

    let admin = pipeline.admin.into_iter().next().unwrap();
    let admin = admin.bind().await.unwrap();
    let url = format!("http://{}/routedns/vars", admin.local_addr().unwrap());
    tokio::spawn(admin.serve(shutdown.clone()));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let text = client.get(&url).send().await.unwrap().text().await.unwrap();
    let vars: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(vars["routedns.tenant.queries"]["busy"], 3);
    assert_eq!(vars["routedns.tenant.rate-limit.exceed"]["busy"], 2);
    assert_eq!(vars["routedns.router.ads.deny"], 1);
    assert_eq!(vars["routedns.router.bd-lb.failure"]["bd1"], 1);
    assert_eq!(vars["routedns.router.bd-lb.failover"], 1);
    assert_eq!(vars["routedns.cache.global-cache.miss"], 2);
    assert_eq!(vars["routedns.listener.active-tcp.response"]["REFUSED"], 2);
    let other = client.get(url.replace("vars", "other")).send().await;
    assert_eq!(other.unwrap().status(), 404);
}

/// One path through many groups, and a cache that survives a restart.
#[tokio::test]
async fn combines_groups() {
    let [a, b] = [upstream(1).await, upstream(2).await];
    let file = format!("rdns-pipeline-{}.cache", std::process::id());
    let file = std::env::temp_dir().join(file);
    let text = format!(
        r#"
        [listeners.tcp]
        protocol = "tcp"
        address = "127.0.0.1:0"
        resolver = "clients"
        proxy-protocol = true

        [resolvers]
        a = {{ protocol = "tcp", address = "{}" }}
        b = {{ protocol = "tcp", address = "{}" }}

        [routers.router]
        routes = [
          {{ name = '^static\.', listener = "tcp", resolver = "static" }},
          {{ source = "203.0.113.7/32", resolver = "rotate" }},
          {{ types = ["A"], resolver = "names" }},
          {{ resolver = "refused" }},
        ]

        [groups]
        refused = {{ type = "static-responder", rcode = 5 }}
        clients = {{ type = "client-blocklist", resolvers = ["router"], blocklist = ["203.0.113.66"] }}
        static = {{ type = "static-template", answer = ["{{{{ .Question }}}} IN A 192.0.2.99"] }}
        rotate = {{ type = "round-robin", resolvers = ["a", "b"] }}
        names = {{ type = "blocklist-v2", resolvers = ["rename"], blocklist-format = "domain", blocklist = [".bad.example"], allowlist-format = "domain", allowlist = ["good.bad.example"] }}
        rename = {{ type = "replace", resolvers = ["cache"], replace = [{{ from = "old", to = "new" }}] }}
        cache = {{ type = "cache", resolvers = ["addresses"], backend = {{ type = "memory", filename = '{}' }} }}
        addresses = {{ type = "response-blocklist-ip", resolvers = ["fail-rotate"], blocklist = ["192.0.2.2"], filter = true }}
        fail-rotate = {{ type = "fail-rotate", resolvers = ["a", "b"], servfail-error = true }}
        "#,
        a.address,
        b.address,
        file.display()
    );
    let mut pipeline = pipeline::build(Config::parse(&text).unwrap()).unwrap();
    let (addresses, shutdown) = serve(&mut pipeline).await;

    use RecordType::{A, MX};
    use ResponseCode::{NXDomain, NoError, Refused};
    for (client, name, record_type, expected) in [
        ("203.0.113.66", "x.example.", A, (Refused, None)),
        ("203.0.113.1", "static.example.", A, (NoError, Some(99))),
        ("203.0.113.7", "x.example.", A, (NoError, Some(1))),
        ("203.0.113.7", "x.example.", A, (NoError, Some(2))),
        ("203.0.113.1", "x.example.", MX, (Refused, None)),
        ("203.0.113.1", "x.bad.example.", A, (NXDomain, None)),
        ("203.0.113.1", "good.bad.example.", A, (NoError, Some(1))),
        ("203.0.113.1", "new.example.", A, (NoError, Some(1))),
        // It has another name behind `rename`, and is already in the cache.
        ("203.0.113.1", "old.example.", A, (NoError, Some(1))),
    ] {
        let answer = ask(addresses[0], client, "t", name, record_type).await;
        assert_eq!(answer, expected, "{client} {name} {record_type}");
    }
    assert_eq!(a.queries.load(Ordering::SeqCst), 3);

    // The other server's address is filtered out of the answer.
    a.rcode.store(2, Ordering::SeqCst);
    let answer = ask(addresses[0], "203.0.113.1", "t", "other.example.", A).await;
    assert_eq!(answer, (NXDomain, None));

    shutdown.cancel();
    for service in &pipeline.services {
        service.stop().await;
    }
    let before = a.queries.load(Ordering::SeqCst) + b.queries.load(Ordering::SeqCst);
    let mut pipeline = pipeline::build(Config::parse(&text).unwrap()).unwrap();
    let (addresses, _) = serve(&mut pipeline).await;
    let answer = ask(addresses[0], "203.0.113.1", "t", "new.example.", A).await;
    std::fs::remove_file(&file).unwrap();
    assert_eq!(answer, (NoError, Some(1)));
    let after = a.queries.load(Ordering::SeqCst) + b.queries.load(Ordering::SeqCst);
    assert_eq!(after, before, "it came from the file");
}
