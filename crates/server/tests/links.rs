//! Two servers, and someone between them who sees and records everything.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use rdns_proxy_protocol::{TENANT_TLV, Tlv, encode_v2};
use routedns_rs::config::Config;
use routedns_rs::pipeline;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

const SECRET: &str = "one secret for both of the servers";
const KEY: &str = "the key of the admin API in this test";
const CUSTOMER: &str = "192.0.2.77";
const NAME: &str = "app.bank.example.";

struct Server {
    dns: SocketAddr,
    api: SocketAddr,
    shutdown: CancellationToken,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start(config: &str) -> Server {
    let config = format!(
        "[listeners.admin]\nprotocol = 'admin'\naddress = '127.0.0.1:0'\napi = {{ key = '{KEY}' }}\n{config}"
    );
    let mut pipeline = pipeline::build(Config::parse(&config).unwrap()).unwrap();
    for service in &pipeline.services {
        service.clone().start().await.unwrap();
    }
    let shutdown = CancellationToken::new();
    let dns = pipeline.listeners.remove(0).bind().await.unwrap();
    let api = pipeline.admin.remove(0).bind().await.unwrap();
    let server = Server {
        dns: dns.local_addr().unwrap(),
        api: api.local_addr().unwrap(),
        shutdown: shutdown.clone(),
    };
    tokio::spawn(dns.serve(shutdown.clone()));
    tokio::spawn(api.serve(shutdown));
    server
}

impl Server {
    async fn call(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let mut stream = TcpStream::connect(self.api).await.unwrap();
        let request = format!(
            "{method} /api/v1/{path} HTTP/1.1\r\nHost: a\r\nX-API-Key: {KEY}\r\n\
             Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    async fn encrypt(&self, encrypted: bool) -> (u16, Value) {
        let body = json!({ "encrypted": encrypted });
        self.call("PATCH", "links/proxy", body).await
    }

    /// What a customer gets who has the tenant `acme`.
    async fn ask(&self) -> ResponseCode {
        let tlv = Tlv {
            kind: TENANT_TLV,
            value: "acme".into(),
        };
        let client = SocketAddr::new(CUSTOMER.parse().unwrap(), 4000);
        let mut wire = encode_v2(client, self.dns, &[tlv]).unwrap();
        let mut query = Message::query();
        let name = Name::from_ascii(NAME).unwrap();
        query.add_query(Query::query(name, RecordType::A));
        let query = query.to_vec().unwrap();
        wire.extend((query.len() as u16).to_be_bytes());
        wire.extend(query);
        let mut stream = TcpStream::connect(self.dns).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        let mut wire = vec![0; stream.read_u16().await.unwrap().into()];
        stream.read_exact(&mut wire).await.unwrap();
        Message::from_vec(&wire).unwrap().metadata.response_code
    }
}

/// Passes everything on to the server, and keeps a copy.
struct Wire {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl Wire {
    async fn to(server: SocketAddr) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let copy = seen.clone();
        tokio::spawn(async move {
            loop {
                let (client, _) = socket.accept().await.unwrap();
                let server = TcpStream::connect(server).await.unwrap();
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                let pairs = [(client_read, server_write), (server_read, client_write)];
                for (mut from, mut to) in pairs {
                    let copy = copy.clone();
                    tokio::spawn(async move {
                        let mut buffer = [0; 4096];
                        while let Ok(size @ 1..) = from.read(&mut buffer).await {
                            copy.lock().unwrap().extend(&buffer[..size]);
                            if to.write_all(&buffer[..size]).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            }
        });
        Self { address, seen }
    }

    /// Whether this was on the wire since the last time: the code of the tenant,
    /// the address of the customer, and the name of the site.
    fn shows(&self) -> [bool; 3] {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        assert!(!seen.is_empty(), "nothing went through it");
        let address: [u8; 4] = [192, 0, 2, 77];
        let shows = |part: &[u8]| seen.windows(part.len()).any(|window| window == part);
        [shows(b"acme"), shows(&address), shows(b"bank")]
    }
}

struct Lab(PathBuf);

impl Lab {
    fn new(name: &str) -> Self {
        let folder = std::env::temp_dir().join(format!("rdns-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("map"), "acme 1\n").unwrap();
        Self(folder)
    }

    async fn proxy(&self, more: &str) -> Server {
        let folder = self.0.display();
        start(&format!(
            "[tenants]\nzone = 'dns.example'\nmap = '{folder}/map'\nsuspended-map = '{folder}/suspended'\n\
             [listeners.dns]\nprotocol = 'tcp'\naddress = '127.0.0.1:0'\nresolver = 'ours'\n\
             proxy-protocol = true\ntrusted-proxy = ['127.0.0.1']\n{more}\n\
             [listeners.sni]\nprotocol = 'sni-proxy'\naddress = '127.0.0.1:0'\nsubscribers = 'enforce'\n\
             routes = [{{ names = ['.bank.example'], resolver = 'ours' }}]\n\
             [groups.ours]\ntype = 'static-responder'\nanswer = ['IN 60 A 192.0.2.1']\n"
        ))
        .await
    }

    async fn dns(&self, proxy: SocketAddr, more: &str) -> Server {
        start(&format!(
            "[links]\ninterval = 1\nfile = '{}/links.json'\n\
             [listeners.dns]\nprotocol = 'tcp'\naddress = '127.0.0.1:0'\nresolver = 'proxy'\n\
             proxy-protocol = true\n\
             [resolvers.proxy]\nprotocol = 'tcp'\naddress = '{proxy}'\nproxy-protocol = true\n{more}\n",
            self.0.display()
        ))
        .await
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn secret(secret: &str) -> String {
    format!("shared-secret = '{secret}'")
}

#[tokio::test]
async fn hides_the_customers() {
    let lab = Lab::new("link-hides");
    let proxy = lab.proxy(&secret(SECRET)).await;
    let wire = Wire::to(proxy.dns).await;
    let dns = lab.dns(wire.address, &secret(SECRET)).await;

    assert_eq!(dns.ask().await, ResponseCode::NoError);
    assert_eq!(wire.shows(), [false; 3]);
    // It still tells the proxy who asks.
    let (_, passes) = proxy.call("GET", "passes", Value::Null).await;
    let pass = &passes["passes"][0];
    assert_eq!([&pass["ip"], &pass["tenant"]], [CUSTOMER, "acme"]);

    let (status, link) = dns.encrypt(false).await;
    assert_eq!((status, &link["encrypted"]), (200, &json!(false)));
    wire.shows();
    // At once, though the connection from before would still work.
    assert_eq!(dns.ask().await, ResponseCode::NoError);
    assert_eq!(wire.shows(), [true; 3]);
    let (_, links) = proxy.call("GET", "links", Value::Null).await;
    assert_eq!(links["incoming"][0]["encrypted"], false);

    // The choice stays after a restart.
    drop(dns);
    let dns = lab.dns(wire.address, &secret(SECRET)).await;
    assert_eq!(dns.ask().await, ResponseCode::NoError);
    assert_eq!(wire.shows(), [true; 3]);
    assert_eq!(dns.encrypt(true).await.0, 200);
    wire.shows();
    assert_eq!(dns.ask().await, ResponseCode::NoError);
    assert_eq!(wire.shows(), [false; 3]);
    let (_, links) = proxy.call("GET", "links", Value::Null).await;
    assert_eq!(links["incoming"][0]["encrypted"], true);
}

/// The proxy server hasn't seen the customer itself, only the pass.
#[tokio::test]
async fn says_that_an_address_with_a_pass_is_banned() {
    let lab = Lab::new("link-banned");
    let bans = format!("[bans]\nfile = '{}/bans.json'", lab.0.display());
    let proxy = lab.proxy(&bans).await;
    let dns = lab.dns(proxy.dns, "").await;
    assert_eq!(dns.ask().await, ResponseCode::NoError);
    let problems = async || {
        let (_, answer) = proxy
            .call("GET", "tenants/acme/diagnose", Value::Null)
            .await;
        answer["problems"].clone()
    };
    assert_eq!(problems().await, json!([]));
    let path = format!("bans/{CUSTOMER}");
    proxy.call("PUT", &path, Value::Null).await;
    let text = format!("{CUSTOMER} is banned");
    assert_eq!(problems().await, json!([{ "id": "banned", "text": text }]));
    proxy.call("DELETE", &path, Value::Null).await;
    assert_eq!(problems().await, json!([]));
}

#[tokio::test]
async fn needs_the_same_secret() {
    let lab = Lab::new("link-secret");
    let proxy = lab.proxy(&secret(SECRET)).await;
    let dns = lab.dns(proxy.dns, &secret(&SECRET.to_uppercase())).await;
    assert_eq!(dns.ask().await, ResponseCode::ServFail);
    let (_, passes) = proxy.call("GET", "passes", Value::Null).await;
    assert_eq!(passes["passes"], json!([]));
    let (_, links) = proxy.call("GET", "links", Value::Null).await;
    assert_eq!(links["incoming"], json!([]));

    // The admin can still go back, but not to what doesn't work.
    assert_eq!(dns.encrypt(false).await.0, 200);
    assert_eq!(dns.ask().await, ResponseCode::NoError);
    let (status, error) = dns.encrypt(true).await;
    assert_eq!(status, 502);
    let error = error["error"].as_str().unwrap();
    assert!(error.contains("has another shared-secret"), "{error}");
    assert_eq!(dns.ask().await, ResponseCode::NoError);
}

#[tokio::test]
async fn works_without_a_secret() {
    let lab = Lab::new("link-none");
    // An older version, or one side that isn't set up yet
    let proxy = lab.proxy("").await;
    let dns = lab.dns(proxy.dns, "").await;
    assert_eq!(dns.ask().await, ResponseCode::NoError);
    assert_eq!(dns.encrypt(true).await.0, 409);
    assert_eq!(
        dns.call("PATCH", "links/other", json!({"encrypted": true}))
            .await
            .0,
        404
    );
    let dns = lab.dns(proxy.dns, &secret(SECRET)).await;
    assert_eq!(dns.encrypt(false).await.0, 200);
    let (_, error) = dns.encrypt(true).await;
    let error = error["error"].as_str().unwrap();
    assert!(error.contains("doesn't encrypt"), "{error}");
    // One side alone doesn't break what works with the other setting.
    let ready = lab.proxy(&secret(SECRET)).await;
    let dns = lab.dns(ready.dns, "").await;
    assert_eq!(dns.ask().await, ResponseCode::NoError);
}

#[tokio::test]
async fn notices_when_the_server_is_gone() {
    let lab = Lab::new("link-gone");
    let proxy = lab.proxy(&secret(SECRET)).await;
    let wire = Wire::to(proxy.dns).await;
    let dns = lab.dns(wire.address, &secret(SECRET)).await;
    let works = async |expected: bool| {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let (_, links) = dns.call("GET", "links", Value::Null).await;
            let link = links["outgoing"][0].clone();
            if link["works"] == expected {
                return link;
            }
            assert!(Instant::now() < end, "still {link}");
            sleep(Duration::from_millis(50)).await;
        }
    };
    let link = works(true).await;
    assert_eq!(
        (&link["encrypted"], &link["error"]),
        (&json!(true), &Value::Null)
    );
    drop(proxy);
    let link = works(false).await;
    assert!(
        link["error"].is_string() && link["worked_at"].is_string(),
        "{link}"
    );
}
