//! Alerts from the checks to a fake Telegram, and what the admin API says.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rdns_core::Service;
use rdns_core::metrics::Metrics;
use reqwest::StatusCode;
use routedns_rs::admin::AdminListener;
use routedns_rs::alerts::{Alerts, Check, Problem};
use routedns_rs::config::{self, Config};
use routedns_rs::control::Control;
use routedns_rs::pipeline::build;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "123456:very-secret";
const KEY: &str = "0123456789abcdef0123456789abcdef";
const READ_KEY: &str = "fedcba9876543210fedcba9876543210";
/// Of the rounds, which are 30 seconds apart otherwise.
const INTERVAL: Duration = Duration::from_millis(5);

/// Keeps the messages, and answers with what is in `refusal`, if anything.
#[derive(Default)]
struct Telegram {
    messages: Mutex<Vec<Value>>,
    refusal: Mutex<Option<(u16, String)>>,
    refused: Mutex<usize>,
}

impl Telegram {
    async fn start() -> (Arc<Self>, String) {
        let telegram = Arc::new(Self::default());
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        let this = telegram.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = socket.accept().await.unwrap();
                let mut request = Vec::new();
                let body = loop {
                    if stream.read_buf(&mut request).await.unwrap() == 0 {
                        break None;
                    }
                    if let Some(body) = body(&request) {
                        break Some(body);
                    }
                };
                let Some(body) = body else { continue };
                let path = format!("POST /bot{TOKEN}/sendMessage HTTP/1.1\r\n");
                assert!(request.starts_with(path.as_bytes()));
                let (status, answer) = this.answer(body);
                let head = format!("HTTP/1.1 {status} X\r\nConnection: close");
                let answer = format!("{head}\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        (telegram, url)
    }

    fn answer(&self, body: Value) -> (u16, String) {
        if let Some(refusal) = &*self.refusal.lock().unwrap() {
            *self.refused.lock().unwrap() += 1;
            return refusal.clone();
        }
        self.messages.lock().unwrap().push(body);
        (200, json!({ "ok": true, "result": {} }).to_string())
    }

    fn refuse(&self, status: u16, answer: &str) {
        *self.refusal.lock().unwrap() = Some((status, answer.into()));
    }

    fn texts(&self) -> Vec<String> {
        let messages = self.messages.lock().unwrap();
        let texts = messages.iter().map(|m| m["text"].as_str().unwrap().into());
        texts.collect()
    }

    /// Waits until there are that many, and returns the last one.
    async fn message(&self, count: usize) -> String {
        until(|| self.texts().len() >= count).await;
        let texts = self.texts();
        assert_eq!(texts.len(), count, "{texts:?}");
        texts[count - 1].clone()
    }
}

/// The body of a request, if all of it is there.
fn body(request: &[u8]) -> Option<Value> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&request[..end]).to_lowercase();
    let length = head.split("content-length: ").nth(1)?;
    let length: usize = length.split("\r\n").next()?.parse().unwrap();
    let body = request.get(end..end + length)?;
    Some(serde_json::from_slice(body).unwrap())
}

async fn until(is_done: impl Fn() -> bool) {
    let waiting = async {
        while !is_done() {
            sleep(Duration::from_millis(2)).await;
        }
    };
    let result = timeout(Duration::from_secs(10), waiting).await;
    result.expect("it takes too long");
}

/// An address that refuses connections, as long as the socket is there. Nobody
/// else can get it.
fn closed_port() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

/// Counts the rounds, too.
#[derive(Default)]
struct Fake {
    problem: Mutex<Option<&'static str>>,
    rounds: Mutex<usize>,
}

impl Check for Fake {
    fn problems(&self) -> Vec<Problem> {
        *self.rounds.lock().unwrap() += 1;
        let problem = self.problem.lock().unwrap().map(|text| Problem {
            id: "fake".into(),
            text: text.into(),
        });
        problem.into_iter().collect()
    }
}

impl Fake {
    async fn rounds(&self, count: usize) {
        let start = *self.rounds.lock().unwrap();
        until(|| *self.rounds.lock().unwrap() >= start + count).await;
    }
}

fn alerts(url: &str, file: Option<PathBuf>) -> Arc<Alerts> {
    let options = config::Alerts {
        name: Some("Proxy".into()),
        file,
        telegram: Some(config::Telegram {
            token: TOKEN.into(),
            chat: "-1001".into(),
            url: url.into(),
        }),
    };
    Arc::new(Alerts::new(options, INTERVAL).unwrap())
}

async fn watch(url: &str, file: Option<PathBuf>, fake: &Arc<Fake>) -> Arc<Alerts> {
    let alerts = alerts(url, file);
    alerts.watch(fake.clone());
    alerts.clone().start().await.unwrap();
    alerts
}

/// The admin API with these alerts: takes a method, a path and a key.
async fn api(alerts: Option<Arc<Alerts>>) -> impl AsyncFn(&str, &str, &str) -> (u16, Value) {
    let admin = AdminListener {
        id: "admin".into(),
        address: "127.0.0.1:0".parse().unwrap(),
        allowed_net: vec![],
        tls: None,
        metrics: Arc::default(),
        reset: None,
        control: Some(Control {
            key: Some(KEY.into()),
            read_key: Some(READ_KEY.into()),
            panel: None,
            reports: Default::default(),
            tenants: None,
            bans: None,
            lists: None,
            bd: None,
            device_lock: None,
            passes: None,
            site_routes: None,
            links: None,
            incoming: Arc::default(),
            serves_tenants: false,
            alerts,
            sessions: Arc::default(),
            metrics: Arc::default(),
            started: jiff::Timestamp::now(),
            denied: Metrics::default().counter("denied"),
        }),
    };
    let admin = admin.bind().await.unwrap();
    let url = format!("http://{}/api/v1/", admin.local_addr().unwrap());
    tokio::spawn(admin.serve(CancellationToken::new()));
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    async move |method: &str, path: &str, key: &str| {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let request = http.request(method, format!("{url}{path}"));
        let response = request.header("X-API-Key", key).send().await.unwrap();
        let status = response.status().as_u16();
        let body = response.text().await.unwrap();
        (status, serde_json::from_str(&body).unwrap())
    }
}

#[tokio::test]
async fn sends_each_alert_once_also_after_a_restart() {
    let (telegram, url) = Telegram::start().await;
    let file = std::env::temp_dir().join(format!("rdns-alerts-it-{}.json", std::process::id()));
    let fake = Arc::new(Fake::default());
    let first = watch(&url, Some(file.clone()), &fake).await;
    fake.rounds(5).await;
    assert!(telegram.texts().is_empty() && !file.exists());

    *fake.problem.lock().unwrap() = Some("It broke.");
    let text = telegram.message(1).await;
    assert_eq!(text, "Proxy: trouble\n- It broke.\n");
    assert_eq!(telegram.messages.lock().unwrap()[0]["chat_id"], "-1001");
    fake.rounds(50).await;
    assert_eq!(telegram.texts().len(), 1);

    drop(first);
    let _second = watch(&url, Some(file.clone()), &fake).await;
    fake.rounds(50).await;
    assert_eq!(telegram.texts().len(), 1);
    *fake.problem.lock().unwrap() = None;
    let text = telegram.message(2).await;
    assert_eq!(text, "Proxy: over\n- It broke. (it took 1 minute)\n");
    fake.rounds(50).await;
    assert_eq!(telegram.texts().len(), 2);
    let saved = std::fs::read_to_string(&file).unwrap();
    assert!(saved.contains("It broke.") && !saved.contains("secret"));
    std::fs::remove_file(file).unwrap();
}

#[tokio::test]
async fn shows_alerts_and_why_they_cant_be_sent() {
    let (telegram, url) = Telegram::start().await;
    let fake = Arc::new(Fake::default());
    let api = api(Some(watch(&url, None, &fake).await)).await;
    let nothing = json!({ "alerts": [], "past": [], "telegram": "unused" });
    assert_eq!(api("GET", "alerts", READ_KEY).await, (200, nothing));
    assert_eq!(api("POST", "alerts/test", READ_KEY).await.0, 403);
    assert_eq!(api("GET", "alerts/test", KEY).await.0, 405);
    assert_eq!(api("POST", "alerts", KEY).await.0, 405);
    assert_eq!(api("POST", "alerts/test", KEY).await.0, 200);
    assert!(telegram.message(1).await.contains("Proxy: this is a test"));
    assert_eq!(api("GET", "alerts", KEY).await.1["telegram"], "ok");

    // Something like a proxy could repeat the request.
    let answer = json!({ "ok": false, "description": format!("Unauthorized: bot{TOKEN}") });
    for (status, answer, expected) in [
        (401, answer.to_string(), "Unauthorized: bot..."),
        (502, "<html>".into(), "502"),
        (302, String::new(), "302"),
        (200, "{}".into(), "refuses it"),
    ] {
        telegram.refuse(status, &answer);
        let (status, body) = api("POST", "alerts/test", KEY).await;
        let reason = body["error"].as_str().unwrap();
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(reason.contains(expected), "{expected:?} not in {reason:?}");
        assert!(!reason.contains("secret"), "{reason}");
    }

    // It is known here at once, and sent when that works again.
    *fake.problem.lock().unwrap() = Some("It broke.");
    until(|| *telegram.refused.lock().unwrap() >= 6).await;
    let overview = api("GET", "alerts", KEY).await.1;
    assert_eq!(overview["telegram"], "failing");
    assert_eq!(overview["alerts"][0]["text"], "It broke.");
    assert_eq!(telegram.texts().len(), 1);
    *telegram.refusal.lock().unwrap() = None;
    assert!(telegram.message(2).await.contains("It broke."));
    // After the answer has arrived
    fake.rounds(2).await;
    assert_eq!(api("GET", "alerts", KEY).await.1["telegram"], "ok");
}

#[tokio::test]
async fn doesnt_show_the_token_without_a_connection() {
    let (_reserved, down) = closed_port();
    let url = format!("http://{down}");
    let api = api(Some(alerts(&url, None))).await;
    let (status, body) = api("POST", "alerts/test", KEY).await;
    assert_eq!(status, 502);
    assert!(!body.to_string().contains("secret"), "{body}");
}

#[tokio::test]
async fn works_without_telegram() {
    let fake = Arc::new(Fake::default());
    *fake.problem.lock().unwrap() = Some("It broke.");
    let alerts = Alerts::new(config::Alerts::default(), INTERVAL).unwrap();
    let alerts = Arc::new(alerts);
    alerts.watch(fake.clone());
    alerts.clone().start().await.unwrap();
    let with = api(Some(alerts)).await;
    fake.rounds(4).await;
    let overview = with("GET", "alerts", KEY).await.1;
    assert_eq!(overview["alerts"][0]["id"], "fake");
    assert_eq!(overview["telegram"], "off");
    assert_eq!(with("POST", "alerts/test", KEY).await.0, 409);

    let without = api(None).await;
    assert_eq!(without("GET", "alerts", KEY).await.0, 404);
    assert_eq!(without("POST", "alerts/test", KEY).await.0, 404);
}

/// Asks the proxy for a site, from this address.
async fn visit(proxy: SocketAddr, from: [u8; 4], site: &str) {
    let mut client = rustls::ClientConnection::new(
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        ),
        ServerName::try_from(site.to_owned()).unwrap(),
    )
    .unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind((from, 0).into()).unwrap();
    let mut stream = socket.connect(proxy).await.unwrap();
    stream.write_all(&hello).await.unwrap();
    // Until the proxy gives up.
    let reading = stream.read_to_end(&mut hello);
    let _ = timeout(Duration::from_secs(5), reading).await.unwrap();
}

/// The proxy that a route needs is down. Clients without a subscription are
/// served as well with "log", but only the others say something about sites.
#[tokio::test]
async fn notices_routes_that_dont_work() {
    let (_reserved, down) = closed_port();
    let (telegram, url) = Telegram::start().await;
    let tenants = "[tenants]\nzone = 'dns.test'\nmap = '/missing'\nsuspended-map = '/missing'";
    for (tenants, subscribers, problems) in [("", "", 2), (tenants, "subscribers = 'log'", 1)] {
        telegram.messages.lock().unwrap().clear();
        let config = format!(
            "{tenants}\n\
             [listeners.dns]\nprotocol = 'tcp'\naddress = '127.0.0.1:0'\nresolver = 'drop'\n\
             proxy-protocol = true\ntrusted-proxy = ['127.0.0.1']\n\
             [groups.drop]\ntype = 'drop'\n\
             [listeners.sni]\nprotocol = 'sni-proxy'\naddress = '127.0.0.1:0'\n{subscribers}\n\
             routes = [{{ names = ['.test'], servers = ['socks5://me:password@{down}'] }}]"
        );
        let mut pipeline = build(Config::parse(&config).unwrap()).unwrap();
        let fake = Arc::new(Fake::default());
        let alerts = alerts(&url, None);
        alerts.watch(fake.clone());
        let proxy = pipeline.sni_proxies.pop().unwrap();
        let proxy = proxy.with_alerts(&alerts, vec!["through-socks".into()]);
        let proxy = proxy.bind().await.unwrap();
        let address = proxy.local_addrs().unwrap()[0];
        tokio::spawn(proxy.serve(CancellationToken::new()));
        for number in 0..6 {
            visit(
                address,
                [127, 0, 0, 10 + number],
                &format!("shop{number}.test"),
            )
            .await;
        }
        alerts.clone().start().await.unwrap();
        let text = telegram.message(1).await;
        assert_eq!(text.matches("- ").count(), problems, "{text}");
        let expected = format!("The server {down} of the route \"through-socks\" of \"sni\"");
        assert!(text.contains(&expected), "{text}");
        for private in ["shop", "127.0.0.10", "password"] {
            assert!(!text.contains(private), "{text}");
        }
        fake.rounds(20).await;
        assert_eq!(telegram.texts().len(), 1);
    }
}
