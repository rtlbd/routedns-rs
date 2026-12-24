//! DNS over HTTPS (RFC 8484), with HTTP/1.1, HTTP/2 or HTTP/3.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use hickory_proto::op::Message;
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, pad};
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use reqwest::{Method, Request, Url};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::quic::{CloseIfSilent, Connector};
use crate::{PADDING_BLOCK, Stats};

const DNS_MESSAGE: HeaderValue = HeaderValue::from_static("application/dns-message");
const MAX_BODY: usize = u16::MAX as usize;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// A connection without a sign of life is given up after both of these.
const PING_INTERVAL: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

pub struct HttpsOptions {
    /// It may end in `{?dns}`, which is where the query goes with GET.
    pub url: String,
    /// Address to use instead of looking up the host.
    pub bootstrap: Option<IpAddr>,
    pub method: HttpMethod,
    pub timeout: Duration,
    pub idle_timeout: Option<Duration>,
    /// The protocol names are added to it.
    pub tls: Arc<rustls::ClientConfig>,
    /// Use HTTP/3.
    pub quic: bool,
}

/// A resolver that forwards queries to one server.
pub struct HttpsClient {
    id: String,
    method: HttpMethod,
    timeout: Duration,
    server: Server,
    stats: Stats,
}

/// Sends requests to one server.
pub(crate) struct Server {
    pub(crate) url: Url,
    transport: Transport,
}

enum Transport {
    Tcp(reqwest::Client),
    Quic(Box<Http3>),
}

/// The name for the metrics, and what happened.
pub(crate) type Failure = (String, String);

impl Server {
    pub(crate) fn new(options: &HttpsOptions) -> anyhow::Result<Self> {
        let text = options.url.strip_suffix("{?dns}").unwrap_or(&options.url);
        ensure!(
            !text.contains('{'),
            "the only template that is supported is {{?dns}} at the end"
        );
        let url: Url = text
            .parse()
            .with_context(|| format!("invalid URL {text:?}"))?;
        let host = match (url.scheme(), url.host_str()) {
            ("https", Some(host)) => host.trim_matches(['[', ']']).to_owned(),
            ("http", Some(host)) if !options.quic => host.to_owned(),
            _ => bail!("invalid URL {text:?}"),
        };
        let mut tls = rustls::ClientConfig::clone(&options.tls);
        let idle = options.idle_timeout.unwrap_or(IDLE_TIMEOUT);
        let transport = if options.quic {
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let address = options.bootstrap.map(|ip| ip.to_string());
            let port = url.port_or_known_default().expect("https has one");
            Transport::Quic(Box::new(Http3 {
                connector: Connector::new(
                    address.unwrap_or_else(|| host.clone()),
                    port,
                    host,
                    tls,
                    idle,
                )?,
                current: Mutex::new(None),
            }))
        } else {
            tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let mut client = reqwest::Client::builder()
                .tls_backend_preconfigured(tls)
                .redirect(reqwest::redirect::Policy::none())
                .pool_idle_timeout(idle)
                .http2_keep_alive_interval(PING_INTERVAL)
                .http2_keep_alive_timeout(PING_TIMEOUT);
            if let Some(ip) = options.bootstrap {
                // Port 0 stands for that of the URL. A proxy from the environment
                // would look up the host itself.
                client = client.resolve(&host, SocketAddr::new(ip, 0)).no_proxy();
            }
            Transport::Tcp(client.build()?)
        };
        Ok(Self { url, transport })
    }

    pub(crate) fn post(&self, body: Vec<u8>, media_type: HeaderValue) -> Request {
        let mut request = Request::new(Method::POST, self.url.clone());
        let len = body.len();
        *request.body_mut() = Some(body.into());
        let headers = request.headers_mut();
        // Nothing else adds it for HTTP/3.
        headers.insert(CONTENT_LENGTH, len.into());
        headers.insert(CONTENT_TYPE, media_type.clone());
        headers.insert(ACCEPT, media_type);
        request
    }

    /// The body of the response, if the request succeeded.
    pub(crate) async fn exchange(&self, request: Request) -> Result<Vec<u8>, Failure> {
        let method = request.method().to_string();
        let fail = |error: anyhow::Error| (method.clone(), format!("{error:#}"));
        match &self.transport {
            Transport::Tcp(client) => {
                let result = client.execute(request).await;
                let mut response = result.map_err(|e| fail(e.into()))?;
                check_status(response.status().as_u16())?;
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|e| read(&e))? {
                    extend(&mut body, &chunk)?;
                }
                Ok(body)
            }
            Transport::Quic(http) => {
                // The server may close a connection just as it is used again.
                let mut result = http.exchange(&request).await;
                if let Err(None) = result {
                    result = http.exchange(&request).await;
                }
                result.map_err(|failure| {
                    failure.unwrap_or_else(|| fail(anyhow::anyhow!("connection closed")))
                })
            }
        }
    }
}

impl HttpsClient {
    /// Doesn't connect yet.
    pub fn new(
        id: impl Into<String>,
        options: HttpsOptions,
        metrics: &Metrics,
    ) -> anyhow::Result<Self> {
        let id = id.into();
        Ok(Self {
            stats: Stats::new(&id, metrics),
            id,
            method: options.method,
            timeout: options.timeout,
            server: Server::new(&options)?,
        })
    }

    fn request(&self, wire: Vec<u8>) -> Request {
        match self.method {
            HttpMethod::Get => {
                let mut url = self.server.url.clone();
                let value = URL_SAFE_NO_PAD.encode(wire);
                url.query_pairs_mut().append_pair("dns", &value);
                let mut request = Request::new(Method::GET, url);
                request.headers_mut().insert(ACCEPT, DNS_MESSAGE);
                request
            }
            HttpMethod::Post => self.server.post(wire, DNS_MESSAGE),
        }
    }
}

fn read(error: &dyn std::fmt::Display) -> Failure {
    ("read".into(), error.to_string())
}

fn extend(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), Failure> {
    if body.len() + chunk.len() > MAX_BODY {
        return Err(read(&"response is too long"));
    }
    body.extend(chunk);
    Ok(())
}

fn check_status(status: u16) -> Result<(), Failure> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let error = format!("server answered with HTTP status {status}");
    Err((format!("http{status}"), error))
}

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct Http3 {
    connector: Connector,
    current: Mutex<Option<(quinn::Connection, SendRequest)>>,
}

impl Http3 {
    /// The current connection, or a new one. Others wait while it is opened.
    async fn connection(&self) -> anyhow::Result<(quinn::Connection, SendRequest)> {
        let mut current = self.current.lock().await;
        if let Some(open) = &*current
            && open.0.close_reason().is_none()
        {
            return Ok(open.clone());
        }
        *current = None;
        let connection = self.connector.connect(false).await?.connection;
        let transport = h3_quinn::Connection::new(connection.clone());
        let (mut driver, requests) = h3::client::new(transport).await?;
        tokio::spawn(async move { driver.wait_idle().await });
        let open = (connection, requests);
        *current = Some(open.clone());
        Ok(open)
    }

    /// `None` as the error if the connection was lost.
    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, Option<Failure>> {
        let (connection, mut requests) = self.connection().await.map_err(|e| {
            Some((
                request.method().to_string(),
                format!("can't connect: {e:#}"),
            ))
        })?;
        let watchdog = CloseIfSilent::new(&connection);
        let result = ask(&mut requests, request).await;
        watchdog.finished();
        match result {
            Err(_) if connection.close_reason().is_some() => Err(None),
            result => result.map_err(Some),
        }
    }
}

async fn ask(requests: &mut SendRequest, request: &Request) -> Result<Vec<u8>, Failure> {
    let fail = |error: h3::error::StreamError| (request.method().to_string(), error.to_string());
    let mut head = http::Request::new(());
    *head.method_mut() = request.method().clone();
    *head.uri_mut() = request.url().as_str().parse().expect("is a valid URL");
    *head.headers_mut() = request.headers().clone();
    let mut stream = requests.send_request(head).await.map_err(fail)?;
    if let Some(body) = request.body().and_then(|body| body.as_bytes()) {
        let body = Bytes::copy_from_slice(body);
        stream.send_data(body).await.map_err(fail)?;
    }
    stream.finish().await.map_err(fail)?;
    let response = stream.recv_response().await.map_err(fail)?;
    check_status(response.status().as_u16())?;
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.map_err(|e| read(&e))? {
        extend(&mut body, &chunk.copy_to_bytes(chunk.remaining()))?;
    }
    Ok(body)
}

#[async_trait]
impl Resolver for HttpsClient {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let started = Instant::now();
        let fail = |error: String| ResolveError(format!("{}: {error}", self.id));
        let mut outgoing = query.clone();
        // Requests tell queries apart, and equal ones should look the same.
        outgoing.metadata.id = 0;
        pad(&mut outgoing, PADDING_BLOCK);
        let wire = outgoing.to_vec().map_err(|e| fail(e.to_string()))?;
        self.stats.queries.inc();
        let request = self.request(wire);
        let wire = match timeout(self.timeout, self.server.exchange(request)).await {
            Ok(result) => result.map_err(|(name, error)| {
                self.stats.errors.inc(&name);
                fail(error)
            })?,
            Err(_) => {
                self.stats.errors.inc("querytimeout");
                return Err(fail("query timed out".into()));
            }
        };
        let response = self.stats.response(&wire, query).map_err(fail)?;
        client.trace.upstream(&self.id, started.elapsed());
        Ok(Answer::Upstream(UpstreamAnswer::new(response)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(url: &str, method: HttpMethod, quic: bool) -> anyhow::Result<HttpsClient> {
        let options = HttpsOptions {
            url: url.into(),
            bootstrap: None,
            method,
            timeout: Duration::from_secs(1),
            idle_timeout: None,
            tls: crate::tls_config(None, None).unwrap(),
            quic,
        };
        HttpsClient::new("up", options, &Metrics::default())
    }

    #[test]
    fn builds_requests() {
        for url in ["https://dns.test/q", "https://dns.test/q{?dns}"] {
            let get = client(url, HttpMethod::Get, false).unwrap();
            let request = get.request(vec![0xfb, 0xff, 1, 2]);
            assert_eq!(request.url().as_str(), "https://dns.test/q?dns=-_8BAg");
            assert!(request.body().is_none());
            let post = client(url, HttpMethod::Post, false).unwrap();
            let request = post.request(vec![1, 2]);
            assert_eq!(request.url().as_str(), "https://dns.test/q");
            assert_eq!(request.headers()[CONTENT_TYPE], "application/dns-message");
            assert_eq!(request.headers()[CONTENT_LENGTH], "2");
        }
    }

    #[tokio::test]
    async fn rejects_unusable_urls() {
        for (url, quic) in [
            ("dns.test", false),
            ("ftp://dns.test/", false),
            ("https://dns.test/{path}", false),
            ("http://dns.test/", true),
        ] {
            assert!(client(url, HttpMethod::Post, quic).is_err(), "{url}");
        }
    }
}
