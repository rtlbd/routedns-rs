//! Oblivious DNS over HTTPS (RFC 9230): a client, and the part of a proxy that
//! talks to targets.
//!
//! The target, which answers queries, only sees the address of the proxy. The
//! proxy only sees encrypted messages.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use hickory_proto::op::Message;
use ipnet::IpNet;
use odoh_rs::{
    ODOH_VERSION, ObliviousDoHConfigContents, ObliviousDoHMessage, ObliviousDoHMessagePlaintext,
    compose, decrypt_response, encrypt_query, parse,
};
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, pad};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use reqwest::{Method, Request, Url};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout};
use tracing::{debug, warn};

use crate::https::{Failure, Server};
use crate::{HttpsOptions, PADDING_BLOCK, Stats};

pub const MEDIA_TYPE: &str = odoh_rs::ODOH_HTTP_HEADER;
/// Where targets publish their public key.
pub const CONFIG_PATH: &str = "/.well-known/odohconfigs";
/// How long the key of a target is used before asking for it again.
const KEY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Time for the target to answer a proxy.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE: usize = u16::MAX as usize;

pub struct OdohOptions {
    pub target: String,
    /// What the target would publish, or else it is asked.
    pub target_config: Option<Vec<u8>>,
    /// For asking the target if there is a proxy. It has no certificate, which
    /// would tell the target who the client is.
    pub target_tls: Arc<rustls::ClientConfig>,
    /// Without a proxy, queries go to the target itself.
    pub proxied: bool,
    /// For the server that queries are sent to, except for the method.
    pub http: HttpsOptions,
}

/// A resolver that sends encrypted queries through a proxy.
pub struct OdohClient {
    id: String,
    timeout: Duration,
    server: Server,
    key: Key,
    stats: Stats,
}

enum Key {
    Fixed(ObliviousDoHConfigContents),
    Published {
        url: Box<Url>,
        /// The proxy can't be asked for it.
        target: Option<Box<Server>>,
        current: Mutex<Option<(ObliviousDoHConfigContents, Instant)>>,
    },
}

impl OdohClient {
    /// Doesn't connect yet.
    pub fn new(
        id: impl Into<String>,
        options: OdohOptions,
        metrics: &Metrics,
    ) -> anyhow::Result<Self> {
        let id = id.into();
        let target: Url = options
            .target
            .parse()
            .with_context(|| format!("invalid target {:?}", options.target))?;
        ensure!(
            target.scheme() == "https" && target.host_str().is_some() && target.query().is_none(),
            "target has to be a URL like https://dns.example/dns-query"
        );
        let mut server = Server::new(&options.http)?;
        if options.proxied {
            let host = target.host_str().expect("checked above");
            let host = match target.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            };
            server
                .url
                .query_pairs_mut()
                .append_pair("targethost", &host)
                .append_pair("targetpath", target.path());
        }
        let key = if let Some(config) = options.target_config {
            Key::Fixed(read_key(&config).context("target-config")?)
        } else {
            let mut url = target;
            url.set_path(CONFIG_PATH);
            let direct = || {
                Server::new(&HttpsOptions {
                    url: options.target.clone(),
                    bootstrap: None,
                    tls: options.target_tls.clone(),
                    quic: false,
                    ..options.http
                })
            };
            Key::Published {
                url: url.into(),
                target: options.proxied.then(direct).transpose()?.map(Box::new),
                current: Mutex::new(None),
            }
        };
        Ok(Self {
            stats: Stats::new(&id, metrics),
            id,
            timeout: options.http.timeout,
            server,
            key,
        })
    }

    /// The key of the target. If `old` is still the current one, it asks for
    /// another.
    async fn key(
        &self,
        old: Option<&ObliviousDoHConfigContents>,
    ) -> Result<ObliviousDoHConfigContents, Failure> {
        let (url, target, current) = match &self.key {
            Key::Fixed(key) => return Ok(key.clone()),
            Key::Published {
                url,
                target,
                current,
            } => (url, target, current),
        };
        // Other queries wait while one of them asks.
        let mut current = current.lock().await;
        if let Some((key, since)) = &*current
            && since.elapsed() < KEY_TTL
            && old != Some(key)
        {
            return Ok(key.clone());
        }
        let server = target.as_deref().unwrap_or(&self.server);
        let request = Request::new(Method::GET, Url::clone(url));
        let result = match server.exchange(request).await {
            Ok(body) => read_key(&body).map_err(|error| error.to_string()),
            Err((_, error)) => Err(error),
        };
        match result {
            Ok(key) => {
                debug!(client = %self.id, %url, "got the key of the target");
                *current = Some((key.clone(), Instant::now()));
                Ok(key)
            }
            Err(error) => {
                if old.is_none()
                    && let Some((key, _)) = &*current
                {
                    warn!(client = %self.id, %url, error, "can't renew the key of the target");
                    return Ok(key.clone());
                }
                let error = format!("can't get the key of the target from {url}: {error}");
                Err(("key".into(), error))
            }
        }
    }

    async fn exchange(&self, wire: &[u8]) -> Result<Bytes, Failure> {
        let key = self.key(None).await?;
        match self.exchange_with(&key, wire).await {
            // The target has another key now.
            Err((name, _)) if name == "http401" && matches!(self.key, Key::Published { .. }) => {
                let key = self.key(Some(&key)).await?;
                self.exchange_with(&key, wire).await
            }
            result => result,
        }
    }

    async fn exchange_with(
        &self,
        key: &ObliviousDoHConfigContents,
        wire: &[u8],
    ) -> Result<Bytes, Failure> {
        let fail = |name: &str| {
            let name = name.to_owned();
            move |error: odoh_rs::Error| (name, format!("ODoH: {error}"))
        };
        let query = ObliviousDoHMessagePlaintext::new(wire, 0);
        let (message, secret) =
            encrypt_query(&query, key, &mut rand::rng()).map_err(fail("encrypt"))?;
        let message = compose(&message).map_err(fail("encrypt"))?;
        let media_type = HeaderValue::from_static(MEDIA_TYPE);
        let request = self.server.post(message.to_vec(), media_type);
        let mut body = Bytes::from(self.server.exchange(request).await?);
        let response: ObliviousDoHMessage = parse(&mut body).map_err(fail("decode"))?;
        let response = decrypt_response(&query, &response, secret).map_err(fail("decrypt"))?;
        Ok(response.into_msg())
    }
}

/// The first key that is supported.
fn read_key(configs: &[u8]) -> anyhow::Result<ObliviousDoHConfigContents> {
    let (len, mut rest) = configs.split_first_chunk::<2>().context("is too short")?;
    ensure!(
        rest.len() == usize::from(u16::from_be_bytes(*len)),
        "has the wrong length"
    );
    // The library fails if it doesn't know one of them.
    while let Some((head, contents)) = rest.split_first_chunk::<4>() {
        let version = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[2], head[3]]).into();
        let (mut contents, next) = contents.split_at_checked(len).context("is too short")?;
        rest = next;
        if version == ODOH_VERSION
            && let Ok(key) = parse(&mut contents)
        {
            return Ok(key);
        }
    }
    bail!("has no supported ODoH key")
}

#[async_trait]
impl Resolver for OdohClient {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let started = Instant::now();
        let fail = |error: String| ResolveError(format!("{}: {error}", self.id));
        let mut outgoing = query.clone();
        outgoing.metadata.id = 0;
        pad(&mut outgoing, PADDING_BLOCK);
        let wire = outgoing.to_vec().map_err(|e| fail(e.to_string()))?;
        self.stats.queries.inc();
        let wire = match timeout(self.timeout, self.exchange(&wire)).await {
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

/// Forwards encrypted queries to targets that clients choose.
pub struct OdohForwarder {
    client: reqwest::Client,
    /// Hosts, with a port unless it is 443. Empty means all that have a name
    /// and a public address.
    targets: HashSet<String>,
}

/// Why nothing came back from a target.
#[derive(Debug, PartialEq, Eq)]
pub enum ForwardError {
    /// It must not be used.
    Target,
    Failed(String),
}

impl OdohForwarder {
    pub fn new(targets: Vec<String>, tls: &rustls::ClientConfig) -> anyhow::Result<Self> {
        for target in &targets {
            let url = Url::parse(&format!("https://{target}/"));
            let is_host = url.is_ok_and(|url| {
                url.path() == "/" && url.username().is_empty() && url.query().is_none()
            });
            ensure!(is_host, "{target:?} isn't a host");
        }
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FORWARD_TIMEOUT);
        if targets.is_empty() {
            // A proxy from the environment would look up the names itself.
            client = client.dns_resolver(Arc::new(PublicOnly)).no_proxy();
        }
        Ok(Self {
            client: client.build()?,
            targets: targets.iter().map(|t| t.to_ascii_lowercase()).collect(),
        })
    }

    /// The HTTP status of the target, and the body of its response.
    pub async fn forward(
        &self,
        host: &str,
        path: &str,
        body: Bytes,
    ) -> Result<(u16, Bytes), ForwardError> {
        let is_allowed = if self.targets.is_empty() {
            is_name(host)
        } else {
            self.targets.contains(&host.to_ascii_lowercase())
        };
        if !is_allowed {
            return Err(ForwardError::Target);
        }
        let mut url = Url::parse(&format!("https://{host}/")).map_err(|_| ForwardError::Target)?;
        url.set_path(path);
        let request = self.client.post(url).header(CONTENT_TYPE, MEDIA_TYPE);
        let request = request.header("accept", MEDIA_TYPE).body(body);
        let fail = |error: reqwest::Error| {
            // Only the last cause says what went wrong.
            let mut cause: &dyn std::error::Error = &error;
            while let Some(next) = cause.source() {
                cause = next;
            }
            ForwardError::Failed(cause.to_string())
        };
        let mut response = request.send().await.map_err(fail)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(fail)? {
            if body.len() + chunk.len() > MAX_RESPONSE {
                return Err(ForwardError::Failed("response is too long".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, body.into()))
    }
}

/// Whether this is a name with at least two labels, and not an address.
fn is_name(host: &str) -> bool {
    let is_label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let Some((rest, last)) = host.rsplit_once('.') else {
        return false;
    };
    // An address in any notation ends in a number.
    let is_letters = last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic());
    let is_idn = last.len() > 4 && last[..4].eq_ignore_ascii_case("xn--") && is_label(last);
    host.len() <= 253 && (is_letters || is_idn) && rest.split('.').all(is_label)
}

/// Looks up names, but only finds public addresses. Otherwise clients could
/// reach other servers in our own network.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<_> = found.filter(|address| is_public(address.ip())).collect();
            if public.is_empty() {
                let error = format!("{} has no public address", name.as_str());
                return Err(io::Error::other(error).into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

/// The special-purpose addresses of IANA.
static SPECIAL: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/3",
        // Has tunnels, which may lead to an IPv4 address of ours.
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    ]
    .map(|net| net.parse().expect("is valid"))
    .into()
});

/// Whether the address is one in the internet, not in a local network.
pub fn is_public(address: IpAddr) -> bool {
    let address = address.to_canonical();
    if let IpAddr::V6(v6) = address
        && v6.segments()[0] & 0xe000 != 0x2000
    {
        return false;
    }
    !SPECIAL.iter().any(|net| net.contains(&address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_public_addresses() {
        for (address, expected) in [
            ("8.8.8.8", true),
            ("103.127.177.231", true),
            ("2001:4860:4860::8888", true),
            ("2606:4700::1", true),
            ("::ffff:8.8.8.8", true),
            ("127.0.0.1", false),
            ("10.1.2.3", false),
            ("172.31.0.1", false),
            ("192.168.1.1", false),
            ("169.254.169.254", false),
            ("100.100.100.200", false),
            ("0.0.0.0", false),
            ("255.255.255.255", false),
            ("::ffff:10.0.0.1", false),
            ("::1", false),
            ("::", false),
            ("::127.0.0.1", false),
            ("64:ff9b::a00:1", false),
            ("2002:7f00:1::", false),
            ("fd00::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
        ] {
            assert_eq!(is_public(address.parse().unwrap()), expected, "{address}");
        }
    }

    #[test]
    fn knows_names() {
        for (host, expected) in [
            ("dns.example", true),
            ("a-b.dns.example", true),
            ("dns.xn--p1ai", true),
            ("localhost", false),
            ("127.0.0.1", false),
            ("127.1", false),
            ("0x7f.0x1", false),
            ("[::1]", false),
            ("dns.example:80", false),
            ("dns.example.", false),
            ("dns..example", false),
            ("user@dns.example", false),
            ("dns.example/x", false),
            (&format!("{}.example", "a.".repeat(130)), false),
        ] {
            assert_eq!(is_name(host), expected, "{host}");
        }
    }

    #[tokio::test]
    async fn only_reaches_what_is_allowed() {
        let tls = crate::tls_config(None, None).unwrap();
        let open = OdohForwarder::new(vec![], &tls).unwrap();
        let forward = open.forward("localhost", "/", Bytes::new()).await;
        assert_eq!(forward, Err(ForwardError::Target));
        // Has a name, but in our own network
        let error = PublicOnly.resolve("localhost".parse().unwrap()).await;
        let error = error.err().unwrap().to_string();
        assert_eq!(error, "localhost has no public address");

        let limited = OdohForwarder::new(vec!["DNS.example".into()], &tls).unwrap();
        let forward = limited.forward("other.example", "/", Bytes::new()).await;
        assert_eq!(forward, Err(ForwardError::Target));
        for target in ["https://dns.example", "dns.example/x", "a b", ""] {
            assert!(
                OdohForwarder::new(vec![target.into()], &tls).is_err(),
                "{target}"
            );
        }
    }

    #[test]
    fn reads_published_keys() {
        let known = hex(
            "0001002800200001000100201111111111111111111111111111111111111111111111111111111111111111",
        );
        let mut version = known.clone();
        version[0] = 0xff;
        let mut suite = known.clone();
        suite[5] = 0x10;
        let configs = [version, suite, known.clone()].concat();
        let configs = [&(configs.len() as u16).to_be_bytes(), &configs[..]].concat();
        let key = read_key(&configs).unwrap();
        assert_eq!(compose(&key).unwrap(), known[4..]);
        let len = configs.len();
        for invalid in [&[][..], &[0, 0], &configs[..20], &configs[..len - 1]] {
            assert!(read_key(invalid).is_err());
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        let byte = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
        (0..text.len()).step_by(2).map(byte).collect()
    }
}
