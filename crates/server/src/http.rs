//! DNS over HTTPS (RFC 8484), for every version of HTTP.

use std::convert::Infallible;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderValue};
use hyper::http::request::Parts;
use hyper::http::uri::Authority;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ipnet::IpNet;
use rdns_core::ClientInfo;
use rdns_core::metrics::{Counter, Metrics};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;

use crate::listener::{Channel, Listener, accept};
use crate::odoh::Odoh;

pub(crate) const DNS_MESSAGE: &str = "application/dns-message";
/// The longest DNS message.
pub(crate) const MAX_BODY: usize = u16::MAX as usize;
const BODY_TIMEOUT: Duration = Duration::from_secs(5);
/// Time to finish the requests of a connection that is being closed.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Http {
    /// Reverse proxies whose `X-Forwarded-For` header is believed.
    trusted_proxy: Option<IpNet>,
    /// If set, only some paths exist, and they are for oblivious DNS.
    odoh: Option<Odoh>,
    get: Counter,
    post: Counter,
}

impl Http {
    pub fn new(id: &str, trusted_proxy: Option<IpNet>, metrics: &Metrics) -> Self {
        Self {
            trusted_proxy,
            odoh: None,
            get: metrics.counter(&format!("listener.{id}.get")),
            post: metrics.counter(&format!("listener.{id}.post")),
        }
    }

    pub fn oblivious(id: &str, odoh: Odoh, metrics: &Metrics) -> Self {
        Self {
            odoh: Some(odoh),
            ..Self::new(id, None, metrics)
        }
    }

    pub(crate) fn is_oblivious(&self) -> bool {
        self.odoh.is_some()
    }

    /// Serves HTTP/1.1 or HTTP/2.
    pub(crate) async fn connection(
        listener: &Arc<Listener>,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        client: ClientInfo,
        shutdown: CancellationToken,
    ) -> io::Result<()> {
        let limits = &listener.limits;
        let activity = Activity::default();
        let client = Arc::new(client);
        let service = service_fn(|request: Request<Incoming>| {
            let (listener, client) = (listener.clone(), client.clone());
            let busy = activity.start();
            async move {
                let (head, body) = request.into_parts();
                let body = Limited::new(body, MAX_BODY).collect();
                let response = match timeout(BODY_TIMEOUT, body).await {
                    Ok(Ok(body)) => respond(&listener, &head, body.to_bytes(), &client).await,
                    Ok(Err(_)) => status(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => status(StatusCode::REQUEST_TIMEOUT),
                };
                drop(busy);
                Ok::<_, Infallible>(response.map(Full::new))
            }
        });
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(limits.session_idle);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(limits.concurrent_queries as u32);
        let connection = builder.serve_connection(TokioIo::new(stream), service);
        tokio::pin!(connection);
        loop {
            let idle = activity.idle_since().map(|at| at + limits.session_idle);
            // While requests are running, look again later.
            let wake = idle.unwrap_or_else(|| Instant::now() + limits.session_idle);
            tokio::select! {
                result = connection.as_mut() => return result.map_err(io::Error::other),
                () = shutdown.cancelled() => break,
                () = sleep_until(wake) => {
                    let idle = activity.idle_since();
                    if idle.is_some_and(|at| at.elapsed() >= limits.session_idle) {
                        break;
                    }
                }
            }
        }
        connection.as_mut().graceful_shutdown();
        let closed = timeout(CLOSE_TIMEOUT, connection).await?;
        closed.map_err(io::Error::other)
    }

    pub(crate) fn trusts(&self, peer: IpAddr) -> bool {
        self.trusted_proxy.is_some_and(|net| net.contains(&peer))
    }

    /// The client behind a trusted proxy. Only the last address was added by
    /// that proxy, the client can make up all others.
    fn forwarded_for(&self, peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
        if !self.trusts(peer) {
            return None;
        }
        let last = headers.get_all("x-forwarded-for").iter().next_back()?;
        let address = last.to_str().ok()?.rsplit(',').next()?.trim();
        let address: IpAddr = address.parse().ok()?;
        let address = address.to_canonical();
        (!address.is_loopback()).then_some(address)
    }
}

/// Answers a request.
pub(crate) async fn respond(
    listener: &Listener,
    head: &Parts,
    body: Bytes,
    client: &ClientInfo,
) -> Response<Bytes> {
    let http = listener.transport.http().expect("only called for HTTP");
    if listener.tenants.is_some() && !is_for(head, client.server_name.as_deref()) {
        listener.metrics.errors.inc("misdirected");
        return status(StatusCode::MISDIRECTED_REQUEST);
    }
    match &http.odoh {
        Some(odoh) => odoh.respond(listener, head, body, client).await,
        None => resolve(listener, http, head, body, client).await,
    }
}

/// Answers a DNS query, whatever the path is.
pub(crate) async fn resolve(
    listener: &Listener,
    http: &Http,
    head: &Parts,
    body: Bytes,
    client: &ClientInfo,
) -> Response<Bytes> {
    let wire = match head.method {
        Method::GET => {
            http.get.inc();
            let query = head.uri.query().unwrap_or_default();
            let value = query.split('&').find_map(|p| p.strip_prefix("dns="));
            match value.map(|v| URL_SAFE_NO_PAD.decode(v)) {
                Some(Ok(wire)) => wire.into(),
                _ => return status(StatusCode::BAD_REQUEST),
            }
        }
        Method::POST => {
            http.post.inc();
            body
        }
        _ => {
            listener.metrics.errors.inc("httpmethod");
            return status(StatusCode::METHOD_NOT_ALLOWED);
        }
    };
    let Ok(query) = accept(&wire) else {
        listener.metrics.errors.inc("unpack");
        return status(StatusCode::BAD_REQUEST);
    };
    let mut client = client.clone();
    client.http_path = Some(head.uri.path().into());
    if let Some(ip) = http.forwarded_for(client.source_ip, &head.headers) {
        client.source_ip = ip;
    }
    let answer = listener.respond(&query, &client, Channel::Encrypted).await;
    let Some(wire) = answer else {
        return status(StatusCode::FORBIDDEN);
    };
    content(wire.into(), DNS_MESSAGE)
}

pub(crate) fn content(body: Bytes, media_type: &'static str) -> Response<Bytes> {
    let mut response = Response::new(body);
    let media_type = HeaderValue::from_static(media_type);
    response.headers_mut().insert(CONTENT_TYPE, media_type);
    response
}

/// Whether a request is for the server that the client asked for in TLS. With
/// a certificate for all tenants, a client may use the connection of one of
/// them for another, unless it is told not to.
fn is_for(head: &Parts, server_name: Option<&str>) -> bool {
    let host = match head.uri.host() {
        Some(host) => Some(host.to_owned()),
        None => head.headers.get(HOST).map(|value| {
            let authority = Authority::try_from(value.as_bytes());
            authority.map_or_else(|_| String::new(), |a| a.host().to_owned())
        }),
    };
    // The server name counts if there is nothing to compare it with.
    host.is_none_or(|host| server_name.is_some_and(|name| name.eq_ignore_ascii_case(&host)))
}

pub(crate) fn status(code: StatusCode) -> Response<Bytes> {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = code;
    response
}

/// Knows since when a connection has no requests.
#[derive(Clone)]
struct Activity(Arc<Mutex<(usize, Instant)>>);

impl Default for Activity {
    fn default() -> Self {
        Self(Arc::new(Mutex::new((0, Instant::now()))))
    }
}

impl Activity {
    fn start(&self) -> Busy {
        self.0.lock().unwrap().0 += 1;
        Busy(self.clone())
    }

    fn idle_since(&self) -> Option<Instant> {
        let (running, since) = *self.0.lock().unwrap();
        (running == 0).then_some(since)
    }
}

struct Busy(Activity);

impl Drop for Busy {
    fn drop(&mut self) {
        let mut state = self.0.0.lock().unwrap();
        state.0 -= 1;
        state.1 = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn believes_only_trusted_proxies() {
        let trusted = Some("10.0.0.0/8".parse().unwrap());
        let http = Http::new("test", trusted, &Metrics::default());
        for (peer, values, expected) in [
            ("10.0.0.1", &["192.0.2.1"][..], Some("192.0.2.1")),
            ("10.0.0.1", &["6.6.6.6, 192.0.2.1"], Some("192.0.2.1")),
            ("10.0.0.1", &["6.6.6.6", "192.0.2.1"], Some("192.0.2.1")),
            ("10.0.0.1", &["127.0.0.1"], None),
            ("10.0.0.1", &["unknown"], None),
            ("10.0.0.1", &[], None),
            ("192.0.2.9", &["192.0.2.1"], None),
        ] {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append("x-forwarded-for", HeaderValue::from_static(value));
            }
            let found = http.forwarded_for(peer.parse().unwrap(), &headers);
            assert_eq!(found, expected.map(|e| e.parse().unwrap()), "{values:?}");
        }
    }
}
