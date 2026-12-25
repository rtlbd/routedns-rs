//! Serves the metrics, where RouteDNS has them: `/routedns/vars`. It can also
//! reset the device lock, like the control port of HAProxy, and serve the API
//! of the admin panel.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use rdns_core::TenantId;
use rdns_core::metrics::Metrics;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::control::{Control, PREFIX};
use crate::device_lock::DeviceLock;
use crate::listener::accept_stream;
use crate::panel::{self, Body, Panel};
use crate::tls::TlsFiles;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Also ends connections that are kept open without requests.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

pub struct AdminListener {
    pub id: String,
    pub address: SocketAddr,
    pub allowed_net: Vec<IpNet>,
    pub tls: Option<TlsFiles>,
    pub metrics: Arc<Metrics>,
    pub reset: Option<DeviceReset>,
    pub control: Option<Control>,
    pub panel: Option<Arc<Panel>>,
}

/// Lets those who know the token free the devices of a tenant.
#[derive(Clone)]
pub struct DeviceReset {
    pub lock: Arc<DeviceLock>,
    pub token: String,
}

/// An admin listener that is ready to accept connections.
pub struct Bound {
    listener: AdminListener,
    socket: tokio::net::TcpListener,
    tls: Option<TlsAcceptor>,
}

impl AdminListener {
    pub async fn bind(self) -> anyhow::Result<Bound> {
        let config = self.tls.as_ref().map(|tls| tls.load(&[])).transpose()?;
        let tls = config.map(|config| TlsAcceptor::from(Arc::new(config)));
        let socket = tokio::net::TcpListener::bind(self.address).await?;
        Ok(Bound {
            listener: self,
            socket,
            tls,
        })
    }
}

impl Bound {
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn serve(self, shutdown: CancellationToken) {
        let AdminListener {
            id,
            address,
            allowed_net,
            metrics,
            reset,
            control,
            panel,
            ..
        } = self.listener;
        let state = Arc::new(State {
            metrics,
            reset,
            control,
            panel,
        });
        info!(listener = %id, %address, tls = self.tls.is_some(), "serving metrics");
        while let Some((stream, peer)) = accept_stream(&id, &self.socket, &shutdown).await {
            let ip = peer.ip().to_canonical();
            if !allowed_net.is_empty() && !allowed_net.iter().any(|net| net.contains(&ip)) {
                debug!(listener = %id, %peer, "client is not allowed");
                continue;
            }
            let (tls, state) = (self.tls.clone(), state.clone());
            tokio::spawn(async move {
                if let Err(error) = connection(stream, tls, ip, state).await {
                    debug!(%peer, "admin connection failed: {error:#}");
                }
            });
        }
    }
}

struct State {
    metrics: Arc<Metrics>,
    reset: Option<DeviceReset>,
    control: Option<Control>,
    panel: Option<Arc<Panel>>,
}

async fn connection(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    peer: IpAddr,
    state: Arc<State>,
) -> anyhow::Result<()> {
    match tls {
        None => http(stream, peer, state).await,
        Some(tls) => {
            let stream = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await??;
            http(stream, peer, state).await
        }
    }
}

async fn http(
    stream: impl AsyncRead + AsyncWrite + Unpin + 'static,
    peer: IpAddr,
    state: Arc<State>,
) -> anyhow::Result<()> {
    let service = service_fn(|request| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(respond(request, peer, &state).await) }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}

async fn respond(request: Request<Incoming>, peer: IpAddr, state: &State) -> Response<Body> {
    let has_key = request.headers().contains_key("x-api-key");
    if let Some(panel) = &state.panel
        && (state.control.is_none() || !has_key)
    {
        let (method, uri) = (request.method(), request.uri());
        if let Some(response) = panel.respond(method, uri, request.headers()).await {
            return response;
        }
    }
    if let Some(control) = &state.control
        && request.uri().path().starts_with(PREFIX)
    {
        let (status, body) = control.respond(request, peer).await;
        let mut response = json(status, &body);
        let no_store = hyper::header::HeaderValue::from_static("no-store");
        response.headers_mut().insert(CACHE_CONTROL, no_store);
        return response;
    }
    if let Some(reset) = &state.reset
        && let Some(tenant) = reset_path(request.uri().path())
    {
        return reset.respond(&request, tenant);
    }
    let error = |status| {
        let mut response = Response::new(panel::full(String::new()));
        *response.status_mut() = status;
        response
    };
    if request.uri().path() != "/routedns/vars" {
        return error(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::GET {
        return error(StatusCode::METHOD_NOT_ALLOWED);
    }
    json(StatusCode::OK, &state.metrics.to_json())
}

pub(crate) fn json(status: StatusCode, body: &Value) -> Response<Body> {
    let mut response = Response::new(panel::full(body.to_string()));
    let json = hyper::header::HeaderValue::from_static("application/json; charset=utf-8");
    response.headers_mut().insert(CONTENT_TYPE, json);
    *response.status_mut() = status;
    response
}

/// The tenant whose devices a request for this path is about.
fn reset_path(path: &str) -> Option<&str> {
    path.strip_prefix("/internal/v1/tenant/")?
        .strip_suffix("/device-lock/reset")
}

impl DeviceReset {
    /// The same answers as from HAProxy.
    fn respond(&self, request: &Request<Incoming>, tenant: &str) -> Response<Body> {
        let error = |status, text: &str| json(status, &json!({ "error": text }));
        if request.method() != Method::POST {
            return error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        let token = request.headers().get("x-internal-token");
        if !token.is_some_and(|token| is_same(token.as_bytes(), self.token.as_bytes())) {
            return error(StatusCode::FORBIDDEN, "forbidden");
        }
        let Some(tenant) = TenantId::new(tenant) else {
            return error(StatusCode::NOT_FOUND, "not found");
        };
        let mut addresses = self.lock.reset(&tenant);
        let cleared = addresses.len();
        addresses.sort();
        addresses.dedup();
        info!(tenant = tenant.as_str(), cleared, "device lock reset");
        let body = json!({
            "status": "ok",
            "tenant": tenant.as_str(),
            "slots_cleared": cleared,
            "ips": addresses,
        });
        json(StatusCode::OK, &body)
    }
}

/// Takes the same time wherever the first difference is.
pub(crate) fn is_same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}
