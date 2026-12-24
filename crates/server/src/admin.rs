//! Serves the metrics, where RouteDNS has them: `/routedns/vars`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use rdns_core::metrics::Metrics;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Also ends connections that are kept open without requests.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

pub struct AdminListener {
    pub id: String,
    pub address: SocketAddr,
    pub allowed_net: Vec<IpNet>,
    /// Files with the certificate and the key.
    pub tls: Option<(PathBuf, PathBuf)>,
    pub metrics: Arc<Metrics>,
}

/// An admin listener that is ready to accept connections.
pub struct Bound {
    listener: AdminListener,
    socket: tokio::net::TcpListener,
    tls: Option<TlsAcceptor>,
}

impl AdminListener {
    pub async fn bind(self) -> anyhow::Result<Bound> {
        let tls = match &self.tls {
            None => None,
            Some((cert, key)) => {
                let certs = CertificateDer::pem_file_iter(cert)
                    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                    .with_context(|| format!("reading {}", cert.display()))?;
                let key = PrivateKeyDer::from_pem_file(key)
                    .with_context(|| format!("reading {}", key.display()))?;
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let config = rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_no_client_auth()
                    .with_single_cert(certs, key)?;
                Some(TlsAcceptor::from(Arc::new(config)))
            }
        };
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
            ..
        } = self.listener;
        info!(listener = %id, %address, tls = self.tls.is_some(), "serving metrics");
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => return,
                accepted = self.socket.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    error!(listener = %id, %error, "accept failed");
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let ip = peer.ip().to_canonical();
            if !allowed_net.is_empty() && !allowed_net.iter().any(|net| net.contains(&ip)) {
                debug!(listener = %id, %peer, "client is not allowed");
                continue;
            }
            let (tls, metrics) = (self.tls.clone(), metrics.clone());
            tokio::spawn(async move {
                if let Err(error) = connection(stream, tls, metrics).await {
                    debug!(%peer, "admin connection failed: {error:#}");
                }
            });
        }
    }
}

async fn connection(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    metrics: Arc<Metrics>,
) -> anyhow::Result<()> {
    match tls {
        None => http(stream, metrics).await,
        Some(tls) => {
            let stream = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await??;
            http(stream, metrics).await
        }
    }
}

async fn http(
    stream: impl AsyncRead + AsyncWrite + Unpin + 'static,
    metrics: Arc<Metrics>,
) -> anyhow::Result<()> {
    let service = service_fn(|request| {
        let response = respond(&request, &metrics);
        async { Ok::<_, Infallible>(response) }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}

fn respond(request: &Request<Incoming>, metrics: &Metrics) -> Response<Full<Bytes>> {
    let error = |status| {
        let mut response = Response::new(Full::default());
        *response.status_mut() = status;
        response
    };
    if request.uri().path() != "/routedns/vars" {
        return error(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::GET {
        return error(StatusCode::METHOD_NOT_ALLOWED);
    }
    let mut response = Response::new(Full::from(metrics.to_json().to_string()));
    let json = hyper::header::HeaderValue::from_static("application/json; charset=utf-8");
    response.headers_mut().insert(CONTENT_TYPE, json);
    response
}
