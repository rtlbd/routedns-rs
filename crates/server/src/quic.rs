//! DNS over QUIC (RFC 9250), and DNS over HTTPS with HTTP/3.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use hickory_proto::op::OpCode;
use hickory_proto::rr::rdata::opt::EdnsCode;
use hyper::StatusCode;
use hyper::body::{Buf, Bytes};
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn::{Connection, Endpoint, Incoming, RecvStream, SendStream, ServerConfig};
use rdns_core::ClientInfo;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::debug;

use crate::connections::Refusal;
use crate::http::{MAX_BODY, respond, status};
use crate::listener::{Channel, Limits, Listener, accept};
use crate::tcp::frame;
use crate::tls::TlsFiles;

/// Error codes of DNS over QUIC.
const NO_ERROR: u32 = 0;
const PROTOCOL_ERROR: u32 = 2;
const UNSPECIFIED_ERROR: u32 = 5;
/// Error code of HTTP/3 if nothing was processed.
const HTTP_REJECTED: u32 = 0x010b;

/// Time allowed for a complete query once its stream is open.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Time for the last responses to arrive before a connection is closed.
const LINGER: Duration = Duration::from_millis(200);

pub(crate) struct QuicServer {
    endpoint: Endpoint,
}

impl QuicServer {
    pub(crate) fn bind(
        address: SocketAddr,
        tls: &TlsFiles,
        http: bool,
        limits: &Limits,
    ) -> anyhow::Result<Self> {
        let mut tls = tls.load(if http { &[b"h3"] } else { &[b"doq"] })?;
        if !http {
            // Queries can come with the handshake. Repeating one is harmless.
            tls.max_early_data_size = u32::MAX;
        }
        let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        let transport = Arc::get_mut(&mut config.transport).expect("is new");
        transport.max_idle_timeout(Some(limits.session_idle.try_into()?));
        transport.max_concurrent_bidi_streams((limits.concurrent_queries as u32).into());
        // HTTP/3 needs three, DNS over QUIC none.
        transport.max_concurrent_uni_streams(if http { 8u8 } else { 0 }.into());
        Ok(Self {
            endpoint: Endpoint::server(config, address)?,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub(crate) async fn serve(self, listener: Arc<Listener>, shutdown: CancellationToken) {
        let connections = TaskTracker::new();
        loop {
            let incoming = tokio::select! {
                () = shutdown.cancelled() => break,
                incoming = self.endpoint.accept() => incoming,
            };
            let Some(incoming) = incoming else { break };
            let peer = incoming.remote_address();
            // With HTTP, the client may be behind a trusted proxy.
            let http = listener.transport.http().is_some();
            if !http && !listener.is_allowed(peer.ip().to_canonical()) {
                listener.metrics.dropped.inc();
                incoming.refuse();
                continue;
            }
            let permit = match listener.admit(peer.ip(), incoming.remote_address_validated()) {
                Ok(permit) => permit,
                Err(Refusal::Unproven) => {
                    // It connects again, with a token that it only gets if the
                    // address is its own.
                    let _ = incoming.retry();
                    continue;
                }
                Err(Refusal::Reason(_)) => {
                    incoming.refuse();
                    continue;
                }
            };
            let (listener, shutdown) = (listener.clone(), shutdown.clone());
            connections.spawn(async move {
                let _permit = permit;
                if let Err(error) = connection(&listener, incoming, shutdown).await {
                    debug!(listener = %listener.id, %peer, %error, "connection closed");
                }
            });
        }
        self.endpoint.set_server_config(None);
        connections.close();
        connections.wait().await;
        // Tells the clients, or else they would wait for a timeout.
        self.endpoint.close(NO_ERROR.into(), b"");
        let _ = timeout(LINGER, self.endpoint.wait_idle()).await;
    }
}

async fn connection(
    listener: &Arc<Listener>,
    incoming: Incoming,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let mut connecting = incoming.accept()?;
    let mut client = listener.client(connecting.remote_address().ip());
    let is_http = listener.transport.http().is_some();
    // It isn't there yet if the client needed several packets to say hello.
    let handshake = timeout(listener.limits.handshake, connecting.handshake_data());
    let data = handshake.await??.downcast::<HandshakeData>().ok();
    let server_name = data.and_then(|data| data.server_name).map(Into::into);
    // Also has the permit, which has to live as long as the connection.
    let identified = listener.identify(&mut client, server_name);
    if let Err(reason) = identified {
        if let Ok((connection, _)) = connecting.into_0rtt() {
            let code = if is_http {
                HTTP_REJECTED
            } else {
                UNSPECIFIED_ERROR
            };
            connection.close(code.into(), b"");
        }
        bail!(reason);
    }
    if is_http {
        let connection = timeout(listener.limits.handshake, connecting).await??;
        return http3(listener, connection, client, shutdown).await;
    }
    let connection = match connecting.into_0rtt() {
        Ok((connection, _)) => connection,
        Err(connecting) => timeout(listener.limits.handshake, connecting).await??,
    };
    listener.metrics.sessions.inc();
    let client = Arc::new(client);
    let mut queries = JoinSet::new();
    let result = loop {
        tokio::select! {
            () = shutdown.cancelled() => break Ok(()),
            // Only to forget the finished ones.
            Some(_) = queries.join_next() => {}
            streams = connection.accept_bi() => match streams {
                Ok((send, receive)) => {
                    let (listener, client) = (listener.clone(), client.clone());
                    let connection = connection.clone();
                    queries.spawn(async move {
                        query(&listener, &connection, send, receive, &client).await;
                    });
                }
                // Clients also close connections this way when they are done.
                Err(error) => break Err(error),
            },
        }
    };
    if result.is_ok() {
        while queries.join_next().await.is_some() {}
        connection.close(NO_ERROR.into(), b"");
    }
    Ok(result?)
}

/// Answers the query of one stream.
async fn query(
    listener: &Listener,
    connection: &Connection,
    mut send: SendStream,
    mut receive: RecvStream,
    client: &ClientInfo,
) {
    listener.metrics.streams.inc();
    let early = receive.is_0rtt();
    let read = async {
        let mut len = [0; 2];
        receive.read_exact(&mut len).await.ok()?;
        let mut wire = vec![0; u16::from_be_bytes(len).into()];
        receive.read_exact(&mut wire).await.ok()?;
        Some(wire)
    };
    let Ok(Some(wire)) = timeout(READ_TIMEOUT, read).await else {
        listener.metrics.errors.inc("read");
        let _ = send.reset(PROTOCOL_ERROR.into());
        return;
    };
    let response = match accept(&wire) {
        Ok(query) => {
            let edns = query.edns.as_ref();
            if edns.is_some_and(|e| e.option(EdnsCode::Keepalive).is_some()) {
                // RFC 9250 makes this a fatal error.
                listener.metrics.errors.inc("keepalive");
                connection.close(PROTOCOL_ERROR.into(), b"");
                return;
            }
            if early && query.metadata.op_code != OpCode::Query {
                // Someone else may be repeating it.
                let _ = send.reset(PROTOCOL_ERROR.into());
                return;
            }
            listener.respond(&query, client, Channel::Encrypted).await
        }
        Err(response) => response,
    };
    let Some(response) = response else {
        let _ = send.reset(UNSPECIFIED_ERROR.into());
        return;
    };
    let write = async {
        send.write_all(&frame(&response)).await.ok()?;
        send.finish().ok()?;
        // Until the client has all of it.
        send.stopped().await.ok()
    };
    let _ = timeout(listener.limits.write, write).await;
}

async fn http3(
    listener: &Arc<Listener>,
    connection: Connection,
    client: ClientInfo,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let transport = h3_quinn::Connection::new(connection);
    let mut connection = h3::server::Connection::<_, Bytes>::new(transport).await?;
    let client = Arc::new(client);
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            Some(_) = requests.join_next() => {}
            request = connection.accept() => {
                let Some(request) = request? else { break };
                let (listener, client) = (listener.clone(), client.clone());
                requests.spawn(async move {
                    let request = request.resolve_request().await;
                    let answered = async {
                        let (request, stream) = request?;
                        answer(&listener, request, stream, &client).await
                    };
                    if let Err(error) = answered.await {
                        debug!(listener = %listener.id, %error, "request failed");
                    }
                });
            }
        }
    }
    if !requests.is_empty() {
        while requests.join_next().await.is_some() {}
        sleep(LINGER).await;
    }
    Ok(())
}

async fn answer<S: h3::quic::BidiStream<Bytes>>(
    listener: &Listener,
    request: hyper::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    client: &ClientInfo,
) -> Result<(), h3::error::StreamError> {
    let mut body = Vec::new();
    let read = async {
        while let Some(mut chunk) = stream.recv_data().await? {
            if body.len() + chunk.remaining() > MAX_BODY {
                return Ok(Err(StatusCode::PAYLOAD_TOO_LARGE));
            }
            body.extend(chunk.copy_to_bytes(chunk.remaining()));
        }
        Ok(Ok(()))
    };
    let response = match timeout(READ_TIMEOUT, read).await {
        Ok(Ok(Ok(()))) => {
            let (head, ()) = request.into_parts();
            respond(listener, &head, body.into(), client).await
        }
        Ok(Ok(Err(code))) => status(code),
        Ok(Err(error)) => return Err(error),
        Err(_) => status(StatusCode::REQUEST_TIMEOUT),
    };
    let (head, body) = response.into_parts();
    stream
        .send_response(hyper::Response::from_parts(head, ()))
        .await?;
    if !body.is_empty() {
        stream.send_data(body).await?;
    }
    stream.finish().await
}
