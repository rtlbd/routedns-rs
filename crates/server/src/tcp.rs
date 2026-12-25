//! Connections over TCP: the PROXY protocol, then TLS, then DNS or HTTP.

use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::sync::Arc;

use rdns_core::{ClientInfo, TenantId};
use rdns_proxy_protocol as proxy;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, join, split};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::error;

use crate::http::Http;
use crate::listener::{Channel, Listener, Transport, accept};
use crate::tls::{Seen, observe};

/// PROXY protocol v2 TLV that carries the tenant code. HAProxy sets it with
/// `set-proxy-v2-tlv-fmt(0xE1)`.
pub const TENANT_TLV: u8 = 0xE1;

pub(crate) async fn connection(
    listener: &Arc<Listener>,
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let Transport::Tcp {
        proxy_protocol,
        http,
        ..
    } = &listener.transport
    else {
        unreachable!("only called for TCP");
    };
    stream.set_nodelay(true)?;
    let (read, write) = stream.into_split();
    let mut input = Input::new(read);
    let mut client = listener.client(peer.ip());
    let handshake = listener.limits.handshake;
    if *proxy_protocol {
        let header = tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            header = timeout(handshake, input.proxy_header()) => header??,
        };
        if let Some(source) = header.source {
            client.source_ip = source.ip().to_canonical();
        }
        client.tenant = tenant(&header)?;
    }
    let shutdown = shutdown.child_token();
    if tls.is_none() && http.is_none() {
        let _tracked = listener.track(&client, &shutdown);
        return queries(listener, input, write, client, Channel::Tcp, shutdown).await;
    }

    // What was read along with the PROXY header belongs to the next protocol.
    let stream = join(Cursor::new(input.buf).chain(input.read), write);
    match (tls, http) {
        (None, _) => {
            let _tracked = listener.track(&client, &shutdown);
            Http::connection(listener, stream, client, shutdown).await
        }
        (Some(tls), http) => {
            let (tls, seen) = if listener.device_lock.is_some() {
                let (tls, seen) = observe(&tls);
                (Arc::new(tls), seen)
            } else {
                (tls, Seen::default())
            };
            let tls = TlsAcceptor::from(tls);
            let stream = tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                stream = timeout(handshake, tls.accept(stream)) => stream??,
            };
            let server_name = stream.get_ref().1.server_name().map(Into::into);
            listener
                .identify(&mut client, server_name)
                .map_err(io::Error::other)?;
            let _counted = listener
                .count_for_tenant(&client, seen.get(), &shutdown)
                .map_err(io::Error::other)?;
            let _tracked = listener.track(&client, &shutdown);
            if http.is_some() {
                return Http::connection(listener, stream, client, shutdown).await;
            }
            let (read, write) = split(stream);
            let input = Input::new(read);
            queries(listener, input, write, client, Channel::Encrypted, shutdown).await
        }
    }
}

/// Answers length-prefixed queries, concurrently and as they finish.
pub(crate) async fn queries(
    listener: &Arc<Listener>,
    mut input: Input<impl AsyncRead + Unpin>,
    mut write: impl AsyncWrite + Unpin,
    client: ClientInfo,
    channel: Channel,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let limits = &listener.limits;
    let idle = match channel {
        Channel::Dtls => limits.session_idle,
        _ => limits.idle,
    };
    let client = Arc::new(client);
    let mut queries = JoinSet::new();
    let (responses, mut outbox) = mpsc::channel::<Vec<u8>>(limits.concurrent_queries);
    let mut deadline = Instant::now() + idle;
    // `None` once no more queries are read; the rest is still answered.
    let mut responses = Some(responses);
    loop {
        let reading = queries.len() < limits.concurrent_queries;
        tokio::select! {
            () = shutdown.cancelled(), if responses.is_some() => responses = None,
            Some(response) = outbox.recv() => {
                timeout(limits.write, async {
                    write.write_all(&response).await?;
                    write.flush().await
                }).await??;
            }
            Some(done) = queries.join_next() => {
                match done {
                    Ok(true) => {}
                    // The resolver asked to drop the client.
                    Ok(false) => return Ok(()),
                    Err(error) => error!(listener = %listener.id, %error, "query task failed"),
                }
                if queries.is_empty() {
                    deadline = Instant::now() + idle;
                }
            }
            query = timeout_at(deadline, input.message()), if responses.is_some() && reading => {
                match query {
                    Ok(Ok(Some(query))) => {
                        deadline = Instant::now() + idle;
                        let listener = listener.clone();
                        let client = client.clone();
                        let responses = responses.clone().expect("checked above");
                        queries.spawn(async move {
                            let response = match accept(&query) {
                                Ok(query) => {
                                    match listener.respond(&query, &client, channel).await {
                                        Some(response) => response,
                                        None => return false,
                                    }
                                }
                                Err(Some(response)) => response,
                                Err(None) => return true,
                            };
                            // Fails only if the connection is gone.
                            let _ = responses.send(frame(&response)).await;
                            true
                        });
                    }
                    Ok(Ok(None)) => responses = None,
                    Ok(Err(error)) => return Err(error),
                    // Not idle while the client waits for us.
                    Err(_) if !queries.is_empty() => {
                        deadline = Instant::now() + idle;
                    }
                    Err(_) => responses = None,
                }
            }
            else => break,
        }
    }
    timeout(limits.write, write.shutdown()).await?
}

/// Adds the length. Responses are never longer than it can say.
pub(crate) fn frame(wire: &[u8]) -> Vec<u8> {
    [&(wire.len() as u16).to_be_bytes(), wire].concat()
}

/// The tenant code in the header, if there is one. An unreadable code is an
/// error, since ignoring it would exempt the client from its tenant's limits.
fn tenant(header: &proxy::Header) -> io::Result<Option<TenantId>> {
    let Some(value) = header.tlv(TENANT_TLV) else {
        return Ok(None);
    };
    let code = std::str::from_utf8(value).map_err(io::Error::other)?;
    Ok(TenantId::new(code))
}

/// Buffered input. Its methods can be cancelled without losing data.
pub(crate) struct Input<R> {
    read: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Input<R> {
    pub(crate) fn new(read: R) -> Self {
        let buf = Vec::new();
        Self { read, buf }
    }

    async fn proxy_header(&mut self) -> io::Result<proxy::Header> {
        loop {
            if let Some((header, len)) = proxy::parse(&self.buf).map_err(io::Error::other)? {
                self.buf.drain(..len);
                return Ok(header);
            }
            if self.read.read_buf(&mut self.buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// The next length-prefixed message, or `None` at the end of the stream.
    async fn message(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some((len, rest)) = self.buf.split_first_chunk::<2>() {
                let len = usize::from(u16::from_be_bytes(*len));
                if let Some(message) = rest.get(..len) {
                    let message = message.to_vec();
                    self.buf.drain(..2 + len);
                    return Ok(Some(message));
                }
            }
            if self.read.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
        }
    }
}
