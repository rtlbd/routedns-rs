//! Connections over TCP: the PROXY protocol, then TLS, then DNS or HTTP.

use std::io::{self, Cursor};
use std::net::{IpAddr, SocketAddr};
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
use crate::listener::{Channel, Front, Listener, Transport, accept};
use crate::tls::{Seen, observe};

/// What the first message of TLS starts with.
const TLS_HANDSHAKE: u8 = 0x16;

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
    let handshake = listener.limits.handshake;
    if let Some(front) = &listener.front {
        return from_server(listener, front, stream, peer.ip(), shutdown).await;
    }
    let (read, write) = stream.into_split();
    let mut input = Input::new(read);
    let mut client = listener.client(peer.ip());
    if *proxy_protocol {
        tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            result = timeout(handshake, input.client(&mut client)) => result??,
        }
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

/// A connection of another DNS server, for one of its clients. It may be
/// encrypted, and then the PROXY header is as well.
async fn from_server(
    listener: &Arc<Listener>,
    front: &Front,
    stream: TcpStream,
    server: IpAddr,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let handshake = listener.limits.handshake;
    let link = match &front.link {
        None => None,
        Some(link) => tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            is_tls = timeout(handshake, is_tls(&stream)) => is_tls??.then_some(link),
        },
    };
    let Some(link) = link else {
        let (read, write) = stream.into_split();
        return plain(
            listener,
            front,
            read,
            write,
            (server, Channel::Tcp),
            shutdown,
        )
        .await;
    };
    let tls = TlsAcceptor::from(link.server.clone());
    let stream = tokio::select! {
        () = shutdown.cancelled() => return Ok(()),
        stream = timeout(handshake, tls.accept(stream)) => stream?,
    };
    let stream = stream.inspect_err(|_| listener.metrics.errors.inc("link"))?;
    let (read, write) = split(stream);
    let from = (server, Channel::Encrypted);
    plain(listener, front, read, write, from, shutdown).await
}

/// Whether the client starts with TLS. A PROXY header starts with something
/// else.
async fn is_tls(stream: &TcpStream) -> io::Result<bool> {
    let mut first = [0];
    match stream.peek(&mut first).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => Ok(first == [TLS_HANDSHAKE]),
    }
}

/// The PROXY header, and then queries.
async fn plain(
    listener: &Arc<Listener>,
    front: &Front,
    read: impl AsyncRead + Unpin,
    write: impl AsyncWrite + Unpin,
    (server, channel): (IpAddr, Channel),
    shutdown: CancellationToken,
) -> io::Result<()> {
    let mut input = Input::new(read);
    let mut client = listener.client(server);
    tokio::select! {
        () = shutdown.cancelled() => return Ok(()),
        result = timeout(listener.limits.handshake, input.client(&mut client)) => result??,
    }
    let is_encrypted = channel == Channel::Encrypted;
    let is_check = client.tenant.is_none();
    let server = server.to_canonical();
    (front.incoming).note(&listener.id, server, is_encrypted, is_check);
    // Before the first answer, since the client comes to the SNI proxy with it.
    let _pass = listener.pass_from_proxy(&client);
    let shutdown = shutdown.child_token();
    let _tracked = listener.track(&client, &shutdown);
    queries(listener, input, write, client, channel, shutdown).await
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
    let Some(value) = header.tlv(proxy::TENANT_TLV) else {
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

    /// Reads who the client is from the PROXY header.
    async fn client(&mut self, client: &mut ClientInfo) -> io::Result<()> {
        let header = self.proxy_header().await?;
        if let Some(source) = header.source {
            client.source_ip = source.ip().to_canonical();
        }
        client.tenant = tenant(&header)?;
        Ok(())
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
