//! DNS over UDP.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error};

use crate::listener::{Channel, Listener, accept};

/// Packets received with one system call.
const BATCH: usize = 16;
/// The system may join packets of a client up to this size.
const BUFFER: usize = 1 << 16;

pub(crate) struct UdpServer {
    socket: UdpSocket,
    /// Knows which of our addresses a packet was sent to. The response has to
    /// come from the same one, or the client ignores it.
    state: UdpSocketState,
}

impl UdpServer {
    pub(crate) async fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Self { socket, state })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn serve(self, listener: Arc<Listener>, shutdown: CancellationToken) {
        let server = Arc::new(self);
        let slots = Arc::new(Semaphore::new(listener.limits.concurrent_packets));
        let queries = TaskTracker::new();
        let mut memory = vec![0; BATCH * BUFFER];
        let mut metas = [RecvMeta::default(); BATCH];
        loop {
            let received = tokio::select! {
                () = shutdown.cancelled() => break,
                received = server.receive(&mut memory, &mut metas) => received,
            };
            let count = match received {
                Ok(count) => count,
                Err(error) => {
                    error!(listener = %listener.id, %error, "receive failed");
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            for (buffer, meta) in memory.chunks(BUFFER).zip(&metas[..count]) {
                for packet in buffer[..meta.len].chunks(meta.stride.max(1)) {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        listener.metrics.errors.inc("overload");
                        continue;
                    };
                    let (server, listener) = (server.clone(), listener.clone());
                    let (packet, peer, local) = (packet.to_vec(), meta.addr, meta.dst_ip);
                    queries.spawn(async move {
                        if let Some(response) = answer(&listener, &packet, peer).await
                            && let Err(error) = server.send(&response, peer, local).await
                        {
                            debug!(listener = %listener.id, %peer, %error, "can't send response");
                        }
                        drop(slot);
                    });
                }
            }
        }
        queries.close();
        queries.wait().await;
    }

    async fn receive(&self, memory: &mut [u8], metas: &mut [RecvMeta]) -> io::Result<usize> {
        let receive = || {
            let mut chunks = memory.chunks_mut(BUFFER);
            let mut buffers: [IoSliceMut<'_>; BATCH] =
                std::array::from_fn(|_| IoSliceMut::new(chunks.next().expect("is long enough")));
            self.state.recv((&self.socket).into(), &mut buffers, metas)
        };
        self.socket.async_io(Interest::READABLE, receive).await
    }

    async fn send(&self, wire: &[u8], peer: SocketAddr, local: Option<IpAddr>) -> io::Result<()> {
        let transmit = Transmit {
            destination: peer,
            ecn: None,
            contents: wire,
            segment_size: None,
            src_ip: local,
        };
        let send = || self.state.try_send((&self.socket).into(), &transmit);
        self.socket.async_io(Interest::WRITABLE, send).await
    }
}

async fn answer(listener: &Listener, packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    match accept(packet) {
        Ok(query) => {
            let client = listener.client(peer.ip());
            listener.respond(&query, &client, Channel::Udp).await
        }
        Err(response) => response,
    }
}
