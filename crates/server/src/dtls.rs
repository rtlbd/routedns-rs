//! DNS over DTLS.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use rdns_dtls::{MAX_PACKET, Packets, REFUSAL, Session, Settings};
use tokio::io::split;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, warn};

use crate::certificate::Loaded;
use crate::connections::Refusal;
use crate::listener::{Channel, Listener};
use crate::tcp::{Input, queries};
use crate::tls::TlsFiles;

/// Packets of a client that wait until it is their turn. More are lost.
const QUEUE: usize = 64;
/// Handshakes at the same time. The oldest is given up for another one, since
/// anyone can start many with forged addresses.
const MAX_HANDSHAKES: usize = 1000;

pub(crate) struct DtlsServer {
    socket: Arc<UdpSocket>,
    tls: TlsFiles,
    /// What `settings` were made of.
    certificate: Arc<Loaded>,
    settings: Settings,
}

impl DtlsServer {
    pub(crate) async fn bind(address: SocketAddr, tls: TlsFiles) -> anyhow::Result<Self> {
        let certificate = tls.certificate.get()?;
        Ok(Self {
            settings: tls.load_dtls(&certificate).context("DTLS")?,
            certificate,
            tls,
            // Unlike the one for plain DNS, it has to allow that the system
            // splits packets, as an answer must be in a single one.
            socket: Arc::new(UdpSocket::bind(address).await?),
        })
    }

    /// Uses the certificate as it is now.
    fn renew(&mut self) {
        let Ok(certificate) = self.tls.certificate.get() else {
            return;
        };
        if Arc::ptr_eq(&certificate, &self.certificate) {
            return;
        }
        match self.tls.load_dtls(&certificate) {
            Ok(settings) => self.settings = settings,
            Err(error) => warn!("keeping the previous certificate for DTLS: {error:#}"),
        }
        self.certificate = certificate;
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn serve(mut self, listener: Arc<Listener>, shutdown: CancellationToken) {
        let connections = TaskTracker::new();
        let peers = Arc::new(Mutex::new(Peers::default()));
        let mut buffer = vec![0; 1 << 16];
        loop {
            // Open connections still get their packets while they finish.
            let received = tokio::select! {
                () = shutdown.cancelled(), if !connections.is_closed() => {
                    connections.close();
                    continue;
                }
                () = connections.wait() => return,
                received = self.socket.recv_from(&mut buffer) => received,
            };
            let (len, address) = match received {
                Ok(received) => received,
                Err(error) => {
                    error!(listener = %listener.id, %error, "receive failed");
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let packet = &buffer[..len];
            if len > MAX_PACKET
                || peers.lock().unwrap().deliver(address, packet)
                || connections.is_closed()
                || !is_hello(packet)
            {
                continue;
            }
            let ip = address.ip().to_canonical();
            let admitted = if listener.is_allowed(ip) {
                listener.admit(ip, false)
            } else {
                listener.metrics.dropped.inc();
                Err(Refusal::Reason("acl"))
            };
            let permit = match admitted {
                Ok(permit) => Some(permit),
                // Asks again when the handshake has proven the address.
                Err(Refusal::Unproven) => None,
                Err(Refusal::Reason(_)) => {
                    let _ = self.socket.try_send_to(REFUSAL, address);
                    continue;
                }
            };
            let entry = Peers::add(&peers, address, packet);
            let packets = Peer {
                socket: self.socket.clone(),
                address,
                queue: tokio::sync::Mutex::new(entry.1),
            };
            let (entry, listener) = (entry.0, listener.clone());
            self.renew();
            let (settings, shutdown) = (self.settings.clone(), shutdown.clone());
            connections.spawn(async move {
                let handshake = timeout(
                    listener.limits.handshake,
                    Session::accept(packets, address, settings),
                );
                let session = tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = entry.given_up.cancelled() => return,
                    session = handshake => session.unwrap_or_else(|error| Err(error.into())),
                };
                entry.is_proven();
                let result = match session {
                    Ok(session) => {
                        let permit = permit.map_or_else(|| listener.admit(ip, true), Ok);
                        let Ok(_permit) = permit else {
                            return session.close().await;
                        };
                        connection(&listener, session, address, shutdown).await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    debug!(listener = %listener.id, %address, %error, "connection closed");
                }
            });
        }
    }
}

async fn connection(
    listener: &Arc<Listener>,
    session: Session,
    address: SocketAddr,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let client = listener.client(address.ip());
    let shutdown = shutdown.child_token();
    let _tracked = listener.track(&client, &shutdown);
    let (stream, closed) = session.into_stream();
    let (read, write) = split(stream);
    let input = Input::new(read);
    let result = queries(listener, input, write, client, Channel::Dtls, shutdown).await;
    // Tells the client, whose next packet would otherwise be lost.
    let _ = timeout(listener.limits.write, closed).await;
    result
}

/// Whether a packet can be the first one of a connection: a handshake record
/// before any encryption, with a ClientHello.
fn is_hello(packet: &[u8]) -> bool {
    const HANDSHAKE: u8 = 22;
    const CLIENT_HELLO: u8 = 1;
    packet.first() == Some(&HANDSHAKE)
        && packet.get(3..5) == Some(&[0, 0])
        && packet.get(13) == Some(&CLIENT_HELLO)
}

struct Peer {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    queue: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

#[async_trait]
impl Packets for Peer {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let packet = self.queue.lock().await.recv().await;
        let packet = packet.ok_or(io::ErrorKind::ConnectionAborted)?;
        buffer[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.socket.send_to(packet, self.address).await.map(drop)
    }
}

/// Who has a connection, or is about to have one.
#[derive(Default)]
struct Peers {
    known: HashMap<SocketAddr, Known>,
    /// Possible handshakes, oldest first. Some may be over.
    handshakes: VecDeque<(SocketAddr, u64)>,
    /// How many of them aren't.
    pending: usize,
    last_id: u64,
}

struct Known {
    id: u64,
    queue: mpsc::Sender<Vec<u8>>,
    /// To give up the handshake, as long as it isn't complete.
    pending: Option<CancellationToken>,
}

/// Forgets the peer when dropped.
struct Entry {
    peers: Arc<Mutex<Peers>>,
    address: SocketAddr,
    id: u64,
    given_up: CancellationToken,
}

impl Peers {
    /// Returns whether the peer is known.
    fn deliver(&self, address: SocketAddr, packet: &[u8]) -> bool {
        let Some(peer) = self.known.get(&address) else {
            return false;
        };
        // As with every packet, it may be lost.
        let _ = peer.queue.try_send(packet.to_vec());
        true
    }

    fn add(
        this: &Arc<Mutex<Self>>,
        address: SocketAddr,
        packet: &[u8],
    ) -> (Entry, mpsc::Receiver<Vec<u8>>) {
        let mut peers = this.lock().unwrap();
        while peers.pending >= MAX_HANDSHAKES {
            let (address, id) = peers.handshakes.pop_front().expect("has all of them");
            peers.remove(address, id);
        }
        peers.last_id += 1;
        let id = peers.last_id;
        let (queue, receiver) = mpsc::channel(QUEUE);
        let _ = queue.try_send(packet.to_vec());
        let given_up = CancellationToken::new();
        let known = Known {
            id,
            queue,
            pending: Some(given_up.clone()),
        };
        peers.known.insert(address, known);
        peers.pending += 1;
        peers.handshakes.push_back((address, id));
        // The oldest are soon over, so this keeps the queue short.
        while let Some((address, id)) = peers.handshakes.front()
            && !peers.is_pending(address, *id)
        {
            peers.handshakes.pop_front();
        }
        let entry = Entry {
            peers: this.clone(),
            address,
            id,
            given_up,
        };
        (entry, receiver)
    }

    fn is_pending(&self, address: &SocketAddr, id: u64) -> bool {
        let peer = self.known.get(address);
        peer.is_some_and(|peer| peer.id == id && peer.pending.is_some())
    }

    fn end_handshake(&mut self, address: SocketAddr, id: u64) {
        if let Some(peer) = self.known.get_mut(&address)
            && peer.id == id
            && peer.pending.take().is_some()
        {
            self.pending -= 1;
        }
    }

    /// Also gives up the handshake.
    fn remove(&mut self, address: SocketAddr, id: u64) {
        if self.known.get(&address).is_none_or(|peer| peer.id != id) {
            return;
        }
        let pending = self.known[&address].pending.clone();
        self.end_handshake(address, id);
        self.known.remove(&address);
        if let Some(given_up) = pending {
            given_up.cancel();
        }
    }
}

impl Entry {
    fn is_proven(&self) {
        let mut peers = self.peers.lock().unwrap();
        peers.end_handshake(self.address, self.id);
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.peers.lock().unwrap().remove(self.address, self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(number: usize) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], number as u16))
    }

    #[test]
    fn gives_up_the_oldest_handshakes() {
        let peers = Arc::new(Mutex::new(Peers::default()));
        let add = |number| Peers::add(&peers, address(number), b"").0;
        let count = || {
            let peers = peers.lock().unwrap();
            (peers.known.len(), peers.pending)
        };
        let proven = add(0);
        proven.is_proven();
        assert_eq!(count(), (1, 0));
        let entries: Vec<_> = (1..=MAX_HANDSHAKES).map(add).collect();
        assert_eq!(count(), (MAX_HANDSHAKES + 1, MAX_HANDSHAKES));
        let next = add(MAX_HANDSHAKES + 1);
        assert_eq!(count(), (MAX_HANDSHAKES + 1, MAX_HANDSHAKES));
        assert!(entries[0].given_up.is_cancelled());
        assert!(!entries[1].given_up.is_cancelled() && !proven.given_up.is_cancelled());
        assert!(!peers.lock().unwrap().deliver(address(1), b""));
        // The same address connects again before the old entry is gone.
        let again = add(1);
        drop(entries);
        assert!(peers.lock().unwrap().deliver(address(1), b""));
        assert_eq!(count(), (3, 2));
        drop((proven, next, again));
        assert_eq!(count(), (0, 0));
        drop(add(1));
        assert!(peers.lock().unwrap().handshakes.len() <= 1);
    }
}
