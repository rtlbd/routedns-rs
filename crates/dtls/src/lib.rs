//! DNS over DTLS as RouteDNS does it: each message has its length in front, as
//! over TCP, and is in a packet of its own.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use aws_lc_rs::signature::EcdsaKeyPair;
use dtls::config::{ClientAuthType, Config};
use dtls::conn::DTLSConn;
use dtls::crypto::{Certificate, CryptoPrivateKey, CryptoPrivateKeyKind};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, Ed25519KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use webrtc_util::{Conn, Error};

/// Longer packets can't be received.
pub const MAX_PACKET: usize = 8192;
/// Longest message that fits into such a packet with its length, encryption
/// and headers.
pub const MAX_MESSAGE: u16 = 8000;

/// Certificates to show, and which of the other side to accept.
#[derive(Clone)]
pub struct Settings(Box<Config>);

impl Settings {
    /// With `client_roots`, clients need a certificate from one of these.
    pub fn server(
        chain: Vec<CertificateDer<'static>>,
        key: &PrivateKeyDer<'_>,
        client_roots: Option<RootCertStore>,
    ) -> anyhow::Result<Self> {
        let mut config = Config {
            certificates: vec![certificate(chain, key)?],
            ..Config::default()
        };
        if let Some(roots) = client_roots {
            // The library would replace an empty store by one of its own.
            anyhow::ensure!(!roots.is_empty(), "no trusted certificates were found");
            config.client_auth = ClientAuthType::RequireAndVerifyClientCert;
            config.client_cas = roots;
        }
        Ok(Self(Box::new(config)))
    }

    /// `server_name` is what the certificate of the server has to be for.
    pub fn client(
        server_name: String,
        roots: RootCertStore,
        identity: Option<(Vec<CertificateDer<'static>>, &PrivateKeyDer<'_>)>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(!roots.is_empty(), "no trusted certificates were found");
        let certificate = identity.map(|(chain, key)| certificate(chain, key));
        Ok(Self(Box::new(Config {
            certificates: certificate.transpose()?.into_iter().collect(),
            roots_cas: roots,
            server_name,
            ..Config::default()
        })))
    }
}

/// The library can only use these two kinds of keys, as PKCS#8.
fn certificate(
    chain: Vec<CertificateDer<'static>>,
    key: &PrivateKeyDer<'_>,
) -> anyhow::Result<Certificate> {
    let der = key.secret_der();
    let p256 = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let private_key = if let Ok(pair) = EcdsaKeyPair::from_private_key_der(p256, der) {
        let der = pair.to_pkcs8v1()?.as_ref().to_vec();
        let random = SystemRandom::new();
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &der,
            &random,
        );
        CryptoPrivateKey {
            kind: CryptoPrivateKeyKind::Ecdsa256(pair.ok().context("the key is unusable")?),
            serialized_der: der,
        }
    } else {
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
            .ok()
            .context("DTLS needs a key for ECDSA with P-256, or for Ed25519; RSA doesn't work")?;
        CryptoPrivateKey {
            kind: CryptoPrivateKeyKind::Ed25519(pair),
            serialized_der: der.to_vec(),
        }
    };
    Ok(Certificate {
        certificate: chain,
        private_key,
    })
}

/// The packets of one peer.
#[async_trait]
pub trait Packets: Send + Sync {
    /// The error means that nothing will come any more.
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize>;
    async fn send(&self, packet: &[u8]) -> io::Result<()>;
}

/// The library keeps asking for packets after an error, so it never sees one.
struct Link<P> {
    packets: P,
    peer: SocketAddr,
    broken: watch::Sender<bool>,
}

#[async_trait]
impl<P: Packets + 'static> Conn for Link<P> {
    async fn recv(&self, buffer: &mut [u8]) -> Result<usize, Error> {
        if !*self.broken.borrow()
            && let Ok(len) = self.packets.receive(buffer).await
        {
            return Ok(len);
        }
        self.broken.send_replace(true);
        std::future::pending().await
    }

    async fn send(&self, packet: &[u8]) -> Result<usize, Error> {
        // The next packet may arrive, so this doesn't end the connection.
        let _ = self.packets.send(packet).await;
        Ok(packet.len())
    }

    async fn close(&self) -> Result<(), Error> {
        Ok(())
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    // The library doesn't use the others.

    fn local_addr(&self) -> Result<SocketAddr, Error> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    async fn connect(&self, _: SocketAddr) -> Result<(), Error> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    async fn recv_from(&self, _: &mut [u8]) -> Result<(usize, SocketAddr), Error> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    async fn send_to(&self, _: &[u8], _: SocketAddr) -> Result<usize, Error> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

/// An encrypted connection, once both sides have proven who they are.
pub struct Session {
    connection: DTLSConn,
    broken: watch::Receiver<bool>,
}

impl Session {
    /// Connects to a server with a socket that is already connected to it.
    pub async fn connect(socket: UdpSocket, settings: Settings) -> io::Result<Self> {
        let peer = socket.peer_addr()?;
        Self::new(Socket(socket), peer, settings, true).await
    }

    /// Waits for the handshake of a client.
    pub async fn accept(
        packets: impl Packets + 'static,
        peer: SocketAddr,
        settings: Settings,
    ) -> io::Result<Self> {
        Self::new(packets, peer, settings, false).await
    }

    async fn new(
        packets: impl Packets + 'static,
        peer: SocketAddr,
        settings: Settings,
        is_client: bool,
    ) -> io::Result<Self> {
        let (sender, mut broken) = watch::channel(false);
        let link = Link {
            packets,
            peer,
            broken: sender,
        };
        let handshake = DTLSConn::new(Arc::new(link), *settings.0, is_client, None);
        let connection = tokio::select! {
            connection = handshake => connection.map_err(io::Error::other)?,
            _ = broken.wait_for(|broken| *broken) => {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
        };
        Ok(Self { connection, broken })
    }

    /// Turns packets into a stream of messages with their length. Messages can
    /// still get lost, but always as a whole. The task ends when the
    /// connection is closed, which happens once the stream is dropped.
    pub fn into_stream(self) -> (DuplexStream, JoinHandle<()>) {
        let (ours, theirs) = duplex(MAX_PACKET * 4);
        (ours, tokio::spawn(self.run(theirs)))
    }

    pub async fn close(self) {
        let _ = self.connection.close().await;
    }

    async fn run(mut self, stream: DuplexStream) {
        let (mut input, mut output) = split(stream);
        let connection = &self.connection;
        let receive = async {
            let mut packet = vec![0; MAX_PACKET];
            loop {
                let received = tokio::select! {
                    received = connection.read(&mut packet, None) => received,
                    _ = self.broken.wait_for(|broken| *broken) => break,
                };
                let Ok(len) = received else { break };
                if output.write_all(messages(&packet[..len])).await.is_err() {
                    break;
                }
            }
            let _ = output.shutdown().await;
            // The other side decides when it is done.
            std::future::pending::<()>().await;
        };
        let send = async {
            while let Ok(len) = input.read_u16().await {
                let mut packet = vec![0; 2 + usize::from(len)];
                packet[..2].copy_from_slice(&len.to_be_bytes());
                if input.read_exact(&mut packet[2..]).await.is_err()
                    || connection.write(&packet, None).await.is_err()
                {
                    break;
                }
            }
        };
        tokio::select! {
            () = receive => {}
            () = send => {}
        }
        let _ = self.connection.close().await;
    }
}

/// Tells a client that it can't connect, before there is a connection.
pub const REFUSAL: &[u8] = &[
    21, 0xfe, 0xfd, // an alert of DTLS 1.2
    0, 0, 0, 0, 0, 0, 0, 0, // the first packet, not encrypted
    0, 2, 2, 40, // 2 bytes: fatal, "handshake failure"
];

/// The complete messages in a packet. Something else after them would make the
/// rest of the stream unreadable.
fn messages(packet: &[u8]) -> &[u8] {
    let mut end = 0;
    while let Some((len, rest)) = packet[end..].split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len));
        if rest.len() < len {
            break;
        }
        end += 2 + len;
    }
    &packet[..end]
}

struct Socket(UdpSocket);

#[async_trait]
impl Packets for Socket {
    /// An error means that nobody uses the port of the server.
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buffer).await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.0.send(packet).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_takes_complete_messages() {
        for (packet, expected) in [
            (&b""[..], 0),
            (b"\0", 0),
            (b"\0\x02ab", 4),
            (b"\0\x02a", 0),
            (b"\0\x02ab\0\x01c", 7),
            (b"\0\x02ab\0\x02c", 4),
            (b"\0\x02ab\0", 4),
        ] {
            assert_eq!(messages(packet).len(), expected, "{packet:?}");
        }
    }
}
