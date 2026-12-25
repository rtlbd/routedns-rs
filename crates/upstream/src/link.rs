//! Encrypts the connections between two of our own servers. Both know a secret,
//! and the keys of both sides are made from it, so there are no certificates
//! that someone has to renew. The PROXY header is inside, so nobody on the way
//! learns which client asks for what.

use std::io;
use std::sync::Arc;

use anyhow::ensure;
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::aws_lc_rs::{default_provider, sign::any_eddsa_type};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    PeerIncompatible, ServerConfig, SignatureScheme,
};

/// Nobody can guess longer ones.
pub const MIN_SECRET: usize = 32;

/// Another version of the protocol gets another name.
const PROTOCOL: &[u8] = b"routedns-rs-link/1";

/// What an Ed25519 key in the format PKCS#8 starts with.
const PKCS8: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Both sides of the encryption that belongs to a secret.
#[derive(Clone)]
pub struct Link {
    pub client: Arc<ClientConfig>,
    pub server: Arc<ServerConfig>,
}

impl Link {
    pub fn new(secret: &str) -> anyhow::Result<Self> {
        ensure!(
            secret.len() >= MIN_SECRET,
            "a shared secret needs at least {MIN_SECRET} characters, \
             such as those from: openssl rand -hex 32"
        );
        let client = key(secret, b"client")?;
        let server = key(secret, b"server")?;
        let trust = |key: &CertifiedKey| {
            Arc::new(Pinned {
                key: key.cert[0].clone(),
                algorithms: default_provider().signature_verification_algorithms,
            })
        };
        let (trust_client, trust_server) = (trust(&client), trust(&server));
        let provider = Arc::new(default_provider());

        let mut client_side = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(trust_server)
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(client)));
        client_side.alpn_protocols = vec![PROTOCOL.into()];
        // There is only one name, and it isn't a real one.
        client_side.enable_sni = false;
        // Each client has its own connection, and they shouldn't be linkable.
        client_side.resumption = Resumption::disabled();

        let mut server_side = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(trust_client)
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(server)));
        server_side.alpn_protocols = vec![PROTOCOL.into()];
        server_side.send_tls13_tickets = 0;
        Ok(Self {
            client: Arc::new(client_side),
            server: Arc::new(server_side),
        })
    }

    /// The server is known by its key, so this is only for the interface.
    pub(crate) fn server_name() -> ServerName<'static> {
        ServerName::try_from("link.invalid").expect("this is a valid name")
    }
}

/// Says what is most likely wrong if there is no encryption.
pub(crate) fn explain(error: io::Error) -> io::Error {
    let tls = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
    let text = match tls {
        Some(Error::InvalidCertificate(_)) => "the other server has another shared-secret",
        _ if error.kind() == io::ErrorKind::UnexpectedEof => {
            "the other server doesn't encrypt: it has no shared-secret, or an older version"
        }
        _ => return error,
    };
    io::Error::other(text)
}

/// The key of one side.
fn key(secret: &str, side: &[u8]) -> anyhow::Result<Arc<CertifiedKey>> {
    let failed = |_| anyhow::anyhow!("can't make a key from the shared secret");
    let mut pkcs8 = PKCS8.to_vec();
    let mut seed = [0; 32];
    Salt::new(HKDF_SHA256, PROTOCOL)
        .extract(secret.as_bytes())
        .expand(&[side], HKDF_SHA256)
        .and_then(|key| key.fill(&mut seed))
        .map_err(failed)?;
    pkcs8.extend(seed);
    let key = any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8))?;
    let public = key.public_key().ok_or(Error::General("no key".into()))?;
    let public = CertificateDer::from(public.to_vec());
    Ok(Arc::new(CertifiedKey::new(vec![public], key)))
}

/// Trusts a single key.
#[derive(Debug)]
struct Pinned {
    key: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Pinned {
    fn check(&self, key: &CertificateDer<'_>) -> Result<(), Error> {
        if *key == self.key {
            Ok(())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn check_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let key = SubjectPublicKeyInfoDer::from(key.as_ref());
        verify_tls13_signature_with_raw_key(message, &key, signature, &self.algorithms)
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(key)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(key)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use rustls::client::ResolvesClientCert;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    const SECRET: &str = "one secret for both of the servers";

    /// Whether the server gets anything from this client.
    async fn is_accepted(server: &Link, client: Arc<ClientConfig>) -> bool {
        let (near, far) = duplex(1 << 16);
        let acceptor = TlsAcceptor::from(server.server.clone());
        let server = tokio::spawn(async move {
            let mut stream = acceptor.accept(far).await.ok()?;
            stream.read_u8().await.ok()
        });
        let connector = TlsConnector::from(client);
        if let Ok(mut stream) = connector.connect(Link::server_name(), near).await {
            // It only learns later that the server has refused it.
            let _ = stream.write_u8(7).await;
            let _ = stream.flush().await;
            return server.await.unwrap() == Some(7);
        }
        false
    }

    #[tokio::test]
    async fn both_sides_have_to_know_the_secret() {
        let ours = Link::new(SECRET).unwrap();
        let same = Link::new(SECRET).unwrap();
        let other = Link::new(&SECRET.to_uppercase()).unwrap();
        assert!(is_accepted(&ours, same.client).await);
        // Here, the client notices it.
        assert!(!is_accepted(&ours, other.client.clone()).await);

        // Clients that don't care who the server is, with another key, with the
        // one of the server, or without any
        let server = AlwaysResolvesClientRawPublicKeys::new(key(SECRET, b"server").unwrap());
        let resolvers: [Option<Arc<dyn ResolvesClientCert>>; 3] = [
            Some(other.client.client_auth_cert_resolver.clone()),
            Some(Arc::new(server)),
            None,
        ];
        for resolver in resolvers {
            let trust = Pinned {
                key: key(SECRET, b"server").unwrap().cert[0].clone(),
                algorithms: default_provider().signature_verification_algorithms,
            };
            let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(trust));
            let mut config = match resolver {
                Some(resolver) => config.with_client_cert_resolver(resolver),
                None => config.with_no_client_auth(),
            };
            config.alpn_protocols = vec![PROTOCOL.into()];
            assert!(!is_accepted(&ours, Arc::new(config)).await);
        }
    }

    #[test]
    fn secrets_cant_be_short() {
        assert!(Link::new(&"a".repeat(MIN_SECRET - 1)).is_err());
        assert!(Link::new(&"a".repeat(MIN_SECRET)).is_ok());
    }
}
