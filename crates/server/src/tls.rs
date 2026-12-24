//! TLS for listeners.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use rdns_dtls::Settings;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};

#[derive(Debug, Clone)]
pub struct TlsFiles {
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Clients need a certificate signed by one of these.
    pub client_ca: Option<PathBuf>,
}

impl TlsFiles {
    /// Reads the files. `protocols` are those that can run over the
    /// connection, or empty if clients needn't name one.
    pub fn load(&self, protocols: &[&[u8]]) -> anyhow::Result<ServerConfig> {
        let certificates = certificates(&self.certificate)?;
        let key = PrivateKeyDer::from_pem_file(&self.key)
            .with_context(|| format!("reading {}", self.key.display()))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?;
        let config = match &self.client_ca {
            None => config.with_no_client_auth(),
            Some(path) => {
                let mut roots = RootCertStore::empty();
                for certificate in self::certificates(path)? {
                    roots.add(certificate)?;
                }
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .with_context(|| format!("using {}", path.display()))?;
                config.with_client_cert_verifier(verifier)
            }
        };
        let mut config = config.with_single_cert(certificates, key)?;
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        Ok(config)
    }
}

impl TlsFiles {
    pub(crate) fn load_dtls(&self) -> anyhow::Result<Settings> {
        // Finds a key that doesn't belong to the certificate.
        self.load(&[])?;
        let key = PrivateKeyDer::from_pem_file(&self.key)?;
        let roots = self.client_ca.as_ref().map(|path| {
            let mut roots = RootCertStore::empty();
            for certificate in certificates(path)? {
                roots.add(certificate)?;
            }
            anyhow::Ok(roots)
        });
        Settings::server(certificates(&self.certificate)?, &key, roots.transpose()?)
    }
}

/// Tells TLS implementations apart, and so kinds of devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Fingerprint(pub(crate) u64);

impl Fingerprint {
    /// Only takes what a device always sends. Browsers change the order of
    /// extensions each time, and add random values. Over QUIC, they leave out
    /// what is only for older versions of TLS.
    fn new(hello: &ClientHello<'_>) -> Self {
        let suites = hello.cipher_suites().iter().map(|suite| u16::from(*suite));
        let groups = hello.named_groups().unwrap_or_default();
        let groups = groups.iter().map(|group| u16::from(*group));
        Self::of(suites.collect(), groups.collect())
    }

    fn of(mut suites: Vec<u16>, mut groups: Vec<u16>) -> Self {
        // RFC 8701
        let is_random = |value: &u16| value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff;
        suites.retain(|suite| !is_random(suite));
        groups.retain(|group| !is_random(group));
        let is_tls13 = |suite: &u16| suite >> 8 == 0x13;
        if suites.iter().any(is_tls13) {
            suites.retain(is_tls13);
        }
        let mut hasher = DefaultHasher::new();
        (suites, groups).hash(&mut hasher);
        Self(hasher.finish())
    }
}

/// The fingerprint of one client, once it has said hello.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seen(Arc<OnceLock<Fingerprint>>);

impl Seen {
    pub(crate) fn get(&self) -> Option<Fingerprint> {
        self.0.get().copied()
    }
}

/// A configuration for a single connection, which notes the fingerprint.
pub(crate) fn observe(config: &ServerConfig) -> (ServerConfig, Seen) {
    let seen = Seen::default();
    let mut config = config.clone();
    config.cert_resolver = Arc::new(Observer {
        certificates: config.cert_resolver,
        seen: seen.clone(),
    });
    (config, seen)
}

/// Choosing the certificate is when rustls shows what the client sent.
#[derive(Debug)]
struct Observer {
    certificates: Arc<dyn ResolvesServerCert>,
    seen: Seen,
}

impl ResolvesServerCert for Observer {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.seen.0.get_or_init(|| Fingerprint::new(&hello));
        self.certificates.resolve(hello)
    }
}

fn certificates(path: &PathBuf) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| format!("reading {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_only_has_what_is_stable() {
        let of = |suites: &[u16], groups: &[u16]| Fingerprint::of(suites.into(), groups.into());
        let device = of(&[0x1301, 0x1302, 0xc02b], &[29, 23]);
        // Another connection, with other random values
        assert_eq!(
            device,
            of(&[0x2a2a, 0x1301, 0x1302, 0xc02b], &[0xfafa, 29, 23])
        );
        // Over QUIC
        assert_eq!(device, of(&[0x1301, 0x1302], &[29, 23]));
        for other in [
            of(&[0x1302, 0x1301, 0xc02b], &[29, 23]),
            of(&[0x1301, 0x1302, 0xc02b], &[23, 29]),
            of(&[0xc02b], &[29, 23]),
            of(&[0xc02c], &[29, 23]),
        ] {
            assert_ne!(device, other);
        }
    }
}
