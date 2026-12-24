//! TLS for listeners.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use rdns_dtls::Settings;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};

use crate::certificate::{Certificate, Loaded, certificates};

#[derive(Debug, Clone)]
pub struct TlsFiles {
    pub certificate: Arc<Certificate>,
    /// Clients need a certificate signed by one of these.
    pub client_ca: Option<PathBuf>,
}

impl TlsFiles {
    /// Reads the files. `protocols` are those that can run over the
    /// connection, or empty if clients needn't name one.
    pub fn load(&self, protocols: &[&[u8]]) -> anyhow::Result<ServerConfig> {
        // Mistakes should stop the start, not the first client.
        self.certificate.get()?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?;
        let config = match &self.client_ca {
            None => config.with_no_client_auth(),
            Some(path) => {
                let mut roots = RootCertStore::empty();
                for certificate in certificates(path)? {
                    roots.add(certificate)?;
                }
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .with_context(|| format!("using {}", path.display()))?;
                config.with_client_cert_verifier(verifier)
            }
        };
        let mut config = config.with_cert_resolver(self.certificate.clone());
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        Ok(config)
    }
}

impl TlsFiles {
    /// DTLS has another library, so this has to be done for each certificate.
    pub(crate) fn load_dtls(&self, certificate: &Loaded) -> anyhow::Result<Settings> {
        let roots = self.client_ca.as_ref().map(|path| {
            let mut roots = RootCertStore::empty();
            for certificate in certificates(path)? {
                roots.add(certificate)?;
            }
            anyhow::Ok(roots)
        });
        Settings::server(
            certificate.chain.clone(),
            &certificate.key,
            roots.transpose()?,
        )
    }
}

/// How many cipher suites and groups count. Real clients have fewer.
const MAX_VALUES: usize = 64;

/// Tells TLS implementations apart, and so kinds of devices.
/// This is `<version>,<cipher suites>,<extensions>,<groups>,<formats>` as in JA3,
/// with a `-` for what isn't used.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Fingerprint(pub(crate) Arc<str>);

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
        // Clients could send thousands.
        let list = |values: Vec<u16>| {
            let values = values.iter().take(MAX_VALUES);
            values.map(u16::to_string).collect::<Vec<_>>().join("-")
        };
        Self(format!("-,{},-,{},-", list(suites), list(groups)).into())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The fingerprint of one client, once it has said hello.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seen(Arc<OnceLock<Fingerprint>>);

impl Seen {
    pub(crate) fn get(&self) -> Option<Fingerprint> {
        self.0.get().cloned()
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
