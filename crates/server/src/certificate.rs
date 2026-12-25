//! Certificates that are read again after they were renewed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use async_trait::async_trait;
use jiff::Timestamp;
use rdns_core::Service;
use rdns_core::metrics::{CounterMap, Metrics};
use rdns_upstream::private_key;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{info, warn};

use crate::reload::{self, Reload};

/// How often to look for new files. Notifications by the system don't work
/// with everything that containers get their files from.
const REFRESH: Duration = Duration::from_secs(5);
/// Most are renewed long before.
pub(crate) const WARNING_DAYS: i64 = 14;

/// A certificate with its key, for all listeners that use these files.
#[derive(Debug)]
pub struct Certificate {
    pub(crate) chain: PathBuf,
    key: PathBuf,
    current: RwLock<Option<Arc<Loaded>>>,
    /// What couldn't be done with the files the last time.
    failure: RwLock<Option<String>>,
    /// The days that were left at the last warning.
    warned: AtomicI64,
    days: CounterMap,
}

#[derive(Debug)]
pub(crate) struct Loaded {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    certified: Arc<CertifiedKey>,
    end: Timestamp,
}

impl Certificate {
    pub fn new(chain: PathBuf, key: PathBuf, metrics: &Metrics) -> Self {
        Self {
            chain,
            key,
            current: RwLock::default(),
            failure: RwLock::default(),
            warned: AtomicI64::new(i64::MAX),
            days: metrics.map("certificate.days"),
        }
    }

    /// The certificate as it is now. The files are only read by the first
    /// call, and then in the background.
    pub(crate) fn get(&self) -> anyhow::Result<Arc<Loaded>> {
        if let Some(loaded) = self.current() {
            return Ok(loaded);
        }
        self.read()?;
        self.current().context("is set by read()")
    }

    fn current(&self) -> Option<Arc<Loaded>> {
        self.current.read().unwrap().clone()
    }

    /// When the current one expires.
    pub(crate) fn end(&self) -> Option<Timestamp> {
        self.current().map(|loaded| loaded.end)
    }

    /// What can't be done with the files at the moment. The reason is missing,
    /// since it could have a part of the key in it.
    pub(crate) fn failure(&self) -> Option<String> {
        self.failure.read().unwrap().clone()
    }

    /// Reads the files, and uses them for new connections if they have changed.
    pub fn read(&self) -> anyhow::Result<()> {
        let result = self.try_read();
        // Only what was added as the context.
        let failure = result.as_ref().err().map(ToString::to_string);
        *self.failure.write().unwrap() = failure;
        result
    }

    fn try_read(&self) -> anyhow::Result<()> {
        let chain = certificates(&self.chain)?;
        let key = private_key(&self.key)?;
        let old = self.current();
        let is_same = |old: &Arc<Loaded>| old.chain == chain && old.key == key;
        let loaded = match old.clone().filter(is_same) {
            Some(loaded) => loaded,
            None => {
                let loaded = Arc::new(Loaded::new(chain, key, self)?);
                if old.is_some() {
                    ensure!(
                        loaded.end > Timestamp::now(),
                        "the new certificate in {} has expired",
                        self.chain.display()
                    );
                    info!(file = %self.chain.display(), end = %loaded.end, "using a new certificate");
                }
                *self.current.write().unwrap() = Some(loaded.clone());
                loaded
            }
        };
        self.watch_end(loaded.end);
        Ok(())
    }

    fn watch_end(&self, end: Timestamp) {
        let seconds = end.as_second() - Timestamp::now().as_second();
        let days = seconds.div_euclid(24 * 60 * 60);
        self.days.set(&self.chain.display().to_string(), days);
        // Once a day.
        if self.warned.swap(days, Ordering::Relaxed) != days && days < WARNING_DAYS {
            if days < 0 {
                warn!(file = %self.chain.display(), %end, "the certificate has expired");
            } else {
                warn!(file = %self.chain.display(), %end, days, "the certificate expires soon");
            }
        }
    }
}

impl Loaded {
    fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        files: &Certificate,
    ) -> anyhow::Result<Self> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        // Also finds a key that belongs to another certificate, as while only
        // one of the files is new.
        let certified = CertifiedKey::from_der(chain.clone(), key.clone_key(), &provider);
        let certified = certified.with_context(|| {
            let (chain, key) = (files.chain.display(), files.key.display());
            format!("using {chain} with {key}")
        })?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&chain[0])
            .map_err(|error| anyhow!("reading {}: {error}", files.chain.display()))?;
        let end = parsed.validity().not_after.timestamp();
        Ok(Self {
            end: Timestamp::from_second(end).unwrap_or(Timestamp::MAX),
            certified: Arc::new(certified),
            chain,
            key,
        })
    }
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current().map(|loaded| loaded.certified.clone())
    }
}

#[async_trait]
impl Reload for Certificate {
    const WHAT: &str = "certificate";

    async fn load(&self) -> anyhow::Result<()> {
        // Two small files on this machine
        self.read()
    }
}

#[async_trait]
impl Service for Certificate {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        self.get()?;
        reload::start(&self, REFRESH).await;
        Ok(())
    }
}

/// Reads a file with one or more certificates.
pub(crate) fn certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        !certificates.is_empty(),
        "there is no certificate in {}",
        path.display()
    );
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, date_time_ymd};

    use super::*;

    fn write(certificate: &Certificate, year: i32) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["a.example".into()]).unwrap();
        params.not_after = date_time_ymd(year, 1, 1);
        let signed = params.self_signed(&key).unwrap();
        std::fs::write(&certificate.chain, signed.pem()).unwrap();
        std::fs::write(&certificate.key, key.serialize_pem()).unwrap();
    }

    #[test]
    fn uses_new_files_only_if_they_work() {
        let directory = std::env::temp_dir().join(format!("rdns-cert-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let metrics = Metrics::default();
        let path = |name: &str| directory.join(name);
        let certificate = Certificate::new(path("chain.pem"), path("key.pem"), &metrics);
        assert!(certificate.get().is_err());

        write(&certificate, 4000);
        let first = certificate.get().unwrap();
        let days = metrics.map("certificate.days");
        let label = path("chain.pem").display().to_string();
        assert!(days.get(&label) > 300_000);
        certificate.read().unwrap();
        assert!(Arc::ptr_eq(&first, &certificate.get().unwrap()));

        // Only one of the files, half of it, nothing, and an old one
        let is_kept = |what: &str| {
            assert!(certificate.read().is_err(), "{what}");
            assert!(Arc::ptr_eq(&first, &certificate.get().unwrap()), "{what}");
        };
        let old_key = std::fs::read(path("key.pem")).unwrap();
        write(&certificate, 4001);
        let new_key = std::fs::read(path("key.pem")).unwrap();
        std::fs::write(path("key.pem"), old_key).unwrap();
        is_kept("other key");
        std::fs::write(path("key.pem"), &new_key[..new_key.len() / 2]).unwrap();
        is_kept("half a key");
        // Line breaks can get lost when it is copied.
        std::fs::write(path("key.pem"), "-----BEGIN PRIVATE KEY-----MIIE").unwrap();
        let error = format!("{:#}", certificate.read().unwrap_err());
        assert!(
            error.ends_with("key.pem: it isn't a valid PEM file"),
            "{error}"
        );
        std::fs::write(path("key.pem"), &new_key).unwrap();
        let chain = std::fs::read(path("chain.pem")).unwrap();
        std::fs::write(path("chain.pem"), "").unwrap();
        is_kept("empty");
        std::fs::remove_file(path("chain.pem")).unwrap();
        is_kept("missing");
        write(&certificate, 2020);
        is_kept("expired");

        std::fs::write(path("chain.pem"), chain).unwrap();
        std::fs::write(path("key.pem"), new_key).unwrap();
        certificate.read().unwrap();
        assert!(!Arc::ptr_eq(&first, &certificate.get().unwrap()));

        // At the start, an old one is better than nothing.
        let other = Certificate::new(path("chain.pem"), path("key.pem"), &metrics);
        write(&other, 2020);
        other.get().unwrap();
        assert!(days.get(&label) < 0);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
