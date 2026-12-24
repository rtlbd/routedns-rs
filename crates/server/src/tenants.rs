//! Tenants that are known by the server name in TLS, for clients that don't
//! come through HAProxy. The rules and the files are those of HAProxy.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use rdns_core::{Resolver, Service, TenantId};
use tracing::{info, warn};

/// What the maps say about a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active,
    /// Expired. It can still connect, or else its devices would be offline.
    Inactive,
    Suspended,
}

/// The tenants that exist. There are none until this service is started.
pub struct Tenants {
    /// Clients ask for `<tenant>.<zone>`.
    zone: String,
    /// Lines with a tenant and `1`, or `0` if it is inactive.
    map: PathBuf,
    /// Lines with a tenant and `1` if it is suspended. It can be missing.
    suspended_map: PathBuf,
    refresh: Duration,
    known: RwLock<HashMap<String, Status>>,
}

/// How a listener treats clients depending on their tenant.
pub struct TenantAccess {
    pub tenants: Arc<Tenants>,
    /// Answers the queries of inactive tenants.
    pub inactive: Arc<dyn Resolver>,
}

impl Tenants {
    pub fn new(zone: &str, map: PathBuf, suspended_map: PathBuf, refresh: Duration) -> Self {
        Self {
            zone: zone.trim_matches('.').to_ascii_lowercase(),
            map,
            suspended_map,
            refresh,
            known: RwLock::default(),
        }
    }

    /// The tenant in a server name, whether it exists or not.
    pub(crate) fn by_name(&self, server_name: &str) -> Option<TenantId> {
        let name = server_name.to_ascii_lowercase();
        let code = name.strip_suffix(&self.zone)?.strip_suffix('.')?;
        let is_valid = |c: char| c.is_ascii_alphanumeric() || c == '-';
        if !code.chars().all(is_valid) || code.starts_with('-') || code.ends_with('-') {
            return None;
        }
        TenantId::new(code)
    }

    /// `None` if there is no such tenant.
    pub(crate) fn status(&self, tenant: &TenantId) -> Option<Status> {
        self.known.read().unwrap().get(tenant.as_str()).copied()
    }

    /// Reads both files, or changes nothing.
    async fn load(&self) -> anyhow::Result<()> {
        let map = tokio::fs::read_to_string(&self.map)
            .await
            .with_context(|| format!("reading {}", self.map.display()))?;
        let suspended = match tokio::fs::read_to_string(&self.suspended_map).await {
            // It is only created when the first tenant is suspended.
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            result => {
                result.with_context(|| format!("reading {}", self.suspended_map.display()))?
            }
        };
        let known = parse(&map, &suspended);
        let mut current = self.known.write().unwrap();
        if *current != known {
            let count = |status| known.values().filter(|s| **s == status).count();
            info!(
                active = count(Status::Active),
                inactive = count(Status::Inactive),
                suspended = count(Status::Suspended),
                "tenants loaded"
            );
            *current = known;
        }
        Ok(())
    }
}

fn parse(map: &str, suspended: &str) -> HashMap<String, Status> {
    let mut known = HashMap::new();
    for (tenant, value) in entries(map) {
        match value {
            "1" => known.insert(tenant, Status::Active),
            "0" => known.insert(tenant, Status::Inactive),
            _ => {
                warn!(tenant, value, "tenant ignored: the value is not 0 or 1");
                None
            }
        };
    }
    for (tenant, value) in entries(suspended) {
        if let Some(status) = known.get_mut(&tenant).filter(|_| value == "1") {
            *status = Status::Suspended;
        }
    }
    known
}

/// The keys and values of a HAProxy map.
fn entries(map: &str) -> impl Iterator<Item = (String, &str)> {
    let lines = map.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    lines.filter_map(|line| {
        let mut fields = line.split_whitespace();
        Some((fields.next()?.to_ascii_lowercase(), fields.next()?))
    })
}

#[async_trait]
impl Service for Tenants {
    /// Loads the maps and keeps them up to date from then on. Without them no
    /// tenant is known, but clients that come through HAProxy can be served.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let mut failed = false;
        if let Err(error) = self.load().await {
            warn!("no tenants can be found by their server name: {error:#}");
            failed = true;
        }
        let refresh = self.refresh;
        let tenants = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(refresh).await;
                let Some(tenants) = tenants.upgrade() else {
                    return;
                };
                let result = tenants.load().await;
                // Not every few seconds.
                if let Err(error) = &result
                    && !failed
                {
                    warn!("keeping the previous tenants: {error:#}");
                }
                failed = result.is_err();
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_in_server_name() {
        let tenants = Tenants::new("DNS.example.", "a".into(), "b".into(), Duration::MAX);
        for (name, expected) in [
            ("acme.dns.example", Some("acme")),
            ("ACME.dns.Example", Some("acme")),
            ("a-1.dns.example", Some("a-1")),
            ("a.b.dns.example", None),
            ("dns.example", None),
            (".dns.example", None),
            ("-a.dns.example", None),
            ("a-.dns.example", None),
            ("a_b.dns.example", None),
            ("acmedns.example", None),
            ("acme.dns.example.org", None),
            ("", None),
        ] {
            let tenant = tenants.by_name(name);
            assert_eq!(tenant.as_ref().map(TenantId::as_str), expected, "{name}");
        }
    }

    #[test]
    fn reads_maps_of_haproxy() {
        let known = parse(
            "# comment\n\nacme 1\nOld\t0\nbad 1\nodd yes\nnovalue\n",
            "# Suspended\nbad 1\nold 0\nunknown 1\n",
        );
        let expected = [
            ("acme", Status::Active),
            ("old", Status::Inactive),
            ("bad", Status::Suspended),
        ];
        assert_eq!(known, expected.map(|(k, v)| (k.to_owned(), v)).into());
    }

    #[tokio::test]
    async fn keeps_tenants_while_a_file_is_unreadable() {
        let directory = std::env::temp_dir().join(format!("rdns-tenants-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (map, suspended) = (directory.join("map"), directory.join("suspended"));
        let tenants = Tenants::new("t", map.clone(), suspended.clone(), Duration::MAX);
        let acme = TenantId::new("acme").unwrap();
        assert!(tenants.load().await.is_err());
        assert_eq!(tenants.status(&acme), None);

        std::fs::write(&map, "acme 1").unwrap();
        tenants.load().await.unwrap();
        assert_eq!(tenants.status(&acme), Some(Status::Active));

        // Nobody may get back in because this file is broken.
        std::fs::write(&suspended, "acme 1").unwrap();
        tenants.load().await.unwrap();
        std::fs::write(&suspended, b"\xff").unwrap();
        assert!(tenants.load().await.is_err());
        assert_eq!(tenants.status(&acme), Some(Status::Suspended));

        std::fs::remove_file(&suspended).unwrap();
        std::fs::write(&map, "other 1").unwrap();
        tenants.load().await.unwrap();
        assert_eq!(tenants.status(&acme), None);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
