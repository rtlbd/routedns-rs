//! Tenants that are known by the server name in TLS, for clients that don't
//! come through HAProxy. The rules and the files are those of HAProxy.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use jiff::Timestamp;
use rdns_core::metrics::{CounterMap, Metrics};
use rdns_core::{Resolver, Service, TenantId};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::passes::Passes;
use crate::reload::{self, Reload};
use crate::sessions::Sessions;
use crate::tenant_source::{Source, Subscription};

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
    /// Lines with a tenant and `1`, or `0` if it is inactive. With a `source`,
    /// this is a copy.
    map: PathBuf,
    /// Lines with a tenant and `1` if it is suspended. It can be missing.
    suspended_map: PathBuf,
    refresh: Duration,
    source: Option<Source>,
    /// How many there are of each status.
    count: CounterMap,
    known: RwLock<HashMap<String, Status>>,
    /// Connections are closed when their tenant is suspended or removed.
    sessions: Arc<Sessions>,
    /// What clients of a tenant have done last.
    activity: Mutex<HashMap<TenantId, Activity>>,
    /// Tells others about changes.
    changed: watch::Sender<()>,
    /// Held while the files are read, so that nothing older replaces a change.
    changing: tokio::sync::Mutex<()>,
}

/// The last time that a client of a tenant has connected, and that one was
/// turned away.
#[derive(Debug, Clone, Default)]
pub(crate) struct Activity {
    pub seen: Option<Visit>,
    pub refused: Option<(Visit, &'static str)>,
}

#[derive(Debug, Clone)]
pub(crate) struct Visit {
    pub at: Timestamp,
    pub ip: IpAddr,
    pub listener: Arc<str>,
}

/// How a listener treats clients depending on their tenant.
pub struct TenantAccess {
    pub tenants: Arc<Tenants>,
    /// Answers the queries of inactive tenants.
    pub inactive: Arc<dyn Resolver>,
    /// Lets these clients through the SNI proxy.
    pub passes: Option<Arc<Passes>>,
}

impl Tenants {
    pub fn new(
        zone: &str,
        map: PathBuf,
        suspended_map: PathBuf,
        refresh: Duration,
        source: Option<Source>,
        metrics: &Metrics,
        sessions: Arc<Sessions>,
    ) -> Self {
        Self {
            zone: zone.trim_matches('.').to_ascii_lowercase(),
            map,
            suspended_map,
            refresh,
            source,
            count: metrics.map("tenants.status"),
            known: RwLock::default(),
            sessions,
            activity: Mutex::default(),
            changed: watch::Sender::new(()),
            changing: tokio::sync::Mutex::default(),
        }
    }

    /// The tenant in a server name, whether it exists or not.
    pub(crate) fn by_name(&self, server_name: &str) -> Option<TenantId> {
        let name = server_name.to_ascii_lowercase();
        let code = name.strip_suffix(&self.zone)?.strip_suffix('.')?;
        is_code(code).then(|| TenantId::new(code))?
    }

    /// Whether tenants can have this name, or it is what their names end with.
    pub(crate) fn has_name(&self, server_name: &str) -> bool {
        let name = server_name.to_ascii_lowercase();
        let rest = name.strip_suffix(&self.zone);
        rest.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    }

    /// Whether the API with the list didn't work the last time.
    pub(crate) fn is_outdated(&self) -> bool {
        self.source.as_ref().is_some_and(Source::has_failed)
    }

    /// Finishes after each change from now on.
    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// `None` if there is no such tenant.
    pub(crate) fn status(&self, tenant: &TenantId) -> Option<Status> {
        self.known.read().unwrap().get(tenant.as_str()).copied()
    }

    pub(crate) fn subscription(&self, tenant: &TenantId) -> Option<Subscription> {
        self.source.as_ref()?.subscription(tenant.as_str())
    }

    /// Notes that a client of this tenant is here, or why it can't be.
    pub(crate) fn note(
        &self,
        tenant: &TenantId,
        ip: IpAddr,
        listener: &Arc<str>,
        result: Result<(), &'static str>,
    ) {
        // Anyone can ask for others, without end.
        if self.status(tenant).is_none() {
            return;
        }
        let visit = Visit {
            at: Timestamp::now(),
            ip,
            listener: listener.clone(),
        };
        let mut activity = self.activity.lock().unwrap();
        let activity = activity.entry(tenant.clone()).or_default();
        match result {
            Ok(()) => activity.seen = Some(visit),
            Err(reason) => activity.refused = Some((visit, reason)),
        }
    }

    pub(crate) fn activity(&self, tenant: &TenantId) -> Activity {
        let activity = self.activity.lock().unwrap();
        activity.get(tenant).cloned().unwrap_or_default()
    }

    /// All tenants, in the order of their codes.
    pub(crate) fn list(&self) -> Vec<(TenantId, Status)> {
        let known = self.known.read().unwrap();
        let tenants = known.iter();
        let mut tenants: Vec<_> = tenants
            .filter_map(|(code, status)| Some((TenantId::new(code)?, *status)))
            .collect();
        tenants.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));
        tenants
    }

    /// Asks the API for the list now, if there is one, and reads the files.
    pub(crate) async fn refresh(&self) -> anyhow::Result<()> {
        if let Some(source) = &self.source {
            source.update().await?;
        }
        self.load().await
    }

    /// Changes the file with the suspended tenants, and applies it at once.
    pub(crate) async fn suspend(&self, tenant: &TenantId, suspend: bool) -> anyhow::Result<()> {
        let _changing = self.changing.lock().await;
        let before = self.read_suspended().await?;
        let after = with_suspended(&before, tenant.as_str(), suspend);
        if after != before {
            reload::replace(&self.suspended_map, &after)
                .await
                .with_context(|| format!("writing {}", self.suspended_map.display()))?;
        }
        self.read().await
    }

    async fn read_suspended(&self) -> anyhow::Result<String> {
        match tokio::fs::read_to_string(&self.suspended_map).await {
            // It is only created when the first tenant is suspended.
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            result => result.with_context(|| format!("reading {}", self.suspended_map.display())),
        }
    }

    /// Only while `changing` is held.
    async fn read(&self) -> anyhow::Result<()> {
        let map = match &self.source {
            Some(source) => source.map(&self.map).await?,
            None => tokio::fs::read_to_string(&self.map)
                .await
                .with_context(|| format!("reading {}", self.map.display()))?,
        };
        let known = parse(&map, &self.read_suspended().await?);
        let mut current = self.known.write().unwrap();
        if *current != known {
            let count = |status| known.values().filter(|s| **s == status).count();
            let active = count(Status::Active);
            let inactive = count(Status::Inactive);
            let suspended = count(Status::Suspended);
            info!(active, inactive, suspended, "tenants loaded");
            self.count.set("active", active as i64);
            self.count.set("inactive", inactive as i64);
            self.count.set("suspended", suspended as i64);
            *current = known;
            drop(current);
            let mut activity = self.activity.lock().unwrap();
            activity.retain(|tenant, _| self.status(tenant).is_some());
            drop(activity);
            self.sessions.close(|session| {
                let tenant = session.tenant.as_ref();
                let status = tenant.map(|tenant| self.status(tenant));
                matches!(status, Some(None | Some(Status::Suspended)))
            });
            self.changed.send_replace(());
        }
        Ok(())
    }
}

#[async_trait]
impl Reload for Tenants {
    const WHAT: &str = "tenants";

    async fn load(&self) -> anyhow::Result<()> {
        let _changing = self.changing.lock().await;
        self.read().await
    }
}

/// Whether this can be the code of a tenant, which is a part of a domain name.
pub(crate) fn is_code(code: &str) -> bool {
    let is_valid = |c: char| c.is_ascii_alphanumeric() || c == '-';
    (1..=63).contains(&code.len())
        && code.chars().all(is_valid)
        && !code.starts_with('-')
        && !code.ends_with('-')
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

/// The map with or without this tenant. Everything else stays as it is.
fn with_suspended(map: &str, code: &str, suspend: bool) -> String {
    let is_other = |line: &&str| {
        let key = line.split_whitespace().next();
        !key.is_some_and(|key| key.eq_ignore_ascii_case(code))
    };
    let lines = map.lines().filter(is_other);
    let mut map: String = lines.flat_map(|line| [line, "\n"]).collect();
    if suspend {
        map += &format!("{code} 1\n");
    }
    map
}

/// The keys and values of a HAProxy map.
pub(crate) fn entries(map: &str) -> impl Iterator<Item = (String, &str)> {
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
        // After a restart, clients don't have to wait for the API.
        let mut pause = Duration::ZERO;
        if let Some(source) = &self.source {
            let copy = tokio::fs::read_to_string(&self.map).await;
            if !copy.is_ok_and(|copy| source.restore(&copy)) {
                // The failure is in the log, and it is tried again.
                let _ = source.update().await;
                pause = source.pause();
            }
        }
        reload::start(&self, self.refresh).await;
        if self.source.is_none() {
            return Ok(());
        }
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(pause).await;
                let Some(this) = this.upgrade() else { return };
                let Some(source) = &this.source else { return };
                // The failure is in the log, and it is tried again.
                let _ = source.update().await;
                pause = source.pause();
                // Failures are in the log when the files are read again.
                let _ = this.load().await;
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
        let tenants = Tenants::new(
            "DNS.example.",
            "a".into(),
            "b".into(),
            Duration::MAX,
            None,
            &Metrics::default(),
            Arc::default(),
        );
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
        assert_eq!(
            known,
            HashMap::from(expected.map(|(k, v)| (k.to_owned(), v)))
        );
    }

    #[test]
    fn changes_only_one_suspended_tenant() {
        let map = "# by hand\nBad 1\nbad-2 1\nold 0";
        for (code, suspend, expected) in [
            ("bad", false, "# by hand\nbad-2 1\nold 0\n"),
            ("bad", true, "# by hand\nbad-2 1\nold 0\nbad 1\n"),
            ("old", true, "# by hand\nBad 1\nbad-2 1\nold 1\n"),
        ] {
            assert_eq!(with_suspended(map, code, suspend), expected);
        }
        assert_eq!(with_suspended("", "a", true), "a 1\n");
        assert_eq!(with_suspended("a 1\n", "a", false), "");
    }

    #[tokio::test]
    async fn keeps_tenants_while_a_file_is_unreadable() {
        let directory = std::env::temp_dir().join(format!("rdns-tenants-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (map, suspended) = (directory.join("map"), directory.join("suspended"));
        let tenants = Tenants::new(
            "t",
            map.clone(),
            suspended.clone(),
            Duration::MAX,
            None,
            &Metrics::default(),
            Arc::default(),
        );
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
