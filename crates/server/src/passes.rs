//! Which clients the SNI proxy may serve: those at an address from which a
//! tenant with a subscription uses DNS here. Otherwise, whoever knows the
//! address of this server could go around DNS.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use ipnet::IpNet;
use jiff::{SignedDuration, Timestamp};
use rdns_core::{Service, TenantId};
use serde::{Deserialize, Serialize};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::connections::client_network;
use crate::reload;
use crate::tenants::{Status, Tenants};

const VERSION: u32 = 1;
/// How often to write new passes to the file.
const SAVE: Duration = Duration::from_secs(60);
/// How many addresses that were turned away to remember.
const MAX_REFUSED: usize = 1000;

/// What happens to clients without a subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Nothing.
    Off,
    /// They are served, and listed as if they weren't.
    Log,
    /// They are turned away.
    Enforce,
}

/// Whether a client has a subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Verdict {
    Ok,
    /// The subscription has ended.
    Inactive,
    Suspended,
    /// No tenant uses DNS from there.
    NoPass,
}

impl Verdict {
    /// For the metrics and the log.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Inactive => "inactive",
            Self::Suspended => "suspended",
            Self::NoPass => "no-pass",
        }
    }
}

pub struct Passes {
    tenants: Arc<Tenants>,
    /// How long a pass is valid after the last connection for DNS.
    ttl: Duration,
    /// Where to keep the passes and the mode. Without it, a restart forgets
    /// them, and the API can't change the mode.
    file: Option<PathBuf>,
    configured: Mode,
    state: Mutex<State>,
    /// Held while the file is written.
    saving: tokio::sync::Mutex<()>,
}

struct State {
    mode: Mode,
    /// Several tenants can share an address.
    passes: HashMap<IpNet, HashMap<TenantId, Pass>>,
    /// The connections through the proxy.
    entered: HashMap<u64, Client>,
    next: u64,
    refused: HashMap<IpNet, Refused>,
    /// Whether the file is older.
    is_changed: bool,
}

struct Pass {
    /// Connections for DNS.
    open: usize,
    /// When the last one was opened or closed.
    seen: Timestamp,
}

struct Client {
    network: IpNet,
    tenant: Option<TenantId>,
    close: CancellationToken,
}

struct Refused {
    tenant: Option<TenantId>,
    verdict: Verdict,
    site: Option<String>,
    count: u64,
    last: Timestamp,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    /// Only if the API has changed it.
    mode: Option<SavedMode>,
    passes: Vec<SavedPass>,
}

/// If someone has changed the configuration since, that counts.
#[derive(Serialize, Deserialize)]
struct SavedMode {
    configured: Mode,
    chosen: Mode,
}

#[derive(Serialize, Deserialize)]
struct SavedPass {
    network: IpNet,
    tenant: String,
    seen: Timestamp,
}

/// For the admin API.
#[derive(Debug, Serialize)]
pub(crate) struct Overview {
    pub mode: Mode,
    pub ttl: u64,
    pub passes: Vec<ShownPass>,
    /// Those that were turned away, or would be. The last one first.
    pub refused: Vec<ShownRefused>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ShownPass {
    /// An address, or a network of IPv6.
    pub ip: String,
    pub tenant: String,
    /// Whether the proxy would serve a client there because of this tenant.
    pub verdict: Verdict,
    /// Whether the tenant is connected for DNS now.
    pub connected: bool,
    pub seen_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub(crate) struct ShownRefused {
    pub ip: String,
    pub reason: Verdict,
    /// The one that has used DNS from there.
    pub tenant: Option<String>,
    /// The last site that the client has asked for, unless it was turned away
    /// before that.
    pub site: Option<String>,
    pub count: u64,
    pub last_at: Timestamp,
}

/// A connection for DNS, which gives its address a pass.
pub(crate) struct Held {
    passes: Arc<Passes>,
    network: IpNet,
    tenant: TenantId,
}

/// A connection through the proxy.
pub(crate) struct Entered {
    pub verdict: Verdict,
    pub tenant: Option<TenantId>,
    /// Whether to serve the client.
    pub is_welcome: bool,
    /// When the subscription ends.
    pub close: CancellationToken,
    passes: Arc<Passes>,
    number: u64,
}

fn shown(network: &IpNet) -> String {
    match network {
        IpNet::V4(network) => network.addr().to_string(),
        IpNet::V6(network) => network.to_string(),
    }
}

impl Passes {
    pub fn new(tenants: Arc<Tenants>, mode: Mode, ttl: Duration, file: Option<PathBuf>) -> Self {
        Self {
            tenants,
            ttl,
            file,
            configured: mode,
            state: Mutex::new(State {
                mode,
                passes: HashMap::new(),
                entered: HashMap::new(),
                next: 0,
                refused: HashMap::new(),
                is_changed: false,
            }),
            saving: tokio::sync::Mutex::default(),
        }
    }

    /// Notes that a tenant uses DNS from this address, which has to be proven.
    /// It may have no subscription, since it can get one later.
    pub(crate) fn hold(self: &Arc<Self>, tenant: &TenantId, address: IpAddr) -> Held {
        let network = client_network(address.to_canonical());
        let state = &mut *self.state.lock().unwrap();
        let passes = state.passes.entry(network).or_default();
        let pass = passes.entry(tenant.clone()).or_insert_with(|| {
            state.is_changed = true;
            Pass {
                open: 0,
                seen: Timestamp::now(),
            }
        });
        pass.open += 1;
        pass.seen = Timestamp::now();
        Held {
            passes: self.clone(),
            network,
            tenant: tenant.clone(),
        }
    }

    /// Whether this is the name of DNS itself, which everyone has to reach to
    /// get a pass.
    pub(crate) fn is_for_dns(&self, name: &str) -> bool {
        self.tenants.has_name(name)
    }

    /// Decides about a connection through the proxy.
    pub(crate) fn enter(self: &Arc<Self>, address: IpAddr, site: Option<&str>) -> Entered {
        let network = client_network(address.to_canonical());
        let now = Timestamp::now();
        let close = CancellationToken::new();
        let state = &mut *self.state.lock().unwrap();
        let (verdict, tenant) = self.find(state, &network, now);
        if verdict != Verdict::Ok && state.mode != Mode::Off {
            state.refuse(network, verdict, tenant.clone(), site, now);
        }
        // While the state is locked, so that `check` can't miss it.
        let number = state.next;
        state.next += 1;
        let client = Client {
            network,
            tenant: tenant.clone(),
            close: close.clone(),
        };
        state.entered.insert(number, client);
        Entered {
            verdict,
            tenant,
            is_welcome: verdict == Verdict::Ok || state.mode != Mode::Enforce,
            close,
            passes: self.clone(),
            number,
        }
    }

    fn is_valid(&self, pass: &Pass, now: Timestamp) -> bool {
        let age = now.duration_since(pass.seen);
        pass.open > 0 || age < SignedDuration::try_from(self.ttl).unwrap_or(SignedDuration::MAX)
    }

    fn verdict(&self, tenant: &TenantId) -> Verdict {
        match self.tenants.status(tenant) {
            Some(Status::Active) => Verdict::Ok,
            Some(Status::Inactive) => Verdict::Inactive,
            Some(Status::Suspended) => Verdict::Suspended,
            None => Verdict::NoPass,
        }
    }

    /// The tenant for an address: one with a subscription, if there is any, and
    /// of several the one that was there last.
    fn find(&self, state: &State, network: &IpNet, now: Timestamp) -> (Verdict, Option<TenantId>) {
        let passes = state.passes.get(network).into_iter().flatten();
        let valid = passes.filter(|(_, pass)| self.is_valid(pass, now));
        let known = valid.filter_map(|(tenant, pass)| {
            let verdict = self.verdict(tenant);
            (verdict != Verdict::NoPass).then_some((verdict, tenant, pass))
        });
        let best = known
            .max_by_key(|(verdict, _, pass)| (*verdict == Verdict::Ok, pass.open > 0, pass.seen));
        best.map_or((Verdict::NoPass, None), |(verdict, tenant, _)| {
            (verdict, Some(tenant.clone()))
        })
    }

    /// Closes the connections through the proxy that wouldn't be served now. An
    /// open one doesn't need a new pass, only a tenant with a subscription.
    fn check(&self) {
        let state = &mut *self.state.lock().unwrap();
        if state.mode != Mode::Enforce {
            return;
        }
        let now = Timestamp::now();
        for client in state.entered.values() {
            let tenant = client.tenant.as_ref();
            let is_paid = tenant.is_some_and(|tenant| self.verdict(tenant) == Verdict::Ok);
            if !is_paid && self.find(state, &client.network, now).0 != Verdict::Ok {
                client.close.cancel();
            }
        }
    }

    pub(crate) fn overview(&self) -> Overview {
        let now = Timestamp::now();
        let state = self.state.lock().unwrap();
        let mut passes = Vec::new();
        for (network, tenants) in &state.passes {
            for (tenant, pass) in tenants.iter().filter(|(_, pass)| self.is_valid(pass, now)) {
                passes.push(ShownPass {
                    ip: shown(network),
                    tenant: tenant.as_str().to_owned(),
                    verdict: self.verdict(tenant),
                    connected: pass.open > 0,
                    seen_at: pass.seen,
                });
            }
        }
        passes.sort_by(|a, b| (&a.tenant, &a.ip).cmp(&(&b.tenant, &b.ip)));
        let refused = state.refused.iter().map(|(network, refused)| ShownRefused {
            ip: shown(network),
            reason: refused.verdict,
            tenant: refused.tenant.as_ref().map(|t| t.as_str().to_owned()),
            site: refused.site.clone(),
            count: refused.count,
            last_at: refused.last,
        });
        let mut refused: Vec<_> = refused.collect();
        refused.sort_by_key(|refused| std::cmp::Reverse(refused.last_at));
        Overview {
            mode: state.mode,
            ttl: self.ttl.as_secs(),
            passes,
            refused,
        }
    }

    pub(crate) fn mode(&self) -> Mode {
        self.state.lock().unwrap().mode
    }

    /// Whether the mode can be changed while the server runs.
    pub(crate) fn has_file(&self) -> bool {
        self.file.is_some()
    }

    /// Changes the mode, also for the next start.
    pub(crate) async fn set_mode(&self, mode: Mode) -> anyhow::Result<()> {
        ensure!(self.has_file(), "there is no file to keep it in");
        {
            let saving = self.saving.lock().await;
            self.write(&saving, mode).await?;
            let mut state = self.state.lock().unwrap();
            if state.mode != mode {
                // They are about the other mode.
                state.refused.clear();
            }
            state.mode = mode;
        }
        self.check();
        Ok(())
    }

    /// Writes the file.
    async fn write(
        &self,
        _saving: &tokio::sync::MutexGuard<'_, ()>,
        mode: Mode,
    ) -> anyhow::Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let text = {
            let state = &mut *self.state.lock().unwrap();
            state.is_changed = false;
            let now = Timestamp::now();
            let mut saved = Vec::new();
            for (network, tenants) in &state.passes {
                for (tenant, pass) in tenants.iter().filter(|(_, pass)| self.is_valid(pass, now)) {
                    saved.push(SavedPass {
                        network: *network,
                        tenant: tenant.as_str().to_owned(),
                        // Those that are connected are there at the moment.
                        seen: if pass.open > 0 { now } else { pass.seen },
                    });
                }
            }
            let file = File {
                version: VERSION,
                mode: (mode != self.configured).then_some(SavedMode {
                    configured: self.configured,
                    chosen: mode,
                }),
                passes: saved,
            };
            serde_json::to_string(&file)?
        };
        let result = reload::replace(path, &text).await;
        if result.is_err() {
            self.state.lock().unwrap().is_changed = true;
        }
        result.with_context(|| format!("writing {}", path.display()))
    }

    async fn save(&self) -> anyhow::Result<()> {
        let saving = self.saving.lock().await;
        let mode = self.mode();
        self.write(&saving, mode).await
    }

    async fn load(&self) -> anyhow::Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let text = match tokio::fs::read(path).await {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        let file: File = serde_json::from_slice(&text)?;
        ensure!(
            file.version == VERSION,
            "unsupported version {}",
            file.version
        );
        let state = &mut *self.state.lock().unwrap();
        for saved in file.passes {
            let Some(tenant) = TenantId::new(&saved.tenant) else {
                continue;
            };
            let pass = Pass {
                open: 0,
                // Not in the future, or it would never end.
                seen: saved.seen.min(Timestamp::now()),
            };
            let passes = state.passes.entry(saved.network).or_default();
            passes.entry(tenant).or_insert(pass);
        }
        if let Some(mode) = file.mode.filter(|mode| mode.configured == self.configured) {
            state.mode = mode.chosen;
        }
        let count = state.passes.len();
        info!(count, mode = ?state.mode, "passes loaded");
        Ok(())
    }

    /// Forgets the passes that have ended. Returns whether to write the file.
    fn tidy(&self) -> bool {
        let now = Timestamp::now();
        let state = &mut *self.state.lock().unwrap();
        for tenants in state.passes.values_mut() {
            tenants.retain(|_, pass| self.is_valid(pass, now));
        }
        state.passes.retain(|_, tenants| !tenants.is_empty());
        state.is_changed && self.file.is_some()
    }
}

impl State {
    fn refuse(
        &mut self,
        network: IpNet,
        verdict: Verdict,
        tenant: Option<TenantId>,
        site: Option<&str>,
        now: Timestamp,
    ) {
        if self.refused.len() >= MAX_REFUSED && !self.refused.contains_key(&network) {
            let oldest = self.refused.iter().min_by_key(|(_, refused)| refused.last);
            if let Some(oldest) = oldest.map(|(network, _)| *network) {
                self.refused.remove(&oldest);
            }
        }
        let count = self.refused.get(&network).map_or(0, |r| r.count) + 1;
        let refused = Refused {
            tenant,
            verdict,
            site: site.map(Into::into),
            count,
            last: now,
        };
        self.refused.insert(network, refused);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let state = &mut *self.passes.state.lock().unwrap();
        let passes = state.passes.get_mut(&self.network);
        if let Some(pass) = passes.and_then(|passes| passes.get_mut(&self.tenant)) {
            pass.open -= 1;
            pass.seen = Timestamp::now();
            state.is_changed = true;
        }
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        let mut state = self.passes.state.lock().unwrap();
        state.entered.remove(&self.number);
    }
}

#[async_trait]
impl Service for Passes {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        if let Err(error) = self.load().await {
            warn!("starting without the passes from before: {error:#}");
        }
        let mut changes = self.tenants.changes();
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            let mut save = tokio::time::interval(SAVE);
            save.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut failed = false;
            loop {
                let is_time = tokio::select! {
                    changed = changes.changed() => match changed {
                        Ok(()) => false,
                        Err(_) => return,
                    },
                    _ = save.tick() => true,
                };
                let Some(this) = this.upgrade() else { return };
                if !is_time {
                    this.check();
                } else if this.tidy() {
                    let result = this.save().await;
                    if let Err(error) = &result
                        && !failed
                    {
                        warn!("can't keep the passes: {error:#}");
                    }
                    failed = result.is_err();
                }
            }
        });
        Ok(())
    }

    async fn stop(&self) {
        // Clients that are connected now can go on after a restart.
        if let Err(error) = self.save().await {
            warn!("can't keep the passes: {error:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use rdns_core::metrics::Metrics;

    use super::*;

    struct Lab {
        directory: PathBuf,
        tenants: Arc<Tenants>,
    }

    impl Lab {
        async fn new(name: &str) -> Self {
            let directory =
                std::env::temp_dir().join(format!("rdns-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).unwrap();
            let tenants = Tenants::new(
                "dns.test",
                directory.join("map"),
                directory.join("suspended"),
                Duration::from_secs(3600),
                None,
                &Metrics::default(),
                Arc::default(),
            );
            let lab = Self {
                directory,
                tenants: Arc::new(tenants),
            };
            lab.set("a 1\nb 1\nold 0\n").await;
            lab
        }

        async fn set(&self, map: &str) {
            std::fs::write(self.directory.join("map"), map).unwrap();
            self.tenants.refresh().await.unwrap();
        }

        fn passes(&self, mode: Mode, ttl: Duration) -> Arc<Passes> {
            let file = Some(self.directory.join("passes"));
            Arc::new(Passes::new(self.tenants.clone(), mode, ttl, file))
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    fn tenant(code: &str) -> TenantId {
        TenantId::new(code).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn enter(passes: &Arc<Passes>, address: &str) -> (Verdict, Option<String>, bool) {
        let entered = passes.enter(ip(address), Some("bank.test"));
        let tenant = entered.tenant.as_ref().map(|t| t.as_str().to_owned());
        (entered.verdict, tenant, entered.is_welcome)
    }

    #[tokio::test]
    async fn only_addresses_of_tenants_are_welcome() {
        let lab = Lab::new("passes").await;
        let passes = lab.passes(Mode::Enforce, HOUR);
        let nobody = (Verdict::NoPass, None, false);
        let ok = |tenant: &str| (Verdict::Ok, Some(tenant.to_owned()), true);
        assert_eq!(enter(&passes, "192.0.2.1"), nobody);
        let first = passes.hold(&tenant("a"), ip("192.0.2.1"));
        assert_eq!(enter(&passes, "::ffff:192.0.2.1"), ok("a"));
        assert_eq!(enter(&passes, "192.0.2.2"), nobody);
        // It goes on after the connection.
        drop(first);
        assert_eq!(enter(&passes, "192.0.2.1"), ok("a"));

        let _old = passes.hold(&tenant("old"), ip("192.0.2.3"));
        let expired = (Verdict::Inactive, Some("old".into()), false);
        assert_eq!(enter(&passes, "192.0.2.3"), expired);
        // Someone else at the same address has paid, even if that was before.
        drop(passes.hold(&tenant("b"), ip("192.0.2.3")));
        assert_eq!(enter(&passes, "192.0.2.3"), ok("b"));

        // Devices change the last part of these.
        let _six = passes.hold(&tenant("a"), ip("2001:db8:0:1::1"));
        assert_eq!(enter(&passes, "2001:db8:0:1:ffff::2"), ok("a"));
        assert_eq!(enter(&passes, "2001:db8:0:2::1"), nobody);

        lab.set("a 0\nold 1\n").await;
        let expired = (Verdict::Inactive, Some("a".into()), false);
        assert_eq!(enter(&passes, "192.0.2.1"), expired);
        assert_eq!(enter(&passes, "192.0.2.3"), ok("old"));
        lab.tenants.suspend(&tenant("old"), true).await.unwrap();
        let suspended = (Verdict::Suspended, Some("old".into()), false);
        assert_eq!(enter(&passes, "192.0.2.3"), suspended);
        lab.set("").await;
        assert_eq!(enter(&passes, "192.0.2.1"), nobody);

        assert!(passes.is_for_dns("a.DNS.test") && passes.is_for_dns("dns.test"));
        assert!(!passes.is_for_dns("xdns.test"));
    }

    #[tokio::test]
    async fn passes_end() {
        let lab = Lab::new("passes-end").await;
        let ttl = Duration::from_millis(200);
        let passes = lab.passes(Mode::Enforce, ttl);
        let held = passes.hold(&tenant("a"), ip("192.0.2.1"));
        tokio::time::sleep(ttl * 2).await;
        // Not while the tenant is connected.
        passes.tidy();
        assert_eq!(enter(&passes, "192.0.2.1").0, Verdict::Ok);
        let entered = passes.enter(ip("192.0.2.1"), Some("bank.test"));
        drop(held);
        assert_eq!(enter(&passes, "192.0.2.1").0, Verdict::Ok);
        tokio::time::sleep(ttl * 2).await;
        assert_eq!(enter(&passes, "192.0.2.1").0, Verdict::NoPass);
        // Open connections go on, as long as the subscription does.
        passes.check();
        assert!(!entered.close.is_cancelled());
        passes.tidy();
        assert!(passes.state.lock().unwrap().passes.is_empty());
        lab.set("a 0\n").await;
        passes.check();
        assert!(entered.close.is_cancelled());
        drop(entered);
        assert!(passes.state.lock().unwrap().entered.is_empty());
    }

    #[tokio::test]
    async fn modes() {
        let lab = Lab::new("passes-modes").await;
        let passes = lab.passes(Mode::Off, HOUR);
        assert_eq!(enter(&passes, "192.0.2.1"), (Verdict::NoPass, None, true));
        assert!(passes.overview().refused.is_empty());
        passes.set_mode(Mode::Log).await.unwrap();
        for address in ["192.0.2.1", "192.0.2.2", "192.0.2.1"] {
            assert!(enter(&passes, address).2);
        }
        let refused = passes.overview().refused;
        let refused: Vec<_> = refused.iter().map(|r| (r.ip.as_str(), r.count)).collect();
        assert_eq!(refused, [("192.0.2.1", 2), ("192.0.2.2", 1)]);

        let _held = passes.hold(&tenant("a"), ip("192.0.2.3"));
        let (paid, other) = (
            passes.enter(ip("192.0.2.3"), None),
            passes.enter(ip("192.0.2.1"), None),
        );
        passes.check();
        assert!(!other.close.is_cancelled());
        passes.set_mode(Mode::Enforce).await.unwrap();
        assert!(other.close.is_cancelled() && !paid.close.is_cancelled());
        assert!(!enter(&passes, "192.0.2.1").2);

        for number in 0..MAX_REFUSED {
            enter(&passes, &format!("2001:db8:0:{number:x}::1"));
        }
        let refused = passes.overview().refused;
        assert_eq!(refused.len(), MAX_REFUSED);
        assert!(refused.iter().all(|refused| refused.ip != "192.0.2.1"));
    }

    #[tokio::test]
    async fn a_restart_keeps_them() {
        let lab = Lab::new("passes-restart").await;
        let passes = lab.passes(Mode::Log, HOUR);
        passes.load().await.unwrap();
        let _held = passes.hold(&tenant("a"), ip("192.0.2.1"));
        passes.hold(&tenant("old"), ip("2001:db8::1"));
        passes.set_mode(Mode::Enforce).await.unwrap();
        drop(passes.hold(&tenant("b"), ip("192.0.2.2")));
        passes.stop().await;

        let again = lab.passes(Mode::Log, HOUR);
        again.load().await.unwrap();
        assert_eq!(again.mode(), Mode::Enforce);
        let list = again.overview().passes;
        let list: Vec<_> = list.iter().map(|p| (p.ip.as_str(), p.connected)).collect();
        let all = [
            ("192.0.2.1", false),
            ("192.0.2.2", false),
            ("2001:db8::/64", false),
        ];
        assert_eq!(list, all);
        assert_eq!(enter(&again, "192.0.2.1").0, Verdict::Ok);
        // The configuration was changed, so that counts.
        let changed = lab.passes(Mode::Off, HOUR);
        changed.load().await.unwrap();
        assert_eq!(changed.mode(), Mode::Off);

        std::fs::write(lab.directory.join("passes"), "{").unwrap();
        let broken = lab.passes(Mode::Enforce, HOUR);
        assert!(broken.load().await.is_err());
        broken.start().await.unwrap();
    }
}
