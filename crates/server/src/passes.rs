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
/// How many addresses can have a pass that someone has given them.
const MAX_GUESTS: usize = 1000;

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
    /// Someone has given the address a pass.
    Guest,
    /// The subscription has ended.
    Inactive,
    Suspended,
    /// No tenant uses DNS from there.
    NoPass,
}

impl Verdict {
    fn is_good(self) -> bool {
        matches!(self, Self::Ok | Self::Guest)
    }

    /// For the metrics and the log.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Guest => "guest",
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
    /// Those that someone has given to an address.
    guests: HashMap<IpNet, Guest>,
    /// The connections through the proxy.
    entered: HashMap<u64, Client>,
    next: u64,
    refused: HashMap<IpNet, Refused>,
    /// Whether the file is older.
    is_changed: bool,
}

/// A pass that doesn't depend on a tenant.
#[derive(Clone, Serialize, Deserialize)]
struct Guest {
    note: String,
    since: Timestamp,
    until: Timestamp,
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
    #[serde(default)]
    guests: Vec<SavedGuest>,
}

#[derive(Serialize, Deserialize)]
struct SavedGuest {
    network: IpNet,
    #[serde(flatten)]
    guest: Guest,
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
    /// Those that someone has given to an address.
    pub guests: Vec<ShownGuest>,
    /// Those that were turned away, or would be. The last one first.
    pub refused: Vec<ShownRefused>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ShownGuest {
    pub ip: String,
    pub note: String,
    pub since: Timestamp,
    pub until: Timestamp,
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

pub(crate) fn shown(network: &IpNet) -> String {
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
                guests: HashMap::new(),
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
        if !verdict.is_good() && state.mode != Mode::Off {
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
            is_welcome: verdict.is_good() || state.mode != Mode::Enforce,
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
        let best = best.map_or((Verdict::NoPass, None), |(verdict, tenant, _)| {
            (verdict, Some(tenant.clone()))
        });
        let guest = state.guests.get(network);
        match best {
            (Verdict::Ok, _) => best,
            _ if guest.is_some_and(|guest| now < guest.until) => (Verdict::Guest, None),
            _ => best,
        }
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
            if !is_paid && !self.find(state, &client.network, now).0.is_good() {
                client.close.cancel();
            }
        }
    }

    fn show(&self, network: &IpNet, tenant: &TenantId, pass: &Pass) -> ShownPass {
        ShownPass {
            ip: shown(network),
            tenant: tenant.as_str().to_owned(),
            verdict: self.verdict(tenant),
            connected: pass.open > 0,
            seen_at: pass.seen,
        }
    }

    /// The passes of one tenant, and those of its addresses that were turned
    /// away. The last one is first in both.
    pub(crate) fn of(&self, tenant: &TenantId) -> (Vec<ShownPass>, Vec<ShownRefused>) {
        let now = Timestamp::now();
        let state = self.state.lock().unwrap();
        let passes = state.passes.iter();
        let passes = passes.filter_map(|(network, tenants)| Some((network, tenants.get(tenant)?)));
        let valid = passes.filter(|(_, pass)| self.is_valid(pass, now));
        let mut passes: Vec<_> = valid.map(|(n, pass)| self.show(n, tenant, pass)).collect();
        passes.sort_by_key(|pass| std::cmp::Reverse((pass.connected, pass.seen_at)));
        let refused = state.refused.iter();
        let refused = refused.filter(|(_, refused)| refused.tenant.as_ref() == Some(tenant));
        let mut refused: Vec<_> = refused.map(|(network, r)| r.show(network)).collect();
        refused.sort_by_key(|refused| std::cmp::Reverse(refused.last_at));
        (passes, refused)
    }

    /// What the proxy would do with a client at this address, and because of
    /// which tenant.
    pub(crate) fn look_up(&self, address: IpAddr) -> (Verdict, Option<TenantId>) {
        let network = client_network(address.to_canonical());
        let state = self.state.lock().unwrap();
        self.find(&state, &network, Timestamp::now())
    }

    /// Lets clients at this address through for a while, whoever they are.
    pub(crate) async fn invite(
        &self,
        address: IpAddr,
        note: String,
        duration: SignedDuration,
    ) -> anyhow::Result<ShownGuest> {
        let network = client_network(address.to_canonical());
        let now = Timestamp::now();
        let guest = Guest {
            note,
            since: now,
            until: now.checked_add(duration)?,
        };
        let shown = ShownGuest {
            ip: shown(&network),
            note: guest.note.clone(),
            since: guest.since,
            until: guest.until,
        };
        {
            let state = &mut *self.state.lock().unwrap();
            state.guests.retain(|_, guest| now < guest.until);
            ensure!(
                state.guests.len() < MAX_GUESTS || state.guests.contains_key(&network),
                "there are already {MAX_GUESTS} of them"
            );
            state.guests.insert(network, guest);
            state.refused.remove(&network);
            state.is_changed = true;
        }
        self.save().await?;
        Ok(shown)
    }

    /// Ends a pass that someone has given to an address. Returns whether there
    /// was one.
    pub(crate) async fn uninvite(&self, address: IpAddr) -> anyhow::Result<bool> {
        let network = client_network(address.to_canonical());
        {
            let state = &mut *self.state.lock().unwrap();
            if state.guests.remove(&network).is_none() {
                return Ok(false);
            }
            state.is_changed = true;
        }
        self.check();
        self.save().await?;
        Ok(true)
    }

    pub(crate) fn overview(&self) -> Overview {
        let now = Timestamp::now();
        let state = self.state.lock().unwrap();
        let mut passes = Vec::new();
        for (network, tenants) in &state.passes {
            for (tenant, pass) in tenants.iter().filter(|(_, pass)| self.is_valid(pass, now)) {
                passes.push(self.show(network, tenant, pass));
            }
        }
        passes.sort_by(|a, b| (&a.tenant, &a.ip).cmp(&(&b.tenant, &b.ip)));
        let refused = state.refused.iter();
        let mut refused: Vec<_> = refused.map(|(network, r)| r.show(network)).collect();
        refused.sort_by_key(|refused| std::cmp::Reverse(refused.last_at));
        let guests = state.guests.iter().filter(|(_, guest)| now < guest.until);
        let mut guests: Vec<_> = guests
            .map(|(network, guest)| ShownGuest {
                ip: shown(network),
                note: guest.note.clone(),
                since: guest.since,
                until: guest.until,
            })
            .collect();
        guests.sort_by(|a, b| a.ip.cmp(&b.ip));
        Overview {
            mode: state.mode,
            ttl: self.ttl.as_secs(),
            passes,
            guests,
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
                guests: state
                    .guests
                    .iter()
                    .filter(|(_, guest)| now < guest.until)
                    .map(|(network, guest)| SavedGuest {
                        network: *network,
                        guest: guest.clone(),
                    })
                    .collect(),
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
        let guests = file.guests.into_iter();
        state.guests.extend(guests.map(|g| (g.network, g.guest)));
        if let Some(mode) = file.mode.filter(|mode| mode.configured == self.configured) {
            state.mode = mode.chosen;
        }
        let count = state.passes.len();
        info!(count, mode = ?state.mode, "passes loaded");
        Ok(())
    }

    /// Forgets the passes that have ended.
    fn tidy(&self) -> Tidied {
        let now = Timestamp::now();
        let state = &mut *self.state.lock().unwrap();
        for tenants in state.passes.values_mut() {
            tenants.retain(|_, pass| self.is_valid(pass, now));
        }
        state.passes.retain(|_, tenants| !tenants.is_empty());
        let before = state.guests.len();
        state.guests.retain(|_, guest| now < guest.until);
        let is_over = state.guests.len() < before;
        state.is_changed |= is_over;
        Tidied {
            is_over,
            is_changed: state.is_changed && self.file.is_some(),
        }
    }
}

/// What there is to do after passes have ended.
struct Tidied {
    /// Whether open connections may have to be closed.
    is_over: bool,
    /// Whether to write the file.
    is_changed: bool,
}

impl Refused {
    fn show(&self, network: &IpNet) -> ShownRefused {
        ShownRefused {
            ip: shown(network),
            reason: self.verdict,
            tenant: self.tenant.as_ref().map(|t| t.as_str().to_owned()),
            site: self.site.clone(),
            count: self.count,
            last_at: self.last,
        }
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
                let tidied = is_time.then(|| this.tidy());
                if tidied.as_ref().is_none_or(|tidied| tidied.is_over) {
                    this.check();
                }
                if tidied.is_some_and(|tidied| tidied.is_changed) {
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
    async fn guests_come_in_for_a_while() {
        let lab = Lab::new("passes-guests").await;
        let passes = lab.passes(Mode::Enforce, HOUR);
        let (guest, other) = (ip("192.0.2.1"), "192.0.2.2");
        let long = SignedDuration::from_hours(1);
        assert!(!enter(&passes, "192.0.2.1").2);
        let given = passes.invite(guest, "monitor".into(), long).await.unwrap();
        assert_eq!(given.until.duration_since(given.since), long);
        assert_eq!(enter(&passes, "192.0.2.1"), (Verdict::Guest, None, true));
        assert!(!enter(&passes, other).2);
        // It is no longer someone who was turned away.
        let refused = passes.overview().refused;
        assert_eq!(refused.iter().map(|r| &r.ip).collect::<Vec<_>>(), [other]);
        // A customer there is still known as one, but only while paying.
        let _held = passes.hold(&tenant("a"), guest);
        assert_eq!(enter(&passes, "192.0.2.1").0, Verdict::Ok);
        lab.set("a 0\n").await;
        assert_eq!(enter(&passes, "192.0.2.1"), (Verdict::Guest, None, true));

        let again = lab.passes(Mode::Enforce, HOUR);
        again.load().await.unwrap();
        assert_eq!(again.overview().guests[0].note, "monitor");
        let entered = again.enter(guest, Some("bank.test"));
        again.check();
        assert!(!entered.close.is_cancelled());
        assert!(again.uninvite(guest).await.unwrap());
        assert!(entered.close.is_cancelled());
        assert!(!again.uninvite(guest).await.unwrap());

        // One that ends by itself
        let short = SignedDuration::from_millis(100);
        again.invite(guest, String::new(), short).await.unwrap();
        let entered = again.enter(guest, Some("bank.test"));
        assert!(entered.is_welcome && !again.tidy().is_over);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!again.enter(guest, None).is_welcome);
        assert!(again.tidy().is_over && again.overview().guests.is_empty());
        again.check();
        assert!(entered.close.is_cancelled());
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
