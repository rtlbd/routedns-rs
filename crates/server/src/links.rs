//! The connections between our own servers: whether they are encrypted, and
//! whether they work.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};
use rdns_core::Service;
use rdns_upstream::StreamClient;
use serde::{Deserialize, Serialize};
use tokio::time::MissedTickBehavior;
use tracing::{info, warn};

use crate::alerts::{Check, Problem};
use crate::reload;

const VERSION: u32 = 1;
/// How many servers to remember for a listener.
const MAX_SERVERS: usize = 100;
/// The longest time between checks, in seconds.
pub(crate) const MAX_INTERVAL: u64 = 120;
/// A server that checks ours is gone after this time without a check.
const GONE: SignedDuration = SignedDuration::from_mins(5);
/// Then it was most likely removed on purpose.
const FORGOTTEN: SignedDuration = SignedDuration::from_hours(7 * 24);

/// The servers that ours asks with the PROXY protocol.
pub struct Links {
    /// Where to keep what the API changes.
    file: Option<PathBuf>,
    interval: Duration,
    links: Vec<Link>,
    /// Held while something is changed.
    changing: tokio::sync::Mutex<()>,
}

pub struct Link {
    /// The ID of the resolver.
    pub id: String,
    pub address: String,
    pub client: Arc<StreamClient>,
    health: Mutex<Option<Health>>,
}

#[derive(Clone)]
struct Health {
    checked: Timestamp,
    /// How long the answer took, or why there was none.
    result: Result<Duration, String>,
    /// When it worked last.
    worked: Option<Timestamp>,
}

#[derive(Debug)]
pub(crate) enum LinkError {
    Missing,
    NoSecret,
    NoFile,
    /// The server doesn't answer that way.
    Unavailable(String),
    Failed(anyhow::Error),
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    /// Those that aren't encrypted, though they could be.
    plain: Vec<String>,
}

/// For the admin API.
#[derive(Debug, Serialize)]
pub(crate) struct Shown {
    pub resolver: String,
    pub address: String,
    pub encrypted: bool,
    /// Whether that can be changed.
    pub has_secret: bool,
    /// `None` until it was checked.
    pub works: Option<bool>,
    pub error: Option<String>,
    pub milliseconds: Option<u64>,
    pub checked_at: Option<Timestamp>,
    pub worked_at: Option<Timestamp>,
}

impl Link {
    pub fn new(id: String, address: String, client: Arc<StreamClient>) -> Self {
        let health = Mutex::default();
        Self {
            id,
            address,
            client,
            health,
        }
    }

    /// The ID of its alert.
    fn problem(&self) -> String {
        format!("link:{}", self.id)
    }

    async fn check(&self) {
        let result = self.client.check(self.client.is_encrypted()).await;
        self.note(result.map_err(|error| error.0));
    }

    fn note(&self, result: Result<Duration, String>) {
        let mut health = self.health.lock().unwrap();
        let now = Timestamp::now();
        let before = health.take();
        let worked = match (&result, &before) {
            (Ok(_), _) => Some(now),
            (Err(_), before) => before.as_ref().and_then(|health| health.worked),
        };
        let worked_before = before.is_none_or(|health| health.result.is_ok());
        match &result {
            Err(error) if worked_before => {
                warn!(resolver = self.id, "the server doesn't answer: {error}");
            }
            Ok(_) if !worked_before => info!(resolver = self.id, "the server answers again"),
            _ => {}
        }
        *health = Some(Health {
            checked: now,
            result,
            worked,
        });
    }

    fn show(&self) -> Shown {
        let health = self.health.lock().unwrap().clone();
        let result = health.as_ref().map(|health| &health.result);
        let took = result.and_then(|result| result.as_ref().ok());
        Shown {
            resolver: self.id.clone(),
            address: self.address.clone(),
            encrypted: self.client.is_encrypted(),
            has_secret: self.client.is_link(),
            works: result.map(Result::is_ok),
            error: result.and_then(|result| result.as_ref().err().cloned()),
            milliseconds: took.map(|took| took.as_millis() as u64),
            checked_at: health.as_ref().map(|health| health.checked),
            worked_at: health.as_ref().and_then(|health| health.worked),
        }
    }
}

impl Links {
    pub fn new(file: Option<PathBuf>, interval: Duration, links: Vec<Link>) -> Self {
        Self {
            file,
            interval,
            links,
            changing: tokio::sync::Mutex::default(),
        }
    }

    pub(crate) fn list(&self) -> Vec<Shown> {
        self.links.iter().map(Link::show).collect()
    }

    /// Switches the encryption on or off, also for the next start. Only if the
    /// server answers that way, so that a mistake doesn't cut it off.
    pub(crate) async fn encrypt(&self, id: &str, encrypt: bool) -> Result<Shown, LinkError> {
        let _changing = self.changing.lock().await;
        let link = self.links.iter().find(|link| link.id == id);
        let link = link.ok_or(LinkError::Missing)?;
        if !link.client.is_link() {
            return Err(LinkError::NoSecret);
        }
        if self.file.is_none() {
            return Err(LinkError::NoFile);
        }
        if link.client.is_encrypted() != encrypt {
            let took = link.client.check(encrypt).await;
            let took = took.map_err(|error| LinkError::Unavailable(error.0))?;
            self.write(id, encrypt).await.map_err(LinkError::Failed)?;
            link.client.encrypt(encrypt);
            link.note(Ok(took));
        }
        Ok(link.show())
    }

    /// Writes the file as it is after a change.
    async fn write(&self, id: &str, encrypt: bool) -> anyhow::Result<()> {
        let path = self.file.as_ref().context("there is no file")?;
        let is_plain = |link: &&Link| {
            let is_encrypted = if link.id == id {
                encrypt
            } else {
                link.client.is_encrypted()
            };
            link.client.is_link() && !is_encrypted
        };
        let plain = self.links.iter().filter(is_plain);
        let file = File {
            version: VERSION,
            plain: plain.map(|link| link.id.clone()).collect(),
        };
        let text = serde_json::to_string(&file)?;
        let result = reload::replace(path, &text).await;
        result.with_context(|| format!("writing {}", path.display()))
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
        let version = file.version;
        ensure!(version == VERSION, "unsupported version {version}");
        for link in self.links.iter().filter(|link| link.client.is_link()) {
            let is_plain = file.plain.contains(&link.id);
            if is_plain {
                warn!(resolver = link.id, "not encrypted, as the API has said");
            }
            link.client.encrypt(!is_plain);
        }
        Ok(())
    }

    async fn check(&self) {
        // One that doesn't answer must not delay the others for long, but there
        // are only a few, and each has its own timeout.
        for link in &self.links {
            link.check().await;
        }
    }
}

#[async_trait]
impl Service for Links {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        // Encrypted is the safe choice if the file can't be read.
        if let Err(error) = self.load().await {
            warn!("starting without the choices for [links]: {error:#}");
        }
        let this = Arc::downgrade(&self);
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tokio::spawn(async move {
            loop {
                tick.tick().await;
                let Some(this) = this.upgrade() else { return };
                this.check().await;
            }
        });
        Ok(())
    }
}

impl Check for Links {
    fn problems(&self) -> Vec<Problem> {
        let failed = self.links.iter().filter_map(|link| {
            let health = link.health.lock().unwrap();
            let error = health.as_ref()?.result.as_ref().err()?;
            let text = format!(
                "The server {} doesn't answer ({:?} in the configuration): {error}",
                link.address, link.id
            );
            let id = link.problem();
            Some(Problem { id, text })
        });
        failed.collect()
    }

    /// Longer than it takes to update the other server.
    fn rounds(&self) -> u32 {
        5
    }

    fn is_unsure(&self, id: &str) -> bool {
        let link = self.links.iter().find(|link| link.problem() == id);
        link.is_some_and(|link| link.health.lock().unwrap().is_none())
    }
}

/// The servers that ask ours with the PROXY protocol, by listener.
#[derive(Default)]
pub struct Contacts(Mutex<BTreeMap<String, HashMap<IpAddr, Contact>>>);

#[derive(Clone, Copy)]
struct Contact {
    encrypted: bool,
    last: Timestamp,
    /// When it has asked for itself, as [`Links`] does all the time.
    checked: Option<Timestamp>,
}

/// For the admin API.
#[derive(Debug, Serialize)]
pub(crate) struct ShownIncoming {
    pub listener: String,
    pub ip: IpAddr,
    /// The last connection.
    pub encrypted: bool,
    pub last_at: Timestamp,
    /// The last time it has checked whether this server works.
    pub checked_at: Option<Timestamp>,
}

impl Contacts {
    /// Notes a connection, once the server has said for whom it is.
    pub(crate) fn note(&self, listener: &str, ip: IpAddr, encrypted: bool, is_check: bool) {
        let mut listeners = self.0.lock().unwrap();
        if !listeners.contains_key(listener) {
            listeners.insert(listener.to_owned(), HashMap::new());
        }
        let servers = listeners.get_mut(listener).expect("inserted above");
        if servers.len() >= MAX_SERVERS && !servers.contains_key(&ip) {
            return;
        }
        let now = Timestamp::now();
        let before = servers.get(&ip).and_then(|contact| contact.checked);
        let contact = Contact {
            encrypted,
            last: now,
            checked: if is_check { Some(now) } else { before },
        };
        servers.insert(ip, contact);
    }

    pub(crate) fn list(&self) -> Vec<ShownIncoming> {
        let listeners = self.0.lock().unwrap();
        let mut list = Vec::new();
        for (listener, servers) in listeners.iter() {
            let mut servers: Vec<_> = servers.iter().collect();
            servers.sort_by_key(|(ip, _)| **ip);
            list.extend(servers.into_iter().map(|(ip, contact)| ShownIncoming {
                listener: listener.clone(),
                ip: *ip,
                encrypted: contact.encrypted,
                last_at: contact.last,
                checked_at: contact.checked,
            }));
        }
        list
    }
}

impl Contacts {
    /// Those that used to check ours, but don't any more.
    fn gone(&self, now: Timestamp) -> Vec<Problem> {
        let mut last: BTreeMap<IpAddr, Timestamp> = BTreeMap::new();
        for server in self.list() {
            let Some(checked) = server.checked_at else {
                continue;
            };
            let latest = last.entry(server.ip).or_insert(checked);
            *latest = checked.max(*latest);
        }
        last.retain(|_, checked| (GONE..FORGOTTEN).contains(&now.duration_since(*checked)));
        let problems = last.into_keys().map(|ip| Problem {
            id: format!("{INCOMING}{ip}"),
            text: format!("The server {ip} doesn't ask this one any more. It may be down."),
        });
        problems.collect()
    }
}

const INCOMING: &str = "incoming:";

impl Check for Contacts {
    fn problems(&self) -> Vec<Problem> {
        self.gone(Timestamp::now())
    }

    /// After a restart, until it asks again.
    fn is_unsure(&self, id: &str) -> bool {
        let Some(ip) = id.strip_prefix(INCOMING) else {
            return false;
        };
        let list = self.list();
        let mut same = list.iter().filter(|server| server.ip.to_string() == ip);
        same.all(|server| server.checked_at.is_none())
    }
}

#[cfg(test)]
mod tests {
    use rdns_core::metrics::Metrics;
    use rdns_upstream::{Options, Transport};

    use super::*;

    fn client() -> Arc<StreamClient> {
        let options = Options {
            host: "192.0.2.1".into(),
            port: 53,
            timeout: Duration::from_secs(1),
            transport: Transport::Tcp,
            proxy_protocol: true,
        };
        Arc::new(StreamClient::new("proxy", options, &Metrics::default()))
    }

    #[test]
    fn notices_servers_that_are_gone() {
        let contacts = Contacts::default();
        let (dns, haproxy) = ([192, 0, 2, 1].into(), [192, 0, 2, 2].into());
        let id = "incoming:192.0.2.1";
        assert!(contacts.is_unsure(id));
        contacts.note("dns", dns, true, false);
        // It never checks this server.
        contacts.note("dns", haproxy, false, false);
        assert!(contacts.is_unsure(id));
        contacts.note("dns", dns, true, true);
        contacts.note("other", dns, true, true);
        assert!(!contacts.is_unsure(id) && !contacts.is_unsure("link:dns"));

        let now = Timestamp::now();
        let gone = |minutes| {
            let problems = contacts.gone(now + SignedDuration::from_mins(minutes));
            problems.into_iter().map(|p| p.id).collect::<Vec<_>>()
        };
        assert!(gone(0).is_empty() && gone(4).is_empty());
        assert_eq!(gone(6), [id]);
        assert_eq!(gone(6 * 24 * 60), [id]);
        assert!(gone(8 * 24 * 60).is_empty());
    }

    #[test]
    fn notices_servers_that_dont_answer() {
        let link = Link::new("proxy".into(), "192.0.2.1:53".into(), client());
        let links = Links::new(None, Duration::from_secs(60), vec![link]);
        assert!(links.is_unsure("link:proxy") && !links.is_unsure("link:other"));
        assert!(links.problems().is_empty());
        links.links[0].note(Err("timed out".into()));
        let problem = links.problems().pop().unwrap();
        assert_eq!(problem.id, "link:proxy");
        assert!(problem.text.contains("192.0.2.1:53") && problem.text.ends_with("timed out"));
        assert!(!links.is_unsure("link:proxy"));
        links.links[0].note(Ok(Duration::from_millis(3)));
        assert!(links.problems().is_empty());
    }
}
