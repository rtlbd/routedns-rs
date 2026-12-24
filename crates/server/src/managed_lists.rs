//! Lists from the web that the admin API adds to a blocklist or its allowlist.

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use aws_lc_rs::digest::{SHA256, digest};
use jiff::Timestamp;
use rdns_core::Service;
use rdns_groups::{Format, List, Location, NameLists, Rules};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::reload;

const VERSION: u32 = 1;
/// How soon to try again after a list couldn't be loaded.
const RETRY: Duration = Duration::from_secs(5 * 60);
/// How often to look for lists that have to be loaded.
const CHECK: Duration = Duration::from_secs(5);
/// More would be too much for a point in time.
const MAX_REFRESH: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const MAX_LISTS: usize = 100;
const MAX_NAME: usize = 100;
const MAX_URL: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Block,
    Allow,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ListFormat {
    #[default]
    Adblock,
    Hosts,
    /// Names, which stand for those below them as well.
    Domain,
}

/// A list as it is in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    kind: Kind,
    name: String,
    source: String,
    format: ListFormat,
    enabled: bool,
}

impl Saved {
    /// The same on all servers.
    fn id(&self) -> String {
        let text = format!("{:?} {}", self.kind, self.source);
        let hash = digest(&SHA256, text.as_bytes());
        let bytes = hash.as_ref().iter().take(8);
        bytes.map(|byte| format!("{byte:02x}")).collect()
    }

    fn format(&self) -> Format {
        match (self.format, self.kind) {
            (ListFormat::Adblock, Kind::Block) => Format::Adblock,
            (ListFormat::Adblock, Kind::Allow) => Format::AdblockAllow,
            (ListFormat::Hosts, _) => Format::Hosts,
            (ListFormat::Domain, _) => Format::Subdomains,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    lists: Vec<Saved>,
}

/// A list that the API shall add.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewList {
    kind: Kind,
    source: String,
    /// Without it, the source is the name.
    #[serde(default)]
    name: String,
    #[serde(default)]
    format: ListFormat,
}

/// What the API shall change.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    name: Option<String>,
    enabled: Option<bool>,
}

/// What the API shows of a list.
#[derive(Debug, Serialize)]
pub(crate) struct Shown {
    /// `null` for those of the configuration, which can't be changed.
    pub id: Option<String>,
    pub kind: Kind,
    pub name: String,
    /// `null` for the rules in the configuration itself.
    pub source: Option<String>,
    pub format: &'static str,
    pub enabled: bool,
    /// How many there are, if it was loaded.
    pub rules: Option<usize>,
    /// Lines that make no sense.
    pub invalid: Option<usize>,
    pub updated_at: Option<Timestamp>,
    /// Why it couldn't be loaded the last time.
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ListError {
    #[error("no such list")]
    Missing,
    #[error("this list was added already")]
    Exists,
    #[error("{0}")]
    Invalid(String),
    /// The server with the list is the problem.
    #[error("{0:#}")]
    Unavailable(anyhow::Error),
    #[error("{0:#}")]
    Failed(anyhow::Error),
}

struct Entry {
    id: String,
    saved: Saved,
    state: State,
}

struct State {
    rules: Option<usize>,
    invalid: Option<usize>,
    updated: Option<Timestamp>,
    error: Option<String>,
    /// When to load it.
    due: Instant,
}

impl State {
    fn new(due: Instant) -> Self {
        Self {
            rules: None,
            invalid: None,
            updated: None,
            error: None,
            due,
        }
    }
}

struct Loaded {
    rules: Arc<Rules>,
    invalid: usize,
    at: Timestamp,
    is_current: bool,
}

/// The lists that were added to one group. There are none until this service is
/// started.
pub struct ManagedLists {
    file: PathBuf,
    /// Where copies of the lists are, so that a restart needn't wait for the web.
    copies: PathBuf,
    refresh: Duration,
    block: Arc<NameLists>,
    allow: Arc<NameLists>,
    /// `None` until the file was read.
    entries: RwLock<Option<Vec<Entry>>>,
    /// Held while the file changes.
    changing: tokio::sync::Mutex<()>,
}

impl ManagedLists {
    pub fn new(
        file: PathBuf,
        refresh: Duration,
        block: Arc<NameLists>,
        allow: Arc<NameLists>,
    ) -> Self {
        Self {
            copies: file.with_extension("copies"),
            file,
            refresh: refresh.min(MAX_REFRESH),
            block,
            allow,
            entries: RwLock::default(),
            changing: tokio::sync::Mutex::default(),
        }
    }

    /// First those of the configuration.
    pub(crate) fn list(&self) -> Result<Vec<Shown>, ListError> {
        let mut all = Vec::new();
        for (kind, lists) in [(Kind::Block, &self.block), (Kind::Allow, &self.allow)] {
            for (source, rules) in lists.configured() {
                all.push(Shown {
                    id: None,
                    kind,
                    name: source.name.clone(),
                    source: match &source.location {
                        Location::Inline(_) => None,
                        Location::File(path) => Some(path.display().to_string()),
                        Location::Http { url, .. } => Some(url.clone()),
                    },
                    format: name(source.format),
                    enabled: true,
                    rules: Some(rules.len()),
                    invalid: None,
                    updated_at: None,
                    error: None,
                });
            }
        }
        self.with_entries(|entries| all.extend(entries.iter().map(show)))?;
        Ok(all)
    }

    /// Adds a list if it can be loaded.
    pub(crate) async fn add(&self, new: NewList) -> Result<Shown, ListError> {
        let source = web_address(&new.source)?;
        let name = match new.name.trim() {
            "" => source.chars().take(MAX_NAME).collect(),
            name => checked_name(name)?,
        };
        let saved = Saved {
            kind: new.kind,
            name,
            source,
            format: new.format,
            enabled: true,
        };
        let id = saved.id();
        let check = |entries: &[Entry]| {
            if entries.iter().any(|entry| entry.id == id) {
                return Err(ListError::Exists);
            }
            if entries.len() >= MAX_LISTS {
                let text = format!("there can't be more than {MAX_LISTS} lists");
                return Err(ListError::Invalid(text));
            }
            Ok(())
        };
        self.with_entries(|entries| check(entries))??;
        let loaded = self.load(&saved).await.map_err(ListError::Unavailable)?;

        let _changing = self.changing.lock().await;
        let mut all = self.saved()?;
        // Someone else may have been faster.
        self.with_entries(|entries| check(entries))??;
        all.push(saved.clone());
        self.save(all).await?;
        self.with_entries(|entries| {
            let state = State::new(Instant::now());
            let mut entry = Entry { id, saved, state };
            self.apply(&mut entry, loaded);
            entries.push(entry);
            entries.last().map(show).ok_or(ListError::Missing)
        })?
    }

    pub(crate) async fn change(&self, id: &str, change: Change) -> Result<Shown, ListError> {
        let name = change.name.as_deref().map(checked_name).transpose()?;
        let before = self.get(id)?;
        let mut loaded = None;
        if change.enabled == Some(true) && !before.enabled {
            let list = match self.load_copy(&before).await {
                Ok(list) => list,
                Err(_) => {
                    let list = self.load(&before).await;
                    list.map_err(ListError::Unavailable)?
                }
            };
            loaded = Some(list);
        }

        let _changing = self.changing.lock().await;
        let mut saved = self.get(id)?;
        saved.name = name.unwrap_or(saved.name);
        saved.enabled = change.enabled.unwrap_or(saved.enabled);
        let mut all = self.saved()?;
        for other in &mut all {
            if other.id() == id {
                other.clone_from(&saved);
            }
        }
        self.save(all).await?;
        self.with_entries(|entries| {
            let entry = find(entries, id)?;
            entry.saved = saved;
            let lists = self.lists(entry.saved.kind);
            if !entry.saved.enabled {
                lists.remove(id);
                entry.state.error = None;
            } else if let Some(loaded) = loaded {
                self.apply(entry, loaded);
            } else {
                lists.rename(id, &entry.saved.name);
            }
            Ok(show(entry))
        })?
    }

    pub(crate) async fn remove(&self, id: &str) -> Result<(), ListError> {
        let _changing = self.changing.lock().await;
        let removed = self.get(id)?;
        let mut all = self.saved()?;
        all.retain(|saved| saved.id() != id);
        self.save(all).await?;
        self.with_entries(|entries| entries.retain(|entry| entry.id != id))?;
        self.lists(removed.kind).remove(id);
        self.clean_up().await;
        Ok(())
    }

    /// Loads the current list now. If that fails, the previous one stays.
    pub(crate) async fn update(&self, id: &str) -> Result<Shown, ListError> {
        let saved = self.get(id)?;
        if !saved.enabled {
            return Err(ListError::Invalid("the list is disabled".into()));
        }
        let loaded = self.load(&saved).await;
        self.with_entries(|entries| {
            // It may have been changed since.
            let entry = find(entries, id)?;
            if !entry.saved.enabled {
                return Err(ListError::Invalid("the list is disabled".into()));
            }
            match loaded {
                Ok(loaded) => {
                    self.apply(entry, loaded);
                    Ok(show(entry))
                }
                Err(error) => {
                    warn!(list = %entry.saved.name, "keeping the previous list: {error:#}");
                    entry.state.error = Some(format!("{error:#}"));
                    entry.state.due = Instant::now() + self.refresh.min(RETRY);
                    Err(ListError::Unavailable(error))
                }
            }
        })?
    }

    fn lists(&self, kind: Kind) -> &NameLists {
        match kind {
            Kind::Block => &self.block,
            Kind::Allow => &self.allow,
        }
    }

    fn location(&self, saved: &Saved) -> Location {
        Location::Http {
            url: saved.source.clone(),
            cache_dir: Some(self.copies.clone()),
        }
    }

    async fn load(&self, saved: &Saved) -> anyhow::Result<Loaded> {
        let (rules, invalid) = self.location(saved).load(&saved.format()).await?;
        Ok(Loaded {
            rules: Arc::new(rules),
            invalid,
            at: Timestamp::now(),
            is_current: true,
        })
    }

    async fn load_copy(&self, saved: &Saved) -> anyhow::Result<Loaded> {
        let path = self.location(saved).copy().context("there is no copy")?;
        let modified = tokio::fs::metadata(&path).await?.modified()?;
        let (rules, invalid) = Location::load_copy(&path, &saved.format()).await?;
        Ok(Loaded {
            rules: Arc::new(rules),
            invalid,
            at: modified.try_into()?,
            is_current: false,
        })
    }

    /// Uses this list from now on.
    fn apply(&self, entry: &mut Entry, loaded: Loaded) {
        let Entry { id, saved, state } = entry;
        let rules = loaded.rules.len();
        info!(list = %saved.name, rules, invalid = loaded.invalid, "list loaded");
        self.lists(saved.kind).add(id, &saved.name, loaded.rules);
        let now = Instant::now();
        *state = State {
            rules: Some(rules),
            invalid: Some(loaded.invalid),
            updated: Some(loaded.at),
            error: None,
            due: if loaded.is_current {
                now + self.refresh
            } else {
                now
            },
        };
    }

    fn with_entries<R>(&self, f: impl FnOnce(&mut Vec<Entry>) -> R) -> Result<R, ListError> {
        let mut entries = self.entries.write().unwrap();
        let file = self.file.display();
        let broken = || ListError::Failed(anyhow::anyhow!("{file} couldn't be read"));
        Ok(f(entries.as_mut().ok_or_else(broken)?))
    }

    fn get(&self, id: &str) -> Result<Saved, ListError> {
        self.with_entries(|entries| Ok(find(entries, id)?.saved.clone()))?
    }

    fn saved(&self) -> Result<Vec<Saved>, ListError> {
        self.with_entries(|entries| entries.iter().map(|entry| entry.saved.clone()).collect())
    }

    /// Only while `changing` is held.
    async fn save(&self, lists: Vec<Saved>) -> Result<(), ListError> {
        let version = VERSION;
        let write = async {
            let text = serde_json::to_string_pretty(&File { version, lists })?;
            reload::replace(&self.file, &(text + "\n")).await?;
            anyhow::Ok(())
        };
        let result = write.await;
        result
            .with_context(|| format!("writing {}", self.file.display()))
            .map_err(ListError::Failed)
    }

    /// Removes copies of lists that aren't there anymore.
    async fn clean_up(&self) {
        let Ok(saved) = self.saved() else { return };
        let used = saved.iter().filter_map(|saved| self.location(saved).copy());
        let used: HashSet<_> = used.collect();
        let Ok(mut files) = tokio::fs::read_dir(&self.copies).await else {
            return;
        };
        while let Ok(Some(file)) = files.next_entry().await {
            // Others can be copies that are being written.
            let is_copy = file.file_name().len() == 64;
            if is_copy && !used.contains(&file.path()) {
                let _ = tokio::fs::remove_file(file.path()).await;
            }
        }
    }

    async fn read(&self) -> anyhow::Result<Vec<Entry>> {
        let text = match tokio::fs::read(&self.file).await {
            // It is only created with the first list.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            result => result?,
        };
        let file: File = serde_json::from_slice(&text)?;
        ensure!(
            file.version == VERSION,
            "unsupported version {}",
            file.version
        );
        let mut entries: Vec<Entry> = Vec::new();
        for saved in file.lists {
            let id = saved.id();
            ensure!(
                entries.iter().all(|entry| entry.id != id),
                "a list is there twice"
            );
            let state = State::new(Instant::now());
            entries.push(Entry { id, saved, state });
        }
        Ok(entries)
    }
}

#[async_trait]
impl Service for ManagedLists {
    /// Starts with the copies, and then loads the current lists. Queries don't
    /// wait for those, so a list without a copy is missing for a moment.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        if let Err(error) = tokio::fs::create_dir_all(&self.copies).await {
            let copies = self.copies.display();
            warn!("can't create {copies}, so lists won't have copies: {error}");
        }
        let mut entries = match self.read().await {
            Ok(entries) => entries,
            Err(error) => {
                let file = self.file.display();
                warn!("starting without the lists of the admin API: reading {file}: {error:#}");
                return Ok(());
            }
        };
        for entry in entries.iter_mut().filter(|entry| entry.saved.enabled) {
            match self.load_copy(&entry.saved).await {
                Ok(loaded) => self.apply(entry, loaded),
                Err(error) => info!(list = %entry.saved.name, "no copy: {error:#}"),
            }
        }
        *self.entries.write().unwrap() = Some(entries);
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            while let Some(this) = this.upgrade() {
                let now = Instant::now();
                let is_due = |entry: &&mut Entry| entry.saved.enabled && entry.state.due <= now;
                let due = this.with_entries(|entries| {
                    let due = entries.iter_mut().filter(is_due);
                    due.map(|entry| entry.id.clone()).collect::<Vec<_>>()
                });
                for id in due.unwrap_or_default() {
                    // Failures are in the log.
                    let _ = this.update(&id).await;
                }
                let pause = CHECK.min(this.refresh);
                drop(this);
                tokio::time::sleep(pause).await;
            }
        });
        Ok(())
    }
}

fn find<'a>(entries: &'a mut [Entry], id: &str) -> Result<&'a mut Entry, ListError> {
    let mut entries = entries.iter_mut();
    entries
        .find(|entry| entry.id == id)
        .ok_or(ListError::Missing)
}

fn show(entry: &Entry) -> Shown {
    let Entry { id, saved, state } = entry;
    Shown {
        id: Some(id.clone()),
        kind: saved.kind,
        name: saved.name.clone(),
        source: Some(saved.source.clone()),
        format: name(saved.format()),
        enabled: saved.enabled,
        rules: state.rules,
        invalid: state.invalid,
        updated_at: state.updated,
        error: state.error.clone(),
    }
}

fn name(format: Format) -> &'static str {
    match format {
        Format::Domain | Format::Subdomains => "domain",
        Format::Adblock | Format::AdblockAllow => "adblock",
        Format::Regexp => "regexp",
        Format::Mac => "mac",
        Format::Hosts => "hosts",
    }
}

fn checked_name(name: &str) -> Result<String, ListError> {
    let name = name.trim();
    let invalid = |text: &str| Err(ListError::Invalid(text.into()));
    if name.is_empty() || name.chars().any(char::is_control) {
        return invalid("the name is invalid");
    }
    if name.chars().count() > MAX_NAME {
        return invalid("the name is too long");
    }
    Ok(name.to_owned())
}

/// Nobody on the way may change a list, unless it is from this machine.
fn web_address(text: &str) -> Result<String, ListError> {
    let invalid = |text: &str| ListError::Invalid(text.into());
    let mut url = Url::parse(text.trim()).map_err(|_| invalid("the source isn't a URL"))?;
    let is_local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && is_local) {
        return Err(invalid("the source has to start with https://"));
    }
    url.set_fragment(None);
    let url = String::from(url);
    if url.len() > MAX_URL {
        return Err(invalid("the source is too long"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Serves what is in `body` now, or an error.
    async fn web(body: Arc<RwLock<Option<String>>>) -> String {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", socket.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = socket.accept().await.unwrap();
                let _ = stream.read(&mut [0; 4096]).await;
                let body = body.read().unwrap().clone();
                let status = if body.is_some() { "200 OK" } else { "404 Gone" };
                let body = body.unwrap_or_default();
                let len = body.len();
                let head =
                    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {len}");
                let response = format!("{head}\r\n\r\n{body}");
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        url
    }

    struct Directory(PathBuf);

    impl Directory {
        fn new(name: &str) -> Self {
            let name = format!("rdns-managed-{name}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        async fn start(&self, refresh: Duration) -> Arc<ManagedLists> {
            let lists = || Arc::new(NameLists::new("b", Vec::new(), None));
            let file = self.0.join("lists.json");
            let lists = Arc::new(ManagedLists::new(file, refresh, lists(), lists()));
            lists.clone().start().await.unwrap();
            lists
        }

        fn copies(&self) -> usize {
            let copies = std::fs::read_dir(self.0.join("lists.copies"));
            copies.unwrap().count()
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn new(kind: &str, source: &str) -> NewList {
        let text = format!(r#"{{"kind": "{kind}", "source": "{source}", "format": "domain"}}"#);
        serde_json::from_str(&text).unwrap()
    }

    fn enabled(enabled: bool) -> Change {
        Change {
            name: None,
            enabled: Some(enabled),
        }
    }

    /// Waits for the background task.
    async fn until(condition: impl Fn() -> bool) {
        let wait = async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn survives_restarts_and_failures() {
        let directory = Directory::new("restart");
        let body = Arc::new(RwLock::new(Some("a.example\nb.example".to_owned())));
        let url = web(body.clone()).await;
        let day = Duration::from_secs(86400);
        let lists = directory.start(day).await;
        let list = lists.add(new("block", &url)).await.unwrap();
        assert_eq!((list.rules, list.name.as_str()), (Some(2), url.as_str()));
        let id = list.id.unwrap();
        // The same list can also be used for the other purpose.
        let allow = lists.add(new("allow", &url)).await.unwrap().id.unwrap();
        assert_ne!(id, allow);
        assert!(matches!(
            lists.add(new("block", &url)).await,
            Err(ListError::Exists)
        ));
        lists.remove(&allow).await.unwrap();
        assert_eq!(directory.copies(), 1);

        // After a restart without the web, there is still the copy.
        *body.write().unwrap() = None;
        let lists = directory.start(day).await;
        assert_eq!(lists.list().unwrap()[0].rules, Some(2));
        until(|| lists.list().unwrap()[0].error.is_some()).await;
        let shown = &lists.list().unwrap()[0];
        assert!(shown.error.as_ref().unwrap().contains("404"), "{shown:?}");
        assert_eq!(shown.rules, Some(2));

        // It is still disabled after another one, and doesn't need the web.
        lists.change(&id, enabled(false)).await.unwrap();
        let lists = directory.start(day).await;
        let shown = &lists.list().unwrap()[0];
        assert_eq!((shown.enabled, shown.rules), (false, None));
        assert!(lists.update(&id).await.is_err());
        let shown = lists.change(&id, enabled(true)).await.unwrap();
        assert_eq!((shown.enabled, shown.rules), (true, Some(2)));

        lists.remove(&id).await.unwrap();
        assert_eq!(directory.copies(), 0);
        assert!(directory.start(day).await.list().unwrap().is_empty());
    }

    #[tokio::test]
    async fn loads_changes_by_itself() {
        let directory = Directory::new("refresh");
        let body = Arc::new(RwLock::new(Some("a.example".to_owned())));
        let url = web(body.clone()).await;
        let lists = directory.start(Duration::from_millis(20)).await;
        lists.add(new("block", &url)).await.unwrap();
        *body.write().unwrap() = Some("a.example\nb.example".to_owned());
        until(|| lists.list().unwrap()[0].rules == Some(2)).await;
        // An error page doesn't replace it, and the error goes away again.
        *body.write().unwrap() = Some("<html>".to_owned());
        until(|| lists.list().unwrap()[0].error.is_some()).await;
        assert_eq!(lists.list().unwrap()[0].rules, Some(2));
        *body.write().unwrap() = Some("a.example".to_owned());
        until(|| lists.list().unwrap()[0].error.is_none()).await;
    }

    #[tokio::test]
    async fn keeps_a_broken_file() {
        let directory = Directory::new("broken");
        let file: &Path = &directory.0.join("lists.json");
        for text in ["", r#"{"version": 2, "lists": []}"#] {
            std::fs::write(file, text).unwrap();
            let lists = directory.start(Duration::MAX).await;
            assert!(matches!(lists.list(), Err(ListError::Failed(_))));
            let new = new("block", "https://a.example/");
            assert!(matches!(lists.add(new).await, Err(ListError::Failed(_))));
            assert_eq!(std::fs::read_to_string(file).unwrap(), text);
        }
    }

    #[test]
    fn only_takes_lists_that_nobody_can_change() {
        for (text, expected) in [
            (" https://a.example/x#y ", Some("https://a.example/x")),
            ("http://localhost:1/x", Some("http://localhost:1/x")),
            ("http://a.example/x", None),
            ("http://localhost.a.example/x", None),
            ("file:///etc/passwd", None),
            ("/etc/passwd", None),
            ("", None),
        ] {
            assert_eq!(web_address(text).ok().as_deref(), expected, "{text}");
        }
        assert!(checked_name("a\nb").is_err());
        assert!(checked_name(&"x".repeat(101)).is_err());
        assert_eq!(checked_name(" বিজ্ঞাপন ").unwrap(), "বিজ্ঞাপন");
    }
}
