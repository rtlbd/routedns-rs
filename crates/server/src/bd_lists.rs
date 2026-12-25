//! The list of Bangladeshi names, with what the configuration and the admin API
//! say about it.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use jiff::Timestamp;
use rdns_core::Service;
use rdns_groups::{BdDomains, BdList, BdNames, BdTable, List, Location};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, timeout_at};
use tracing::{info, warn};

use crate::managed_lists::{
    CHECK, ListError, MAX_LISTS, MAX_OWN_NAMES, MAX_REFRESH, checked_name, checked_note, domain,
    remove_unused, short_hash, web_address,
};
use crate::reload;

const VERSION: u32 = 1;
/// How soon to try again after a list couldn't be loaded.
const RETRY: Duration = Duration::from_secs(60);
/// How long the start may wait for lists of which there is no copy.
const START: Duration = Duration::from_secs(10);

/// A list in the configuration.
pub struct Configured {
    pub source: String,
    pub name: Option<String>,
    pub route: Option<String>,
}

pub struct Options {
    /// Where to keep what the API changes. Without it, the API can't.
    pub file: Option<PathBuf>,
    pub refresh: Duration,
    /// The names of the resolvers, in the order of the group. Not empty.
    pub routes: Vec<String>,
    pub lists: Vec<Configured>,
    /// These are always on the list.
    pub names: BdNames,
    /// These are, as long as one of the lists is missing.
    pub fallback: BdNames,
}

/// A list as it is in the file. For one of the configuration, only what was
/// changed is there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    source: String,
    name: Option<String>,
    route: Option<String>,
    enabled: bool,
    /// It disappears together with the one in the configuration.
    configured: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SavedName {
    /// In lower case and ASCII, without `*.`.
    name: String,
    route: Option<String>,
    #[serde(default)]
    note: String,
    since: Option<Timestamp>,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    version: u32,
    names: Vec<SavedName>,
    lists: Vec<Saved>,
}

/// A list that the API shall add.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewList {
    source: String,
    name: Option<String>,
    /// Without it, the first one.
    route: Option<String>,
}

/// What the API shall change.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    name: Option<String>,
    route: Option<String>,
    enabled: Option<bool>,
}

/// A name that the API shall add.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewName {
    name: String,
    route: Option<String>,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct Shown {
    pub id: String,
    pub name: String,
    pub source: String,
    pub route: String,
    pub enabled: bool,
    /// Whether it is in the configuration, so that it can't be removed.
    pub configured: bool,
    /// How many names there are, if it was loaded.
    pub names: Option<usize>,
    /// Lines that make no sense.
    pub invalid: Option<usize>,
    pub updated_at: Option<Timestamp>,
    /// Why it couldn't be loaded the last time.
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ShownName {
    /// Such as `*.a.example`, which includes `a.example` itself.
    pub name: String,
    pub route: String,
    pub note: String,
    pub since: Option<Timestamp>,
    /// The entry further up that counts instead of this one.
    pub covered_by: Option<String>,
}

/// What there is besides lists and names.
#[derive(Debug, Serialize)]
pub(crate) struct Overview {
    /// The first is for whatever has no route of its own.
    pub routes: Vec<String>,
    /// How many names are always on the list.
    pub configured_names: usize,
    pub fallback_names: usize,
    /// Whether they are used now, since a list is missing.
    pub fallback: bool,
}

/// Why a name is on the list, so that only tenants with a subscription get it.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Found {
    /// `names`, `list`, `configuration` or `fallback`.
    pub by: &'static str,
    pub list: Option<String>,
    pub rule: String,
    pub route: String,
}

struct Entry {
    id: String,
    /// What the configuration says, if it is there.
    configured: Option<usize>,
    saved: Saved,
    names: Option<Arc<BdNames>>,
    invalid: Option<usize>,
    updated: Option<Timestamp>,
    error: Option<String>,
    /// When to load it.
    due: Instant,
}

impl Entry {
    fn new(saved: Saved, configured: Option<usize>) -> Self {
        Self {
            // The same on all servers
            id: short_hash(&format!("Bd {}", saved.source)),
            configured,
            saved,
            names: None,
            invalid: None,
            updated: None,
            error: None,
            due: Instant::now(),
        }
    }
}

struct Loaded {
    names: BdNames,
    invalid: usize,
    at: Timestamp,
    is_current: bool,
}

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    /// In the order of the names.
    names: Vec<SavedName>,
    /// The file is there, but can't be used. It must not be replaced.
    is_broken: bool,
}

/// Keeps the list up to date. It is empty until this is started.
pub struct BdLists {
    options: Options,
    /// Where copies of the lists are.
    copies: Option<PathBuf>,
    names: Arc<BdNames>,
    fallback: Arc<BdNames>,
    domains: Arc<BdDomains>,
    state: RwLock<State>,
    /// Held while the file changes.
    changing: tokio::sync::Mutex<()>,
}

impl BdLists {
    /// The number of a route in the group.
    pub(crate) fn find_route(&self, name: &str) -> anyhow::Result<usize> {
        let routes = &self.options.routes;
        let route = routes.iter().position(|route| route == name);
        route.with_context(|| format!("isn't one of the routes: {}", routes.join(", ")))
    }

    pub fn new(mut options: Options, domains: Arc<BdDomains>) -> anyhow::Result<Self> {
        ensure!(!options.routes.is_empty(), "there are no routes");
        ensure!(options.lists.len() <= MAX_LISTS, "there are too many lists");
        for list in &mut options.lists {
            list.source = web_address(&list.source).context("lists")?;
            if let Some(route) = &list.route {
                ensure!(
                    options.routes.contains(route),
                    "lists: {route:?} isn't in routes"
                );
            }
        }
        for (index, list) in options.lists.iter().enumerate() {
            let is_same = |other: &Configured| other.source == list.source;
            ensure!(
                !options.lists[..index].iter().any(is_same),
                "lists: {} is there twice",
                list.source
            );
        }
        options.refresh = options.refresh.min(MAX_REFRESH);
        let names = Arc::new(std::mem::take(&mut options.names));
        let fallback = Arc::new(std::mem::take(&mut options.fallback));
        let file = options.file.as_ref();
        Ok(Self {
            copies: file.map(|file| file.with_extension("copies")),
            options,
            names,
            fallback,
            domains,
            state: RwLock::default(),
            changing: tokio::sync::Mutex::default(),
        })
    }

    pub(crate) fn overview(&self) -> Overview {
        Overview {
            routes: self.options.routes.clone(),
            configured_names: self.names.len(),
            fallback_names: self.fallback.len(),
            fallback: needs_fallback(&self.state.read().unwrap()),
        }
    }

    pub(crate) fn list(&self) -> Result<Vec<Shown>, ListError> {
        self.read(|state| state.entries.iter().map(|entry| self.show(entry)).collect())
    }

    /// Adds a list if it can be loaded.
    pub(crate) async fn add(&self, new: NewList) -> Result<Shown, ListError> {
        let saved = Saved {
            source: web_address(&new.source)?,
            name: given_name(new.name.as_deref())?,
            route: self.checked_route(new.route)?,
            enabled: true,
            configured: false,
        };
        let entry = Entry::new(saved, None);
        let id = entry.id.clone();
        let check = |state: &State| {
            if state.entries.iter().any(|entry| entry.id == id) {
                return Err(ListError::Exists);
            }
            if state.entries.len() >= MAX_LISTS {
                let text = format!("there can't be more than {MAX_LISTS} lists");
                return Err(ListError::Invalid(text));
            }
            Ok(())
        };
        self.read(check)??;
        let loaded = self.load(&entry.saved.source).await;
        let loaded = loaded.map_err(ListError::Unavailable)?;

        let _changing = self.changing.lock().await;
        let mut file = self.read(|state| {
            // Someone else may have been faster.
            check(state)?;
            Ok::<_, ListError>(to_file(state))
        })??;
        file.lists.push(entry.saved.clone());
        self.save(&file).await?;
        self.write(|state| {
            state.entries.push(entry);
            self.apply(find(state, &id)?, loaded);
            Ok(self.show(find(state, &id)?))
        })
    }

    pub(crate) async fn change(&self, id: &str, change: Change) -> Result<Shown, ListError> {
        let name = given_name(change.name.as_deref())?;
        let route = self.checked_route(change.route)?;
        let before = self.read(|state| get(state, id).map(|entry| entry.saved.clone()))??;
        let mut loaded = None;
        if change.enabled == Some(true) && !before.enabled {
            loaded = Some(match self.load_copy(&before.source).await {
                Ok(list) => list,
                Err(_) => {
                    let list = self.load(&before.source).await;
                    list.map_err(ListError::Unavailable)?
                }
            });
        }

        let _changing = self.changing.lock().await;
        let update = |saved: &mut Saved| {
            saved.name = name.clone().or(saved.name.take());
            saved.route = route.clone().or(saved.route.take());
            saved.enabled = change.enabled.unwrap_or(saved.enabled);
        };
        let mut file = self.read(|state| {
            get(state, id)?;
            Ok::<_, ListError>(to_file(state))
        })??;
        for saved in &mut file.lists {
            if saved.source == before.source {
                update(saved);
            }
        }
        self.save(&file).await?;
        self.write(|state| {
            let entry = find(state, id)?;
            update(&mut entry.saved);
            if !entry.saved.enabled {
                entry.names = None;
                entry.error = None;
            } else if let Some(loaded) = loaded {
                self.apply(entry, loaded);
            }
            Ok(self.show(entry))
        })
    }

    pub(crate) async fn remove(&self, id: &str) -> Result<(), ListError> {
        let _changing = self.changing.lock().await;
        let file = self.read(|state| {
            let entry = get(state, id)?;
            if entry.configured.is_some() {
                return Err(ListError::Configured);
            }
            let mut file = to_file(state);
            file.lists
                .retain(|saved| saved.source != entry.saved.source);
            Ok(file)
        })??;
        self.save(&file).await?;
        self.write(|state| {
            state.entries.retain(|entry| entry.id != id);
            Ok(())
        })?;
        if let Some(copies) = &self.copies {
            let sources = self.read(|state| {
                let sources = state.entries.iter().map(|entry| entry.saved.source.clone());
                sources.collect::<Vec<_>>()
            })?;
            let used = sources.iter();
            let used = used.filter_map(|source| self.location(source).copy());
            remove_unused(copies, used.collect()).await;
        }
        Ok(())
    }

    /// Loads the current list now. If that fails, the previous one stays.
    pub(crate) async fn update(&self, id: &str) -> Result<Shown, ListError> {
        self.read(|_| ())?;
        self.reload(id).await
    }

    /// The same, also if the file is broken.
    async fn reload(&self, id: &str) -> Result<Shown, ListError> {
        let disabled = || ListError::Invalid("the list is disabled".into());
        let saved = get(&self.state.read().unwrap(), id)?.saved.clone();
        if !saved.enabled {
            return Err(disabled());
        }
        let loaded = self.load(&saved.source).await;
        self.write(|state| {
            // It may have been changed since.
            let entry = find(state, id)?;
            if !entry.saved.enabled {
                return Err(disabled());
            }
            match loaded {
                Ok(loaded) => {
                    self.apply(entry, loaded);
                    Ok(self.show(entry))
                }
                Err(error) => {
                    let what = if entry.names.is_some() {
                        "keeping the previous list"
                    } else {
                        "still without the list"
                    };
                    warn!(source = %saved.source, "{what}: {error:#}");
                    entry.error = Some(format!("{error:#}"));
                    entry.due = Instant::now() + self.options.refresh.min(RETRY);
                    Err(ListError::Unavailable(error))
                }
            }
        })
    }

    pub(crate) fn list_names(&self) -> Result<Vec<ShownName>, ListError> {
        self.read(|state| {
            let names = state.names.iter();
            names.map(|saved| self.show_name(saved)).collect()
        })
    }

    /// Adds a name, or changes the one that is there.
    pub(crate) async fn set_name(&self, new: NewName) -> Result<ShownName, ListError> {
        let saved = SavedName {
            name: domain(&new.name)?,
            route: self.checked_route(new.route)?,
            note: checked_note(&new.note)?,
            since: Some(Timestamp::now()),
        };
        let _changing = self.changing.lock().await;
        let mut file = self.read(to_file)?;
        file.names.retain(|other| other.name != saved.name);
        if file.names.len() >= MAX_OWN_NAMES {
            let text = format!("there can't be more than {MAX_OWN_NAMES} names");
            return Err(ListError::Invalid(text));
        }
        file.names.push(saved.clone());
        file.names.sort_by(|a, b| a.name.cmp(&b.name));
        self.save_names(file).await?;
        Ok(self.show_name(&saved))
    }

    pub(crate) async fn remove_name(&self, name: &str) -> Result<(), ListError> {
        let name = domain(name)?;
        let _changing = self.changing.lock().await;
        let mut file = self.read(to_file)?;
        let before = file.names.len();
        file.names.retain(|other| other.name != name);
        if file.names.len() == before {
            return Err(ListError::Missing);
        }
        self.save_names(file).await
    }

    pub(crate) fn check(&self, name: &str) -> Result<Option<Found>, ListError> {
        let found = self.domains.find(&domain(name)?);
        Ok(found.map(|found| Found {
            by: found.origin,
            list: found.list,
            rule: format!("*.{}", found.rule),
            route: self.options.routes[found.route].clone(),
        }))
    }

    /// Only while `changing` is held.
    async fn save_names(&self, file: File) -> Result<(), ListError> {
        self.save(&file).await?;
        self.write(|state| {
            state.names = file.names;
            Ok(())
        })
    }

    /// `None` stays the first one, also if the configuration changes.
    fn checked_route(&self, route: Option<String>) -> Result<Option<String>, ListError> {
        let routes = &self.options.routes;
        if let Some(route) = route.as_ref().filter(|route| !routes.contains(route)) {
            let routes = routes.join(", ");
            let text = format!("there is no route {route:?}, only: {routes}");
            return Err(ListError::Invalid(text));
        }
        Ok(route)
    }

    /// The number of this route. One that isn't there anymore is the first one.
    fn route(&self, route: Option<&str>) -> usize {
        let mut routes = self.options.routes.iter();
        let index = route.and_then(|route| routes.position(|other| other == route));
        index.unwrap_or_default()
    }

    fn configured<'a, T>(
        &'a self,
        entry: &Entry,
        get: impl Fn(&'a Configured) -> Option<T>,
    ) -> Option<T> {
        get(&self.options.lists[entry.configured?])
    }

    fn name_of(&self, entry: &Entry) -> String {
        let name = entry.saved.name.clone();
        let name = name.or_else(|| self.configured(entry, |list| list.name.clone()));
        name.unwrap_or_else(|| entry.saved.source.clone())
    }

    fn route_of(&self, entry: &Entry) -> usize {
        let route = entry.saved.route.as_deref();
        self.route(route.or_else(|| self.configured(entry, |list| list.route.as_deref())))
    }

    fn show(&self, entry: &Entry) -> Shown {
        Shown {
            id: entry.id.clone(),
            name: self.name_of(entry),
            source: entry.saved.source.clone(),
            route: self.options.routes[self.route_of(entry)].clone(),
            enabled: entry.saved.enabled,
            configured: entry.configured.is_some(),
            names: entry.names.as_ref().map(|names| names.len()),
            invalid: entry.invalid,
            updated_at: entry.updated,
            error: entry.error.clone(),
        }
    }

    fn show_name(&self, saved: &SavedName) -> ShownName {
        // Names come before lists, so it's always one of them.
        let counts = self.domains.find(&saved.name).map(|found| found.rule);
        let covered_by = counts.filter(|name| *name != saved.name);
        let route = self.route(saved.route.as_deref());
        ShownName {
            name: format!("*.{}", saved.name),
            route: self.options.routes[route].clone(),
            note: saved.note.clone(),
            since: saved.since,
            covered_by: covered_by.map(|name| format!("*.{name}")),
        }
    }

    fn location(&self, source: &str) -> Location {
        Location::Http {
            url: source.to_owned(),
            cache_dir: self.copies.clone(),
        }
    }

    async fn load(&self, source: &str) -> anyhow::Result<Loaded> {
        let (names, invalid) = self.location(source).load(&()).await?;
        Ok(Loaded {
            names,
            invalid,
            at: Timestamp::now(),
            is_current: true,
        })
    }

    async fn load_copy(&self, source: &str) -> anyhow::Result<Loaded> {
        let path = self.location(source).copy().context("there is no copy")?;
        let modified = tokio::fs::metadata(&path).await?.modified()?;
        let (names, invalid) = Location::load_copy(&path, &()).await?;
        Ok(Loaded {
            names,
            invalid,
            at: modified.try_into()?,
            is_current: false,
        })
    }

    fn apply(&self, entry: &mut Entry, loaded: Loaded) {
        let (names, invalid) = (loaded.names.len(), loaded.invalid);
        info!(source = %entry.saved.source, names, invalid, "list of Bangladeshi names loaded");
        entry.names = Some(Arc::new(loaded.names));
        entry.invalid = Some(loaded.invalid);
        entry.updated = Some(loaded.at);
        entry.error = None;
        entry.due = Instant::now();
        if loaded.is_current {
            entry.due += self.options.refresh;
        }
    }

    /// Fails if the file is broken, since the answer would be misleading.
    fn read<R>(&self, f: impl FnOnce(&State) -> R) -> Result<R, ListError> {
        let state = self.state.read().unwrap();
        if state.is_broken {
            let file = self
                .options
                .file
                .as_deref()
                .unwrap_or("".as_ref())
                .display();
            return Err(ListError::Failed(anyhow::anyhow!(
                "{file} couldn't be read"
            )));
        }
        Ok(f(&state))
    }

    /// Changes something, and uses the result from now on.
    fn write<R>(&self, f: impl FnOnce(&mut State) -> Result<R, ListError>) -> Result<R, ListError> {
        let mut state = self.state.write().unwrap();
        let result = f(&mut state)?;
        self.publish(&state);
        Ok(result)
    }

    fn publish(&self, state: &State) {
        let mut lists = Vec::new();
        for entry in &state.entries {
            if let Some(names) = &entry.names {
                lists.push(BdList {
                    origin: "list",
                    name: Some(self.name_of(entry)),
                    route: self.route_of(entry),
                    names: names.clone(),
                });
            }
        }
        let mut add = |origin, names: &Arc<BdNames>| {
            lists.push(BdList {
                origin,
                name: None,
                route: 0,
                names: names.clone(),
            });
        };
        add("configuration", &self.names);
        if needs_fallback(state) {
            add("fallback", &self.fallback);
        }
        let table = BdTable {
            lists,
            ..BdTable::default()
        };
        let own = state.names.iter().map(|saved| {
            let route = self.route(saved.route.as_deref());
            (saved.name.as_str().into(), route)
        });
        table.own.replace(own);
        self.domains.replace(table);
    }

    /// Only while `changing` is held.
    async fn save(&self, file: &File) -> Result<(), ListError> {
        let missing = || ListError::Invalid("the group has no lists-file".into());
        let path = self.options.file.as_ref().ok_or_else(missing)?;
        let write = async {
            let text = serde_json::to_string_pretty(file)?;
            reload::replace(path, &(text + "\n")).await?;
            anyhow::Ok(())
        };
        let result = write.await;
        result
            .with_context(|| format!("writing {}", path.display()))
            .map_err(ListError::Failed)
    }

    async fn read_file(&self) -> anyhow::Result<File> {
        let Some(path) = &self.options.file else {
            return Ok(File::default());
        };
        let text = match tokio::fs::read(path).await {
            // It is only created with the first change.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(File::default()),
            result => result?,
        };
        let mut file: File = serde_json::from_slice(&text)?;
        let version = file.version;
        ensure!(version == VERSION, "unsupported version {version}");
        for saved in &mut file.names {
            saved.name = domain(&saved.name)?;
        }
        for (index, saved) in file.lists.iter().enumerate() {
            let is_same = |other: &Saved| other.source == saved.source;
            ensure!(
                !file.lists[..index].iter().any(is_same),
                "a list is there twice"
            );
        }
        Ok(file)
    }

    /// The lists of the configuration with what was changed, and all others.
    fn entries(&self, saved: Vec<Saved>) -> Vec<Entry> {
        let mut saved = saved;
        let mut entries = Vec::new();
        for (index, list) in self.options.lists.iter().enumerate() {
            let position = saved.iter().position(|saved| saved.source == list.source);
            let saved = match position {
                Some(position) => saved.remove(position),
                None => Saved {
                    source: list.source.clone(),
                    name: None,
                    route: None,
                    enabled: true,
                    configured: true,
                },
            };
            entries.push(Entry::new(saved, Some(index)));
        }
        let others = saved.into_iter().filter(|saved| !saved.configured);
        entries.extend(others.map(|saved| Entry::new(saved, None)));
        entries
    }
}

#[async_trait]
impl Service for BdLists {
    /// Starts with the copies, and waits a moment for lists without one, so that
    /// nobody gets names that they shouldn't.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        if let Some(copies) = &self.copies
            && let Err(error) = tokio::fs::create_dir_all(copies).await
        {
            let copies = copies.display();
            warn!("can't create {copies}, so lists won't have copies: {error}");
        }
        let (file, is_broken) = match self.read_file().await {
            Ok(file) => (file, false),
            Err(error) => {
                warn!("only using the Bangladeshi names of the configuration: {error:#}");
                (File::default(), true)
            }
        };
        let routes = file.lists.iter().map(|saved| &saved.route);
        for route in routes.chain(file.names.iter().map(|saved| &saved.route)) {
            if let Some(route) = route.as_ref().filter(|r| !self.options.routes.contains(r)) {
                warn!("there is no route {route:?} anymore, using the first one");
            }
        }
        let mut entries = self.entries(file.lists);
        for entry in entries.iter_mut().filter(|entry| entry.saved.enabled) {
            match self.load_copy(&entry.saved.source).await {
                Ok(loaded) => self.apply(entry, loaded),
                Err(error) => info!(source = %entry.saved.source, "no copy: {error:#}"),
            }
        }
        let is_missing = |entry: &&Entry| entry.saved.enabled && entry.names.is_none();
        let missing = entries.iter().filter(is_missing);
        let missing: Vec<_> = missing.map(|entry| entry.id.clone()).collect();
        // This can't fail.
        let _ = self.write(|state| {
            *state = State {
                entries,
                names: file.names,
                is_broken,
            };
            Ok(())
        });
        let deadline = Instant::now() + START;
        for id in missing {
            // Failures are in the log.
            let _ = timeout_at(deadline, self.reload(&id)).await;
        }
        if needs_fallback(&self.state.read().unwrap()) {
            let names = self.fallback.len();
            warn!(
                names,
                "a list of Bangladeshi names is missing, using fallback-names"
            );
        }

        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            while let Some(this) = this.upgrade() {
                let now = Instant::now();
                let due: Vec<_> = {
                    let state = this.state.read().unwrap();
                    let entries = state.entries.iter();
                    let due = entries.filter(|entry| entry.saved.enabled && entry.due <= now);
                    due.map(|entry| entry.id.clone()).collect()
                };
                for id in due {
                    let _ = this.reload(&id).await;
                }
                let pause = CHECK.min(this.options.refresh);
                drop(this);
                tokio::time::sleep(pause).await;
            }
        });
        Ok(())
    }
}

/// Whether one of the lists was never loaded.
fn needs_fallback(state: &State) -> bool {
    let mut entries = state.entries.iter();
    entries.any(|entry| entry.saved.enabled && entry.names.is_none())
}

fn to_file(state: &State) -> File {
    File {
        version: VERSION,
        names: state.names.clone(),
        lists: state.entries.iter().map(|e| e.saved.clone()).collect(),
    }
}

fn get<'a>(state: &'a State, id: &str) -> Result<&'a Entry, ListError> {
    let mut entries = state.entries.iter();
    entries
        .find(|entry| entry.id == id)
        .ok_or(ListError::Missing)
}

fn find<'a>(state: &'a mut State, id: &str) -> Result<&'a mut Entry, ListError> {
    let mut entries = state.entries.iter_mut();
    entries
        .find(|entry| entry.id == id)
        .ok_or(ListError::Missing)
}

fn given_name(name: Option<&str>) -> Result<Option<String>, ListError> {
    name.map(checked_name).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_lists::testing::{Directory, until, web};

    fn names(names: &[&str]) -> BdNames {
        BdNames::parse(&(), names.iter().copied()).unwrap().0
    }

    /// Starts with one list in the configuration, if there is a source.
    async fn start(directory: &Directory, source: Option<&str>, refresh: Duration) -> Arc<BdLists> {
        let list = |source: &str| Configured {
            source: source.to_owned(),
            name: Some("github".into()),
            route: Some("local".into()),
        };
        let options = Options {
            file: Some(directory.0.join("bd.json")),
            refresh,
            routes: vec!["proxy".into(), "local".into(), "global".into()],
            lists: source.into_iter().map(list).collect(),
            names: names(&[".always.example"]),
            fallback: names(&["fallback.example"]),
        };
        let lists = Arc::new(BdLists::new(options, Arc::default()).unwrap());
        lists.clone().start().await.unwrap();
        lists
    }

    fn new(source: &str, route: Option<&str>) -> NewList {
        NewList {
            source: source.to_owned(),
            name: None,
            route: route.map(str::to_owned),
        }
    }

    fn change(name: Option<&str>, route: Option<&str>, enabled: Option<bool>) -> Change {
        Change {
            name: name.map(str::to_owned),
            route: route.map(str::to_owned),
            enabled,
        }
    }

    async fn set(lists: &BdLists, name: &str, route: Option<&str>) -> Result<ShownName, ListError> {
        let new = NewName {
            name: name.to_owned(),
            route: route.map(str::to_owned),
            note: String::new(),
        };
        lists.set_name(new).await
    }

    /// Where it says so, and the route.
    fn found(lists: &BdLists, name: &str) -> Option<(&'static str, String)> {
        let found = lists.check(name).unwrap();
        found.map(|found| (found.by, found.route))
    }

    fn at(by: &'static str, route: &str) -> Option<(&'static str, String)> {
        Some((by, route.to_owned()))
    }

    const DAY: Duration = Duration::from_secs(86400);

    #[tokio::test]
    async fn never_without_names() {
        let directory = Directory::new("bd-fallback");
        let body = Arc::new(RwLock::new(None));
        let url = web(body.clone()).await;
        let lists = start(&directory, Some(&url), Duration::from_millis(20)).await;
        // Neither the web nor a copy
        assert!(lists.overview().fallback);
        assert!(lists.list().unwrap()[0].error.is_some());
        assert_eq!(found(&lists, "x.fallback.example"), at("fallback", "proxy"));
        assert_eq!(
            found(&lists, "always.example"),
            at("configuration", "proxy")
        );
        assert_eq!(found(&lists, "bank.example"), None);

        *body.write().unwrap() = Some("bank.example\n*.pay.example".to_owned());
        until(|| !lists.overview().fallback).await;
        assert_eq!(found(&lists, "fallback.example"), None);
        assert_eq!(
            found(&lists, "always.example"),
            at("configuration", "proxy")
        );
        assert_eq!(found(&lists, "pay.example"), at("list", "local"));

        // The copy is there at once.
        *body.write().unwrap() = None;
        let lists = start(&directory, Some(&url), DAY).await;
        assert!(!lists.overview().fallback);
        assert_eq!(found(&lists, "www.bank.example"), at("list", "local"));
        until(|| lists.list().unwrap()[0].error.is_some()).await;
        assert_eq!(found(&lists, "www.bank.example"), at("list", "local"));
    }

    #[tokio::test]
    async fn keeps_changes() {
        let directory = Directory::new("bd-changes");
        let body = Arc::new(RwLock::new(Some("bank.example".to_owned())));
        let url = web(body.clone()).await;
        let other = format!("{url}other");
        let lists = start(&directory, Some(&url), DAY).await;
        let id = lists.list().unwrap()[0].id.clone();
        assert!(matches!(
            lists.remove(&id).await,
            Err(ListError::Configured)
        ));
        assert!(matches!(
            lists.add(new(&url, None)).await,
            Err(ListError::Exists)
        ));
        let wrong = lists.add(new(&other, Some("wrong"))).await;
        assert!(matches!(wrong, Err(ListError::Invalid(_))));
        let shown = lists.add(new(&other, Some("global"))).await.unwrap();
        assert_eq!((shown.route.as_str(), shown.names), ("global", Some(1)));
        // The first list counts.
        assert_eq!(found(&lists, "bank.example"), at("list", "local"));
        let changed = change(Some("mine"), Some("proxy"), Some(false));
        let shown = lists.change(&id, changed).await.unwrap();
        assert_eq!((shown.name.as_str(), shown.enabled), ("mine", false));
        assert_eq!(found(&lists, "bank.example"), at("list", "global"));

        set(&lists, "https://Shop.example/x", None).await.unwrap();
        set(&lists, "*.a.bank.example", Some("proxy"))
            .await
            .unwrap();
        let covered = set(&lists, "*.b.a.bank.example", Some("local"))
            .await
            .unwrap();
        assert_eq!(covered.covered_by.as_deref(), Some("*.a.bank.example"));
        assert!(set(&lists, "x.example", Some("wrong")).await.is_err());
        assert!(set(&lists, "bd", None).await.is_err());

        *body.write().unwrap() = None;
        let check = |lists: &BdLists| {
            assert_eq!(found(lists, "x.b.a.bank.example"), at("names", "proxy"));
            assert_eq!(found(lists, "www.shop.example"), at("names", "proxy"));
            assert_eq!(found(lists, "x.example"), None);
            assert_eq!(found(lists, "bank.example"), at("list", "global"));
            assert_eq!(lists.list_names().unwrap().len(), 3);
        };
        check(&lists);
        let lists = start(&directory, Some(&url), DAY).await;
        check(&lists);
        let shown = &lists.list().unwrap()[0];
        assert_eq!(
            (shown.name.as_str(), shown.route.as_str()),
            ("mine", "proxy")
        );
        assert!(shown.configured && !shown.enabled && !lists.overview().fallback);
        // The copy is enough.
        let shown = lists
            .change(&id, change(None, None, Some(true)))
            .await
            .unwrap();
        assert_eq!((shown.name.as_str(), shown.names), ("mine", Some(1)));
        assert_eq!(found(&lists, "bank.example"), at("list", "proxy"));

        // Gone from the configuration, but the other one isn't.
        let lists = start(&directory, None, DAY).await;
        let all = lists.list().unwrap();
        assert_eq!((all.len(), all[0].source.as_str()), (1, other.as_str()));
        lists.remove(&all[0].id).await.unwrap();
        lists.remove_name("*.a.bank.example").await.unwrap();
        assert_eq!(found(&lists, "bank.example"), None);
        assert_eq!(found(&lists, "b.a.bank.example"), at("names", "local"));
        let copies = std::fs::read_dir(directory.0.join("bd.copies")).unwrap();
        assert_eq!(copies.count(), 0);
    }

    #[tokio::test]
    async fn a_broken_file_changes_nothing() {
        let directory = Directory::new("bd-broken");
        let url = web(Arc::new(RwLock::new(Some("bank.example".to_owned())))).await;
        let file = directory.0.join("bd.json");
        std::fs::write(&file, "{").unwrap();
        let lists = start(&directory, Some(&url), DAY).await;
        // Those of the configuration still count.
        assert_eq!(found(&lists, "bank.example"), at("list", "local"));
        assert!(matches!(lists.list(), Err(ListError::Failed(_))));
        let set = set(&lists, "a.example", None).await;
        assert!(matches!(set, Err(ListError::Failed(_))));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{");
    }
}
