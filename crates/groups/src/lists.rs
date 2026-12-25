//! Lists that are loaded from the configuration, files or the web, and kept up
//! to date.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use aws_lc_rs::digest::{SHA256, digest};
use hickory_proto::op::Message;
use rdns_core::Service;
use tracing::{info, warn};

use crate::networks::Networks;
use crate::rules::{Match, Rules, Verdict};

/// How soon to try again after a list couldn't be loaded.
const RETRY: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_LIST_SIZE: usize = 256 << 20;

/// The lines that have something besides comments, in most formats.
pub(crate) fn without_comments<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> impl Iterator<Item = &'a str> {
    lines
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
}

/// The contents of a list. Without any, it is empty.
pub trait List: Default + Send + Sync + 'static {
    type Format: Clone + Send + Sync + 'static;

    /// Also returns how many lines make no sense. They are left out, since one
    /// typo shouldn't disable all the others.
    fn parse<'a>(
        format: &Self::Format,
        lines: impl Iterator<Item = &'a str>,
    ) -> anyhow::Result<(Self, usize)>;

    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub type NameLists = Lists<Rules>;
pub type NetworkLists = Lists<Networks>;

pub struct Source<F> {
    /// For messages, and for the templates of extended errors.
    pub name: String,
    pub location: Location,
    pub format: F,
    /// Start even if the list can't be loaded, and keep trying.
    pub allow_failure: bool,
}

#[derive(Debug)]
pub enum Location {
    Inline(Vec<String>),
    File(PathBuf),
    Http {
        url: String,
        /// Where to keep a copy, so that a restart needn't wait for the server.
        cache_dir: Option<PathBuf>,
    },
}

impl Location {
    /// Gets the current list and saves a copy, if there is a place for it. Also
    /// returns how many lines make no sense.
    pub async fn load<T: List>(&self, format: &T::Format) -> anyhow::Result<(T, usize)> {
        let text = match self {
            Self::Inline(lines) => lines.join("\n"),
            Self::File(path) => tokio::fs::read(path)
                .await
                .map(text)
                .with_context(|| format!("reading {}", path.display()))?,
            Self::Http { url, .. } => download(url)
                .await
                .map(text)
                .with_context(|| format!("downloading {url}"))?,
        };
        let is_inline = matches!(self, Self::Inline(_));
        parse(format, text, is_inline, self.copy()).await
    }

    /// Gets the list from the copy at this path.
    pub async fn load_copy<T: List>(path: &Path, format: &T::Format) -> anyhow::Result<(T, usize)> {
        let copy = tokio::fs::read(path).await?;
        parse(format, text(copy), false, None).await
    }

    /// The file with the copy, for which RouteDNS has the same name.
    pub fn copy(&self) -> Option<PathBuf> {
        let Self::Http { url, cache_dir } = self else {
            return None;
        };
        let hash = digest(&SHA256, url.as_bytes());
        let name: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        Some(cache_dir.as_ref()?.join(name))
    }
}

/// What made a query match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub list: String,
    pub rule: String,
}

/// The lists that a group uses together.
pub struct Lists<T: List> {
    group: String,
    sources: Vec<Source<T::Format>>,
    /// How often to reload them.
    refresh: Option<Duration>,
    current: RwLock<Current<T>>,
    /// Why each source couldn't be loaded the last time.
    errors: RwLock<Vec<Option<String>>>,
}

/// A list that couldn't be loaded the last time.
pub struct ListFailure<'a> {
    /// What the configuration calls it.
    pub name: &'a str,
    /// Whether an older one is used.
    pub was_loaded: bool,
    /// Without the address of the list.
    pub error: String,
}

struct Current<T> {
    /// What was loaded last from each source.
    loaded: Vec<Arc<T>>,
    added: Vec<Added<T>>,
}

/// A list that isn't in the configuration.
struct Added<T> {
    id: String,
    name: String,
    list: Arc<T>,
}

impl<T: List> Lists<T> {
    /// They are empty until they are started. `group` is the ID of the group
    /// that uses them.
    pub fn new(
        group: impl Into<String>,
        sources: Vec<Source<T::Format>>,
        refresh: Option<Duration>,
    ) -> Self {
        Self {
            group: group.into(),
            current: RwLock::new(Current {
                loaded: sources.iter().map(|_| Arc::default()).collect(),
                added: Vec::new(),
            }),
            errors: RwLock::new(sources.iter().map(|_| None).collect()),
            sources,
            refresh,
        }
    }

    pub fn group(&self) -> &str {
        &self.group
    }

    /// Those of the configuration that aren't up to date.
    pub fn failures(&self) -> Vec<ListFailure<'_>> {
        let errors = self.errors.read().unwrap();
        let lists = self.configured().into_iter().zip(errors.iter());
        let failures = lists.filter_map(|((source, list), error)| {
            Some(ListFailure {
                name: &source.name,
                was_loaded: !list.is_empty(),
                error: error.clone()?,
            })
        });
        failures.collect()
    }

    /// The lists of the configuration, with what is in them now.
    pub fn configured(&self) -> Vec<(&Source<T::Format>, Arc<T>)> {
        let loaded = self.current.read().unwrap().loaded.clone();
        self.sources.iter().zip(loaded).collect()
    }

    /// Uses a list besides those of the configuration, instead of the previous
    /// one with this ID.
    pub fn add(&self, id: &str, name: &str, list: Arc<T>) {
        let new = Added {
            id: id.to_owned(),
            name: name.to_owned(),
            list,
        };
        let added = &mut self.current.write().unwrap().added;
        match added.iter_mut().find(|added| added.id == id) {
            Some(added) => *added = new,
            None => added.push(new),
        }
    }

    pub fn rename(&self, id: &str, name: &str) {
        let added = &mut self.current.write().unwrap().added;
        if let Some(added) = added.iter_mut().find(|added| added.id == id) {
            added.name = name.to_owned();
        }
    }

    /// Stops using a list that was added.
    pub fn remove(&self, id: &str) {
        let mut current = self.current.write().unwrap();
        current.added.retain(|added| added.id != id);
    }

    /// The first result of any list, with the name of that list.
    pub(crate) fn find<R>(&self, find: impl Fn(&T) -> Option<R>) -> Option<(String, R)> {
        let current = self.current.read().unwrap();
        let mut lists = self.all(&current);
        lists.find_map(|(name, _, list)| Some((name.to_owned(), find(list)?)))
    }

    /// The name of each list, whether it is in the configuration itself, and
    /// what is in it.
    fn all<'a>(&'a self, current: &'a Current<T>) -> impl Iterator<Item = (&'a str, bool, &'a T)> {
        let configured = self.sources.iter().zip(&current.loaded);
        let configured = configured.map(|(source, list)| {
            let is_inline = matches!(source.location, Location::Inline(_));
            (source.name.as_str(), is_inline, &**list)
        });
        let added = current.added.iter();
        configured.chain(added.map(|added| (added.name.as_str(), false, &*added.list)))
    }

    /// Whether it is up to date, and not a copy from an earlier time.
    async fn load_first(&self, index: usize) -> anyhow::Result<bool> {
        let source = &self.sources[index];
        if let Some(path) = source.location.copy() {
            match Location::load_copy(&path, &source.format).await {
                Ok(list) => {
                    self.replace(index, list);
                    return Ok(false);
                }
                Err(error) => {
                    let path = path.display();
                    info!(group = %self.group, list = %source.name, "no copy in {path}: {error:#}");
                }
            }
        }
        self.load(index).await?;
        Ok(true)
    }

    async fn load(&self, index: usize) -> anyhow::Result<()> {
        let source = &self.sources[index];
        let result = source.location.load(&source.format).await;
        let error = result.as_ref().err().map(|error| match source.location {
            // The first part says which list it is, with its whole address.
            Location::Http { .. } => error.root_cause().to_string(),
            _ => format!("{error:#}"),
        });
        self.errors.write().unwrap()[index] = error;
        self.replace(index, result?);
        Ok(())
    }

    fn replace(&self, index: usize, (list, invalid): (T, usize)) {
        let name = &self.sources[index].name;
        info!(group = %self.group, list = %name, rules = list.len(), invalid, "list loaded");
        self.current.write().unwrap().loaded[index] = Arc::new(list);
    }
}

/// Fails if this text isn't a list. Otherwise it is saved as `copy`.
async fn parse<T: List>(
    format: &T::Format,
    text: String,
    is_inline: bool,
    copy: Option<PathBuf>,
) -> anyhow::Result<(T, usize)> {
    let format = format.clone();
    // Large lists and databases take long enough to delay queries.
    let parse = tokio::task::spawn_blocking(move || {
        // Some of its words could be rules in one of the formats.
        ensure!(
            is_inline || !text.trim_start().starts_with('<'),
            "this is a web page and not a list"
        );
        let (list, invalid) = T::parse(&format, text.lines())?;
        if is_inline {
            ensure!(invalid == 0, "{invalid} of the rules are invalid");
        } else if list.is_empty() {
            // More likely an error page or a broken upload than intended.
            bail!("no rules found, {invalid} invalid lines");
        }
        if let Some(copy) = copy
            && let Err(error) = replace(&copy, &text)
        {
            warn!("can't write {}: {error}", copy.display());
        }
        Ok((list, invalid))
    });
    parse.await?
}

/// A list can have comments in any encoding.
fn text(data: Vec<u8>) -> String {
    String::from_utf8(data)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

/// There is always a complete file, also if this is interrupted.
fn replace(path: &Path, text: &str) -> std::io::Result<()> {
    // Several groups can have the same list.
    static NUMBER: AtomicUsize = AtomicUsize::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_extension(format!("{}-{number}", std::process::id()));
    let result = std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

impl Lists<Rules> {
    pub(crate) fn find_query(&self, query: &Message) -> Option<(String, (Match, String))> {
        self.decide(|rules| rules.judge(query))
    }

    /// The name of the list with this name, and its rule.
    pub fn find_name(&self, name: &str) -> Option<(String, String)> {
        self.decide(|rules| rules.judge_name(name))
    }

    /// Combines what the lists say. Exceptions in one of them count for all.
    /// The rules in the configuration itself have the last word, or else a
    /// list could make them useless.
    fn decide<R>(&self, judge: impl Fn(&Rules) -> Option<Verdict<R>>) -> Option<(String, R)> {
        let current = self.current.read().unwrap();
        let mut listed = None;
        let mut important = None;
        let mut is_excepted = false;
        for (name, is_inline, rules) in self.all(&current) {
            let Some(verdict) = judge(rules) else {
                continue;
            };
            if is_inline {
                return Some((name.to_owned(), verdict.rule()?));
            }
            match verdict {
                Verdict::Listed(rule) => listed = listed.or(Some((name, rule))),
                Verdict::Important(rule) => important = important.or(Some((name, rule))),
                Verdict::Excepted => is_excepted = true,
            }
        }
        let (name, rule) = important.or(listed.filter(|_| !is_excepted))?;
        Some((name.to_owned(), rule))
    }
}

#[async_trait]
impl<T: List> Service for Lists<T> {
    /// Loads the lists and keeps them up to date from then on. Fails if a list
    /// that is needed can't be loaded.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let mut complete = true;
        let mut current = true;
        for (index, source) in self.sources.iter().enumerate() {
            match self.load_first(index).await {
                Ok(is_current) => current &= is_current,
                Err(error) => {
                    let context = format!("list {:?} of {:?}", source.name, self.group);
                    if !source.allow_failure {
                        return Err(error.context(context));
                    }
                    warn!("{context}: {error:#}; starting without it");
                    complete = false;
                }
            }
        }
        let refresh = self.refresh;
        let lists = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                let pause = match refresh {
                    // The copy can be old.
                    _ if !current => Duration::ZERO,
                    Some(refresh) if complete => refresh,
                    Some(refresh) => refresh.min(RETRY),
                    None if complete => return,
                    None => RETRY,
                };
                tokio::time::sleep(pause).await;
                let Some(lists) = lists.upgrade() else { return };
                complete = true;
                current = true;
                for (index, source) in lists.sources.iter().enumerate() {
                    if let Err(error) = lists.load(index).await {
                        warn!(group = %lists.group, list = %source.name, "keeping the previous list: {error:#}");
                        complete = false;
                    }
                }
            }
        });
        Ok(())
    }
}

async fn download(url: &str) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder().timeout(HTTP_TIMEOUT).build()?;
    // The URL is in the message already.
    let clean = reqwest::Error::without_url;
    let response = client.get(url).send().await.map_err(clean)?;
    let mut response = response.error_for_status().map_err(clean)?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(clean)? {
        body.extend_from_slice(&chunk);
        ensure!(body.len() <= MAX_LIST_SIZE, "the list is too large");
    }
    Ok(body)
}

#[cfg(test)]
pub(crate) fn inline<F>(name: &str, format: F, lines: &[&str]) -> Source<F> {
    Source {
        name: name.into(),
        location: Location::Inline(lines.iter().map(|l| l.to_string()).collect()),
        format,
        allow_failure: false,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::rules::Format;
    use crate::testing::a;

    /// Serves these bodies one after the other, then repeats the last. `None`
    /// is an error response.
    async fn web(bodies: &'static [Option<&'static str>]) -> String {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list", socket.local_addr().unwrap());
        tokio::spawn(async move {
            let mut bodies = bodies.iter().peekable();
            loop {
                let (mut stream, _) = socket.accept().await.unwrap();
                let _ = stream.read(&mut [0; 4096]).await;
                let body = match bodies.len() {
                    1 => bodies.peek().copied(),
                    _ => bodies.next(),
                };
                let response = match body.expect("there is always a last one") {
                    Some(body) => format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    ),
                    None => "HTTP/1.1 500 Oops\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        .to_owned(),
                };
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        url
    }

    fn lists(url: String, allow_failure: bool, refresh: Option<Duration>) -> Arc<NameLists> {
        let source = Source {
            name: "web".into(),
            location: Location::Http {
                url,
                cache_dir: None,
            },
            format: Format::Domain,
            allow_failure,
        };
        Arc::new(Lists::new("b", vec![source], refresh))
    }

    #[tokio::test]
    async fn refreshes_and_survives_failures() {
        let url = web(&[Some("one.example"), None, Some(""), Some("two.example")]).await;
        let lists = lists(url, false, Some(Duration::from_millis(50)));
        lists.clone().start().await.unwrap();
        let has = |name| lists.find_name(name).is_some();
        assert!(has("one.example."));
        // Neither the error nor the empty list may remove the first one.
        let started = std::time::Instant::now();
        while !has("two.example.") {
            assert!(has("one.example."));
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!has("one.example."));
    }

    #[tokio::test]
    async fn exceptions_count_for_all_lists() {
        let list = |lines: &str, format| Source {
            name: lines.into(),
            location: Location::File(write(lines)),
            format,
            allow_failure: false,
        };
        let sources = vec![
            inline(
                "own",
                Format::Adblock,
                &["||own.example^", "@@||free.example^"],
            ),
            list("0.0.0.0 a.example\n0.0.0.0 b.example", Format::Hosts),
            list(
                "||c.example^$important\n||free.example^$important",
                Format::Adblock,
            ),
            list(
                "||d.example^\n@@||a.example^\n@@||c.example^\n@@||own.example^",
                Format::Adblock,
            ),
        ];
        let lists = Arc::new(Lists::new("b", sources, None));
        lists.clone().start().await.unwrap();
        for source in &lists.sources {
            if let Location::File(path) = &source.location {
                std::fs::remove_file(path).unwrap();
            }
        }
        for (name, rule) in [
            ("own.example.", Some("||own.example^")),
            ("free.example.", None),
            ("a.example.", None),
            ("b.example.", Some("b.example")),
            ("x.c.example.", Some("||c.example^")),
            ("d.example.", Some("||d.example^")),
            ("e.example.", None),
        ] {
            let found = lists.find_name(name).map(|(_, rule)| rule);
            assert_eq!(found.as_deref(), rule, "{name}");
            assert_eq!(
                lists.find_query(&a(name)).is_some(),
                rule.is_some(),
                "{name}"
            );
        }
    }

    /// A new file with this text.
    fn write(text: &str) -> PathBuf {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("rdns-list-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    #[tokio::test]
    async fn uses_added_lists_with_the_others() {
        let rules = |lines: &str, format| Arc::new(Rules::parse(&format, lines.lines()).unwrap().0);
        let sources = vec![inline("own", Format::Domain, &["own.example"])];
        let lists = Lists::new("b", sources, None);
        lists.current.write().unwrap().loaded[0] = rules("own.example", Format::Domain);
        let find = |name| lists.find_name(name).map(|(list, _)| list);

        lists.add("1", "ads", rules("a.example\nb.example", Format::Domain));
        assert_eq!(find("a.example.").as_deref(), Some("ads"));
        // Exceptions count for all, but not for the configuration itself.
        let exceptions = rules("@@||a.example^\n@@||own.example^", Format::Adblock);
        lists.add("2", "exceptions", exceptions);
        assert_eq!(find("a.example."), None);
        assert_eq!(find("own.example.").as_deref(), Some("own"));

        lists.remove("2");
        lists.rename("1", "more ads");
        assert_eq!(find("b.example.").as_deref(), Some("more ads"));
        lists.add("1", "ads", rules("a.example", Format::Domain));
        assert_eq!(find("b.example."), None);
        lists.remove("1");
        assert_eq!(find("a.example."), None);
        assert_eq!(lists.configured().len(), 1);
    }

    #[tokio::test]
    async fn starts_with_the_copy() {
        let dir = std::env::temp_dir().join(format!("rdns-copies-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let start = async |url: &str| {
            let location = Location::Http {
                url: url.to_owned(),
                cache_dir: Some(dir.clone()),
            };
            let source = Source {
                name: "web".into(),
                location,
                format: Format::Domain,
                allow_failure: false,
            };
            let lists = Arc::new(NameLists::new("b", vec![source], None));
            lists.clone().start().await.map(|()| lists)
        };
        let has = |lists: &NameLists, name| lists.find_name(name).is_some();
        let copies = || std::fs::read_dir(&dir).unwrap().count();

        // Whatever isn't a list is not kept.
        let url = web(&[Some(""), Some("<p>\nbody"), Some("one.example"), None]).await;
        assert!(start(&url).await.is_err());
        assert!(start(&url).await.is_err());
        assert_eq!(copies(), 0);
        assert!(has(&start(&url).await.unwrap(), "one.example."));
        assert_eq!(copies(), 1);
        // The server has a problem now.
        assert!(has(&start(&url).await.unwrap(), "one.example."));

        let url = web(&[Some("one.example"), Some("two.example")]).await;
        start(&url).await.unwrap();
        let lists = start(&url).await.unwrap();
        // Although there is no time after which to refresh it
        let started = std::time::Instant::now();
        while !has(&lists, "two.example.") {
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // A broken copy is as good as none.
        for file in std::fs::read_dir(&dir).unwrap() {
            std::fs::write(file.unwrap().path(), "\0").unwrap();
        }
        assert!(has(&start(&url).await.unwrap(), "two.example."));
        assert_eq!(copies(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn copies_have_the_name_of_routedns() {
        let location = Location::Http {
            url: "abc".into(),
            cache_dir: Some("/tmp".into()),
        };
        let name = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(location.copy().unwrap(), Path::new("/tmp").join(name));
    }

    #[tokio::test]
    async fn rejects_mistakes_in_the_configuration() {
        let source = inline("own", Format::Domain, &["good.example", "bad name"]);
        let lists = Arc::new(NameLists::new("b", vec![source], None));
        assert!(lists.start().await.is_err());
    }

    #[tokio::test]
    async fn needed_list_must_load() {
        let url = web(&[None]).await;
        for allow_failure in [false, true] {
            let lists = lists(url.clone(), allow_failure, None);
            assert_eq!(lists.start().await.is_ok(), allow_failure);
        }
    }
}
