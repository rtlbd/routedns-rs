//! Lists that are loaded from the configuration, files or the web, and kept up
//! to date.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use hickory_proto::op::Query;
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
    type Format: Copy + Send + Sync;

    /// Also returns how many lines make no sense. They are left out, since one
    /// typo shouldn't disable all the others.
    fn parse<'a>(format: Self::Format, lines: impl Iterator<Item = &'a str>) -> (Self, usize);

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
    Http(String),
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
    /// What was loaded last from each source.
    loaded: RwLock<Vec<Arc<T>>>,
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
            loaded: RwLock::new(sources.iter().map(|_| Arc::default()).collect()),
            sources,
            refresh,
        }
    }

    /// The first result of any list, with the name of that list.
    pub(crate) fn find<R>(&self, find: impl Fn(&T) -> Option<R>) -> Option<(&str, R)> {
        let loaded = self.loaded.read().unwrap();
        let mut lists = self.sources.iter().zip(loaded.iter());
        lists.find_map(|(source, list)| Some((source.name.as_str(), find(list)?)))
    }

    async fn load(&self, index: usize) -> anyhow::Result<()> {
        let source = &self.sources[index];
        let text = match &source.location {
            Location::Inline(lines) => lines.join("\n"),
            Location::File(path) => tokio::fs::read_to_string(path)
                .await
                .with_context(|| format!("reading {}", path.display()))?,
            Location::Http(url) => download(url)
                .await
                .with_context(|| format!("downloading {url}"))?,
        };
        let (list, invalid) = T::parse(source.format, text.lines());
        if list.is_empty() && !matches!(source.location, Location::Inline(_)) {
            // More likely an error page or a broken upload than intended.
            bail!("no rules found, {invalid} invalid lines");
        }
        info!(group = %self.group, list = %source.name, rules = list.len(), invalid, "list loaded");
        self.loaded.write().unwrap()[index] = Arc::new(list);
        Ok(())
    }
}

impl Lists<Rules> {
    pub(crate) fn find_query(&self, query: &Query) -> Option<(&str, (Match, String))> {
        self.decide(|rules| rules.judge(query))
    }

    pub(crate) fn find_name(&self, name: &str) -> Option<(&str, String)> {
        self.decide(|rules| rules.judge_name(name))
    }

    /// Combines what the lists say. Exceptions in one of them count for all.
    /// The rules in the configuration itself have the last word, or else a
    /// list could make them useless.
    fn decide<R>(&self, judge: impl Fn(&Rules) -> Option<Verdict<R>>) -> Option<(&str, R)> {
        let loaded = self.loaded.read().unwrap();
        let mut listed = None;
        let mut important = None;
        let mut is_excepted = false;
        for (source, rules) in self.sources.iter().zip(loaded.iter()) {
            let Some(verdict) = judge(rules) else {
                continue;
            };
            let name = source.name.as_str();
            if matches!(source.location, Location::Inline(_)) {
                return Some((name, verdict.rule()?));
            }
            match verdict {
                Verdict::Listed(rule) => listed = listed.or(Some((name, rule))),
                Verdict::Important(rule) => important = important.or(Some((name, rule))),
                Verdict::Excepted => is_excepted = true,
            }
        }
        important.or(listed.filter(|_| !is_excepted))
    }
}

#[async_trait]
impl<T: List> Service for Lists<T> {
    /// Loads the lists and keeps them up to date from then on. Fails if a list
    /// that is needed can't be loaded.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let mut complete = true;
        for (index, source) in self.sources.iter().enumerate() {
            if let Err(error) = self.load(index).await {
                let context = format!("list {:?} of {:?}", source.name, self.group);
                if !source.allow_failure {
                    return Err(error.context(context));
                }
                warn!("{context}: {error:#}; starting without it");
                complete = false;
            }
        }
        let refresh = self.refresh;
        let lists = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                let pause = match refresh {
                    Some(refresh) if complete => refresh,
                    Some(refresh) => refresh.min(RETRY),
                    None if complete => return,
                    None => RETRY,
                };
                tokio::time::sleep(pause).await;
                let Some(lists) = lists.upgrade() else { return };
                complete = true;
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

async fn download(url: &str) -> anyhow::Result<String> {
    let client = reqwest::Client::builder().timeout(HTTP_TIMEOUT).build()?;
    let mut response = client.get(url).send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        ensure!(body.len() <= MAX_LIST_SIZE, "the list is too large");
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::rr::{Name, RecordType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::rules::Format;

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
            location: Location::Http(url),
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
            let query = Query::query(Name::from_ascii(name).unwrap(), RecordType::A);
            assert_eq!(lists.find_query(&query).is_some(), rule.is_some(), "{name}");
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
    async fn needed_list_must_load() {
        let url = web(&[None]).await;
        for allow_failure in [false, true] {
            let lists = lists(url.clone(), allow_failure, None);
            assert_eq!(lists.start().await.is_ok(), allow_failure);
        }
    }
}
