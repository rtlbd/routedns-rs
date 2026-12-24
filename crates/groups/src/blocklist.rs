use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR};
use hickory_proto::rr::{RData, Record, RecordType};
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, policy_reply};
use tracing::{info, warn};

use crate::rules::{Format, Match, Rules};

/// How soon to try again after a list couldn't be loaded.
const RETRY: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_LIST_SIZE: usize = 256 << 20;
const SPOOFED_TTL: u32 = 3600;

pub struct Source {
    pub location: Location,
    pub format: Format,
    /// Start even if the list can't be loaded, and keep trying.
    pub allow_failure: bool,
}

#[derive(Debug)]
pub enum Location {
    Inline(Vec<String>),
    File(PathBuf),
    Http(String),
}

/// Sends queries for names on a list elsewhere, or blocks them.
pub struct Blocklist {
    id: String,
    next: Arc<dyn Resolver>,
    /// Where queries for listed names go. Without it they are blocked.
    on_match: Option<Arc<dyn Resolver>>,
    sources: Vec<Source>,
    /// How often to reload the lists.
    refresh: Option<Duration>,
    /// What was loaded last from each source.
    rules: RwLock<Vec<Arc<Rules>>>,
    allowed: Counter,
    denied: Counter,
}

impl Blocklist {
    /// The lists are empty until [`Self::start`].
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        on_match: Option<Arc<dyn Resolver>>,
        sources: Vec<Source>,
        refresh: Option<Duration>,
        metrics: &Metrics,
    ) -> Self {
        let id = id.into();
        Self {
            allowed: metrics.counter(&format!("router.{id}.allow")),
            denied: metrics.counter(&format!("router.{id}.deny")),
            rules: RwLock::new(sources.iter().map(|_| Arc::default()).collect()),
            id,
            next,
            on_match,
            sources,
            refresh,
        }
    }

    /// Loads the lists and keeps them up to date from then on. Fails if a list
    /// that is needed can't be loaded.
    pub async fn start(self: &Arc<Self>) -> anyhow::Result<()> {
        let mut complete = true;
        for index in 0..self.sources.len() {
            if let Err(error) = self.load(index).await {
                let context = format!("list {} of {:?}", index + 1, self.id);
                if !self.sources[index].allow_failure {
                    return Err(error.context(context));
                }
                warn!("{context}: {error:#}; starting without it");
                complete = false;
            }
        }
        let list = Arc::downgrade(self);
        let refresh = self.refresh;
        tokio::spawn(async move {
            loop {
                let pause = match refresh {
                    Some(refresh) if complete => refresh,
                    Some(refresh) => refresh.min(RETRY),
                    None if complete => return,
                    None => RETRY,
                };
                tokio::time::sleep(pause).await;
                let Some(list) = list.upgrade() else { return };
                complete = true;
                for index in 0..list.sources.len() {
                    if let Err(error) = list.load(index).await {
                        warn!(group = %list.id, "keeping the previous list {}: {error:#}", index + 1);
                        complete = false;
                    }
                }
            }
        });
        Ok(())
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
        let (rules, invalid) = Rules::parse(source.format, text.lines());
        if rules.is_empty() && !matches!(source.location, Location::Inline(_)) {
            // More likely an error page or a broken upload than intended.
            bail!("no rules found, {invalid} invalid lines");
        }
        info!(group = %self.id, list = index + 1, rules = rules.len(), invalid, "list loaded");
        self.rules.write().unwrap()[index] = Arc::new(rules);
        Ok(())
    }

    fn find(&self, query: &Message) -> Option<Match> {
        let query = query.queries.first()?;
        let rules = self.rules.read().unwrap();
        rules.iter().find_map(|rules| rules.find(query))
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

#[async_trait]
impl Resolver for Blocklist {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let Some(found) = self.find(query) else {
            self.allowed.inc();
            return self.next.resolve(query, client).await;
        };
        self.denied.inc();
        let record = |data| Record::from_rdata(query.queries[0].name().clone(), SPOOFED_TTL, data);
        let answers: Vec<Record> = match found {
            Match::Pointers(names) => names
                .into_iter()
                .map(|name| record(RData::PTR(PTR(name))))
                .collect(),
            _ if self.on_match.is_some() => Vec::new(),
            Match::Addresses(addresses) => addresses
                .into_iter()
                .filter_map(|address| match (query.queries[0].query_type(), address) {
                    (RecordType::A, std::net::IpAddr::V4(ip)) => Some(record(RData::A(A(ip)))),
                    (RecordType::AAAA, std::net::IpAddr::V6(ip)) => {
                        Some(record(RData::AAAA(AAAA(ip))))
                    }
                    _ => None,
                })
                .collect(),
            Match::Blocked => Vec::new(),
        };
        if !answers.is_empty() {
            let mut message = policy_reply(query, ResponseCode::NoError);
            message.answers = answers;
            return Ok(Answer::Policy(message));
        }
        match &self.on_match {
            Some(resolver) => resolver.resolve(query, client).await,
            None => Ok(Answer::Policy(policy_reply(query, ResponseCode::NXDomain))),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::testing::{Fake, a, client, code, query};

    fn inline(format: Format, lines: &[&str]) -> Source {
        Source {
            location: Location::Inline(lines.iter().map(|l| l.to_string()).collect()),
            format,
            allow_failure: false,
        }
    }

    #[tokio::test]
    async fn blocks_spoofs_and_routes() {
        let (next, special) = (Fake::new("next"), Fake::new("special"));
        let metrics = Metrics::default();
        let sources = || {
            vec![
                inline(Format::Domain, &[".blocked.example"]),
                inline(Format::Hosts, &["192.0.2.7 host.example"]),
            ]
        };
        let client = client("192.0.2.1", "");
        let list = Blocklist::new("b", next.clone(), None, sources(), None, &metrics);
        let list = Arc::new(list);
        list.start().await.unwrap();
        for (question, expected, records) in [
            (a("x.blocked.example."), ResponseCode::NXDomain, 0),
            (a("host.example."), ResponseCode::NoError, 1),
            (
                query("host.example.", RecordType::AAAA),
                ResponseCode::NXDomain,
                0,
            ),
            (
                query("7.2.0.192.in-addr.arpa.", RecordType::PTR),
                ResponseCode::NoError,
                1,
            ),
        ] {
            let answer = list.resolve(&question, &client).await.unwrap();
            assert!(matches!(answer, Answer::Policy(_)));
            let message = answer.into_message().unwrap();
            assert_eq!(message.metadata.response_code, expected);
            assert_eq!(message.answers.len(), records);
        }
        assert!(next.take().is_empty());
        code(&*list, &a("other.example."), &client).await;
        assert_eq!(next.take().len(), 1);
        assert_eq!(metrics.counter("router.b.deny").get(), 4);
        assert_eq!(metrics.counter("router.b.allow").get(), 1);

        let on_match = Some(special.clone() as Arc<dyn Resolver>);
        let list = Blocklist::new("c", next.clone(), on_match, sources(), None, &metrics);
        let list = Arc::new(list);
        list.start().await.unwrap();
        code(&*list, &a("x.blocked.example."), &client).await;
        code(&*list, &a("host.example."), &client).await;
        assert_eq!((next.take().len(), special.take().len()), (0, 2));
    }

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

    #[tokio::test]
    async fn refreshes_and_survives_failures() {
        let url = web(&[Some("one.example"), None, Some(""), Some("two.example")]).await;
        let sources = vec![Source {
            location: Location::Http(url),
            format: Format::Domain,
            allow_failure: false,
        }];
        let next = Fake::new("next");
        let metrics = Metrics::default();
        let refresh = Some(Duration::from_millis(50));
        let list = Arc::new(Blocklist::new("b", next, None, sources, refresh, &metrics));
        list.start().await.unwrap();
        assert!(list.find(&a("one.example.")).is_some());
        // Neither the error nor the empty list may remove the first one.
        let started = std::time::Instant::now();
        while list.find(&a("two.example.")).is_none() {
            assert!(list.find(&a("one.example.")).is_some());
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(list.find(&a("one.example.")).is_none());
    }

    #[tokio::test]
    async fn needed_list_must_load() {
        let url = web(&[None]).await;
        for allow_failure in [false, true] {
            let sources = vec![Source {
                location: Location::Http(url.clone()),
                format: Format::Domain,
                allow_failure,
            }];
            let metrics = Metrics::default();
            let list = Blocklist::new("b", Fake::new("next"), None, sources, None, &metrics);
            assert_eq!(Arc::new(list).start().await.is_ok(), allow_failure);
        }
    }
}
