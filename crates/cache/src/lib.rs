//! Answers kept in memory or in a Valkey server until they expire.
//!
//! Equal queries that arrive while the first one waits for its answer share
//! that answer.

mod valkey;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, RecordType};
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, records, records_mut};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use valkey::Valkey;
pub use valkey::ValkeyOptions;

/// RFC 2308 doesn't allow keeping a SERVFAIL for longer.
const MAX_SERVFAIL_TTL: u32 = 300;
const SIZE_INTERVAL: Duration = Duration::from_secs(60);

pub struct Options {
    pub backend: Backend,
    /// How long to keep answers without records, in seconds.
    pub negative_ttl: u32,
    /// The longest time to keep answers with these response codes.
    pub rcode_max_ttl: HashMap<ResponseCode, u32>,
    /// Get a new answer when one is used that expires in less than this number
    /// of seconds. Zero turns it off.
    pub prefetch_trigger: u32,
    /// Only do so for answers that could be kept for longer than this.
    pub prefetch_eligible: u32,
}

/// Everything in a query that can change its answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    /// In lower case, since the case doesn't matter and clients vary it.
    name: Box<str>,
    record_type: RecordType,
    class: DNSClass,
    dnssec_ok: bool,
    checking_disabled: bool,
    client_subnet: Option<(std::net::IpAddr, u8)>,
}

impl Key {
    /// `None` if the answer to this query can't be cached.
    fn new(query: &Message) -> Option<Self> {
        let [question] = query.queries.as_slice() else {
            return None;
        };
        let edns = query.edns.as_ref();
        let client_subnet = match edns.and_then(|e| e.option(EdnsCode::Subnet)) {
            Some(EdnsOption::Subnet(s)) => Some((s.addr(), s.source_prefix())),
            _ => None,
        };
        Some(Self {
            name: question.name().to_ascii().to_ascii_lowercase().into(),
            record_type: question.query_type(),
            class: question.query_class(),
            dnssec_ok: edns.is_some_and(|e| e.flags().dnssec_ok),
            checking_disabled: query.metadata.checking_disabled,
            client_subnet,
        })
    }
}

struct Entry {
    /// The answer as sent by the server. It takes far less memory than a
    /// parsed one.
    wire: Box<[u8]>,
    stored: Instant,
    lifetime: Duration,
    /// Whether to get a new answer shortly before this one expires.
    prefetchable: bool,
}

impl Entry {
    fn remaining(&self) -> Duration {
        self.lifetime.saturating_sub(self.stored.elapsed())
    }

    /// The answer to this query, with TTLs reduced by its age, unless it has
    /// expired.
    fn answer(&self, query: &Message) -> Option<Message> {
        let age = self.stored.elapsed();
        if age >= self.lifetime {
            return None;
        }
        let mut message = Message::from_vec(&self.wire).ok()?;
        let age = u32::try_from(age.as_secs()).ok()?;
        for record in records_mut(&mut message) {
            record.ttl = record.ttl.checked_sub(age).filter(|ttl| *ttl > 0)?;
        }
        adapt(&mut message, query);
        Some(message)
    }
}

/// Turns the answer to an equal query into one to this query.
fn adapt(message: &mut Message, query: &Message) {
    message.metadata.id = query.metadata.id;
    message.metadata.recursion_desired = query.metadata.recursion_desired;
    // With the case of this query, not that of the other one.
    message.queries.clone_from(&query.queries);
}

struct Expiry;

impl moka::Expiry<Key, Arc<Entry>> for Expiry {
    fn expire_after_create(
        &self,
        _: &Key,
        entry: &Arc<Entry>,
        _: std::time::Instant,
    ) -> Option<Duration> {
        Some(entry.lifetime)
    }

    fn expire_after_update(
        &self,
        _: &Key,
        entry: &Arc<Entry>,
        _: std::time::Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        Some(entry.lifetime)
    }
}

/// Where answers are kept.
pub enum Backend {
    /// With room for this number of answers, or `None` for no limit.
    Memory(Option<u64>),
    Valkey(ValkeyOptions),
}

enum Store {
    Memory(moka::sync::Cache<Key, Arc<Entry>>),
    Valkey(Arc<Valkey>),
}

/// What everyone who waits for the same query gets. `None` if the answer was
/// meant for one client only.
type Shared = Option<Result<Arc<UpstreamAnswer>, String>>;

pub struct Cache {
    inner: Arc<Inner>,
}

struct Inner {
    id: String,
    next: Arc<dyn Resolver>,
    store: Store,
    /// Queries that wait for an answer from `next`.
    in_flight: Mutex<HashMap<Key, Arc<watch::Sender<Option<Shared>>>>>,
    negative_ttl: u32,
    rcode_max_ttl: HashMap<ResponseCode, u32>,
    prefetch_trigger: Duration,
    prefetch_eligible: u32,
    size_updated: Mutex<Option<Instant>>,
    hits: Counter,
    misses: Counter,
    prefetches: Counter,
    size: Counter,
    skipped_writes: Counter,
}

impl Cache {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        options: Options,
        metrics: &Metrics,
    ) -> anyhow::Result<Self> {
        let id = id.into();
        let store = match options.backend {
            Backend::Memory(capacity) => {
                let mut entries = moka::sync::Cache::builder().expire_after(Expiry);
                if let Some(capacity) = capacity {
                    entries = entries.max_capacity(capacity);
                }
                Store::Memory(entries.build())
            }
            Backend::Valkey(options) => Store::Valkey(Arc::new(Valkey::new(options)?)),
        };
        let inner = Inner {
            hits: metrics.counter(&format!("cache.{id}.hit")),
            misses: metrics.counter(&format!("cache.{id}.miss")),
            prefetches: metrics.counter(&format!("cache.{id}.prefetch")),
            size: metrics.counter(&format!("cache.{id}.entries")),
            skipped_writes: metrics.counter("cache.redis.async-skipped"),
            store,
            in_flight: Mutex::default(),
            negative_ttl: options.negative_ttl,
            rcode_max_ttl: options.rcode_max_ttl,
            prefetch_trigger: Duration::from_secs(options.prefetch_trigger.into()),
            prefetch_eligible: options.prefetch_eligible,
            size_updated: Mutex::default(),
            id,
            next,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

/// Lets others ask again when a query is finished, also if it panicked.
struct InFlight {
    inner: Arc<Inner>,
    key: Key,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.inner.in_flight.lock().unwrap().remove(&self.key);
    }
}

enum Fetch {
    Started(JoinHandle<Result<Answer, ResolveError>>),
    Joined(watch::Receiver<Option<Shared>>),
}

impl Inner {
    async fn lookup(&self, key: &Key) -> Option<Arc<Entry>> {
        match &self.store {
            Store::Memory(entries) => entries.get(key),
            Store::Valkey(valkey) => valkey.get(key).await.map(Arc::new),
        }
    }

    /// How long this answer may be kept, in seconds.
    fn lifetime(&self, message: &Message) -> u32 {
        let code = message.metadata.response_code;
        let lifetime = match code {
            ResponseCode::NoError
            | ResponseCode::NXDomain
            | ResponseCode::Refused
            | ResponseCode::NotImp
            | ResponseCode::FormErr => records(message)
                .map(|record| record.ttl)
                .min()
                .unwrap_or(self.negative_ttl),
            ResponseCode::ServFail => self.negative_ttl.min(MAX_SERVFAIL_TTL),
            _ => 0,
        };
        let limit = self.rcode_max_ttl.get(&code);
        limit.map_or(lifetime, |limit| lifetime.min(*limit))
    }

    /// Takes the type that only upstream clients create, so that answers of
    /// rate limiters and blocklists can't get here. `replaces` is an answer
    /// that is still good, and only gives way to a better one.
    async fn store(&self, key: &Key, answer: &UpstreamAnswer, replaces: Option<&Entry>) {
        let message = answer.message();
        let seconds = self.lifetime(message);
        if message.metadata.truncation || seconds == 0 {
            return;
        }
        let lifetime = Duration::from_secs(seconds.into());
        let useful = matches!(
            message.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        );
        if replaces.is_some_and(|old| !useful || lifetime <= old.remaining()) {
            return;
        }
        let Ok(wire) = message.to_vec() else { return };
        let entry = Entry {
            wire: wire.into(),
            stored: Instant::now(),
            lifetime,
            prefetchable: useful && seconds > self.prefetch_eligible,
        };
        match &self.store {
            Store::Memory(entries) => {
                entries.insert(key.clone(), Arc::new(entry));
                self.size.set(entries.entry_count() as i64);
            }
            Store::Valkey(valkey) => {
                if valkey.sync_set {
                    valkey.set(key, &entry).await;
                } else if let Ok(permit) = valkey.background_writes.clone().try_acquire_owned() {
                    let (valkey, key) = (valkey.clone(), key.clone());
                    tokio::spawn(async move {
                        valkey.set(&key, &entry).await;
                        drop(permit);
                    });
                } else {
                    self.skipped_writes.inc();
                }
                self.update_size(valkey);
            }
        }
    }

    /// Asks the server for its size, but not too often.
    fn update_size(&self, valkey: &Arc<Valkey>) {
        let now = Instant::now();
        let mut updated = self.size_updated.lock().unwrap();
        if updated.is_some_and(|at| now - at < SIZE_INTERVAL) {
            return;
        }
        *updated = Some(now);
        let (valkey, size) = (valkey.clone(), self.size.clone());
        tokio::spawn(async move {
            if let Some(keys) = valkey.size().await {
                size.set(keys);
            }
        });
    }

    /// Passes the query on, unless an equal one is already waiting. This goes
    /// on when the client leaves, since others may wait for the same answer.
    fn fetch(
        self: &Arc<Self>,
        key: Key,
        query: &Message,
        client: &ClientInfo,
        replaces: Option<Arc<Entry>>,
    ) -> Fetch {
        let result = {
            let mut in_flight = self.in_flight.lock().unwrap();
            if let Some(result) = in_flight.get(&key) {
                return Fetch::Joined(result.subscribe());
            }
            let result = Arc::new(watch::Sender::new(None));
            in_flight.insert(key.clone(), result.clone());
            result
        };
        let in_flight = InFlight {
            inner: self.clone(),
            key,
        };
        let (query, client) = (query.clone(), client.clone());
        Fetch::Started(tokio::spawn(async move {
            let inner = &in_flight.inner;
            let answer = inner.next.resolve(&query, &client).await;
            if let Ok(Answer::Upstream(answer)) = &answer {
                inner
                    .store(&in_flight.key, answer, replaces.as_deref())
                    .await;
            }
            // Not before it is stored, so that later queries find it.
            drop(in_flight);
            if result.receiver_count() > 0 {
                result.send_replace(Some(match &answer {
                    Ok(Answer::Upstream(answer)) => Some(Ok(Arc::new(answer.clone()))),
                    Ok(Answer::Policy(_) | Answer::Drop) => None,
                    Err(error) => Some(Err(error.0.clone())),
                }));
            }
            answer
        }))
    }
}

#[async_trait]
impl Resolver for Cache {
    fn id(&self) -> &str {
        &self.inner.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let inner = &self.inner;
        let Some(key) = Key::new(query) else {
            return inner.next.resolve(query, client).await;
        };
        if let Some(entry) = inner.lookup(&key).await
            && let Some(message) = entry.answer(query)
        {
            inner.hits.inc();
            if entry.prefetchable
                && entry.remaining() < inner.prefetch_trigger
                && let Fetch::Started(_) = inner.fetch(key, query, client, Some(entry))
            {
                inner.prefetches.inc();
            }
            return Ok(Answer::Upstream(UpstreamAnswer::new(message)));
        }
        inner.misses.inc();
        let mut result = match inner.fetch(key, query, client, None) {
            Fetch::Started(task) => {
                let failed = |e| ResolveError(format!("{}: {e}", inner.id));
                return task.await.map_err(failed)?;
            }
            Fetch::Joined(result) => result,
        };
        let shared = match result.wait_for(Option::is_some).await {
            Ok(shared) => shared.clone().flatten(),
            Err(_) => None,
        };
        match shared {
            Some(Ok(answer)) => {
                let mut message = answer.message().clone();
                adapt(&mut message, query);
                Ok(Answer::Upstream(UpstreamAnswer::new(message)))
            }
            Some(Err(error)) => Err(ResolveError(error)),
            None => inner.next.resolve(query, client).await,
        }
    }
}

#[cfg(test)]
mod tests;
