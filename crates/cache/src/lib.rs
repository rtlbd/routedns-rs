//! Answers kept in memory or in a Valkey server until they expire.
//!
//! Equal queries that arrive while the first one waits for its answer share
//! that answer.

mod entry;
mod file;
mod flights;
mod key;
mod prefetch;
mod valkey;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RData, Record};
use rand::seq::SliceRandom;
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{
    Answer, ClientInfo, ResolveError, Resolver, Service, UpstreamAnswer, policy_reply, records,
};
use tokio::time::Instant;
use tracing::{info, warn};

use entry::Entry;
pub use file::CacheFile;
pub use flights::RequestDedup;
use flights::{Flight, Flights};
use key::Key;
pub use prefetch::{Prefetch, PrefetchOptions};
use valkey::Valkey;
pub use valkey::{ValkeyOptions, ValkeyServer};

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
    /// Vary the order of the addresses in answers.
    pub shuffle: Option<Shuffle>,
    /// Take names below one that doesn't exist as not existing either.
    pub harden_below_nxdomain: bool,
    /// A query for this name removes all answers.
    pub flush_query: Option<Name>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shuffle {
    Random,
    /// Another address comes first each time.
    RoundRobin,
}

enum ShuffleState {
    Random,
    /// How often each answer was used.
    RoundRobin(moka::sync::Cache<Key, Arc<AtomicUsize>>),
}

/// More are only possible by forgetting the turns of rarely used ones.
const MAX_TURNS: u64 = 100_000;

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
    Memory {
        /// The highest number of answers, or `None` for no limit.
        capacity: Option<u64>,
        /// Where to keep them while the server doesn't run.
        file: Option<CacheFile>,
    },
    Valkey(ValkeyOptions),
}

enum Store {
    Memory(moka::sync::Cache<Key, Arc<Entry>>),
    Valkey(Arc<Valkey>),
}

pub struct Cache {
    inner: Arc<Inner>,
}

struct Inner {
    id: String,
    next: Arc<dyn Resolver>,
    store: Store,
    /// Queries that wait for an answer from `next`.
    flights: Flights,
    negative_ttl: u32,
    rcode_max_ttl: HashMap<ResponseCode, u32>,
    prefetch_trigger: Duration,
    prefetch_eligible: u32,
    shuffle: Option<ShuffleState>,
    harden_below_nxdomain: bool,
    flush_query: Option<Name>,
    file: Option<CacheFile>,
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
        let mut file = None;
        let store = match options.backend {
            Backend::Memory {
                capacity,
                file: cache_file,
            } => {
                file = cache_file;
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
            flights: Flights::default(),
            negative_ttl: options.negative_ttl,
            rcode_max_ttl: options.rcode_max_ttl,
            prefetch_trigger: Duration::from_secs(options.prefetch_trigger.into()),
            prefetch_eligible: options.prefetch_eligible,
            shuffle: options.shuffle.map(|shuffle| match shuffle {
                Shuffle::Random => ShuffleState::Random,
                Shuffle::RoundRobin => ShuffleState::RoundRobin(moka::sync::Cache::new(MAX_TURNS)),
            }),
            harden_below_nxdomain: options.harden_below_nxdomain,
            flush_query: options.flush_query,
            file,
            size_updated: Mutex::default(),
            id,
            next,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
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

    /// Passes the query on, unless an equal one is already waiting.
    fn fetch(
        self: &Arc<Self>,
        key: Key,
        query: &Message,
        client: &ClientInfo,
        replaces: Option<Arc<Entry>>,
    ) -> Flight {
        self.flights.join(key.clone(), || {
            let (inner, query, client) = (self.clone(), query.clone(), client.clone());
            async move {
                let answer = inner.next.resolve(&query, &client).await;
                if let Ok(Answer::Upstream(answer)) = &answer {
                    inner.store(&key, answer, replaces.as_deref()).await;
                }
                answer
            }
        })
    }

    async fn flush(&self) {
        match &self.store {
            Store::Memory(entries) => entries.invalidate_all(),
            Store::Valkey(valkey) => valkey.flush().await,
        }
    }

    /// The answer that a name above this one doesn't exist, so that this one
    /// can't exist either (RFC 8020).
    async fn nothing_above(&self, key: &Key, query: &Message) -> Option<Message> {
        let mut key = key.parent()?;
        loop {
            if let Some(entry) = self.lookup(&key).await
                && let Some(message) = entry.answer(query)
            {
                // With an alias, it is the target that doesn't exist.
                let nothing = message.metadata.response_code == ResponseCode::NXDomain
                    && message.answers.is_empty();
                return nothing.then_some(message);
            }
            key = key.parent()?;
        }
    }

    /// Changes the order of the addresses in an answer, but not of anything
    /// else.
    fn shuffle(&self, key: &Key, message: &mut Message) {
        let Some(shuffle) = &self.shuffle else { return };
        let is_address = |r: &&mut Record| matches!(r.data, RData::A(_) | RData::AAAA(_));
        let mut slots: Vec<_> = message.answers.iter_mut().filter(is_address).collect();
        if slots.len() < 2 {
            return;
        }
        let mut records: Vec<_> = slots.iter().map(|record| (**record).clone()).collect();
        match shuffle {
            ShuffleState::Random => records.shuffle(&mut rand::rng()),
            ShuffleState::RoundRobin(turns) => {
                let turn = turns.get_with_by_ref(key, Arc::default);
                // The answer that wasn't cached yet was the first turn.
                let turn = 1 + turn.fetch_add(1, Ordering::Relaxed);
                records.rotate_right(turn % slots.len());
            }
        }
        for (slot, record) in slots.iter_mut().zip(records) {
            **slot = record;
        }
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
        if inner.flush_query.as_ref() == Some(query.queries[0].name()) {
            info!(cache = inner.id, "removing all answers");
            inner.flush().await;
            return Ok(Answer::Policy(policy_reply(query, ResponseCode::NoError)));
        }
        if let Some(entry) = inner.lookup(&key).await
            && let Some(mut message) = entry.answer(query)
        {
            inner.hits.inc();
            client.trace.cached(true);
            inner.shuffle(&key, &mut message);
            if entry.prefetchable
                && entry.remaining() < inner.prefetch_trigger
                && let Flight::Started(_) =
                    inner.fetch(key, query, &client.for_query(), Some(entry))
            {
                inner.prefetches.inc();
            }
            return Ok(Answer::Upstream(UpstreamAnswer::new(message)));
        }
        if inner.harden_below_nxdomain
            && let Some(message) = inner.nothing_above(&key, query).await
        {
            inner.hits.inc();
            client.trace.cached(true);
            return Ok(Answer::Upstream(UpstreamAnswer::new(message)));
        }
        inner.misses.inc();
        client.trace.cached(false);
        let flight = inner.fetch(key, query, client, None);
        match flight.answer(&inner.id, query).await {
            Some(result) => result,
            None => inner.next.resolve(query, client).await,
        }
    }
}

#[async_trait]
impl Service for Cache {
    /// Reads the answers that were saved, if there is a file for them.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(file) = self.inner.file.clone() else {
            return Ok(());
        };
        let path = file.path.display().to_string();
        match file.load().await {
            Ok(entries) => {
                info!(file = path, answers = entries.len(), "cache loaded");
                if let Store::Memory(store) = &self.inner.store {
                    for (key, entry) in entries {
                        store.insert(key, Arc::new(entry));
                    }
                }
            }
            Err(error) => warn!(file = path, "starting with an empty cache: {error:#}"),
        }
        if let Some(interval) = file.save_interval {
            let cache = Arc::downgrade(&self);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(cache) = cache.upgrade() else { return };
                    cache.save().await;
                }
            });
        }
        Ok(())
    }

    async fn stop(&self) {
        self.save().await;
    }
}

impl Cache {
    async fn save(&self) {
        let (Some(file), Store::Memory(entries)) = (&self.inner.file, &self.inner.store) else {
            return;
        };
        if let Err(error) = file.save(entries.clone()).await {
            warn!(file = %file.path.display(), "can't save the cache: {error:#}");
        }
    }
}

#[cfg(test)]
mod tests;
