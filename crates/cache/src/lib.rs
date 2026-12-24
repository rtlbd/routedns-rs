//! Answers kept in memory until they expire.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, RecordType};
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, records, records_mut};
use tokio::time::Instant;

/// RFC 2308 doesn't allow keeping a SERVFAIL for longer.
const MAX_SERVFAIL_TTL: u32 = 300;

pub struct Options {
    /// Number of answers to keep, or `None` for no limit.
    pub capacity: Option<u64>,
    /// How long to keep answers without records, in seconds.
    pub negative_ttl: u32,
    /// The longest time to keep answers with these response codes.
    pub rcode_max_ttl: HashMap<ResponseCode, u32>,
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

pub struct Cache {
    id: String,
    next: Arc<dyn Resolver>,
    entries: moka::sync::Cache<Key, Arc<Entry>>,
    negative_ttl: u32,
    rcode_max_ttl: HashMap<ResponseCode, u32>,
    hits: Counter,
    misses: Counter,
    size: Counter,
}

impl Cache {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        options: Options,
        metrics: &Metrics,
    ) -> Self {
        let id = id.into();
        let mut entries = moka::sync::Cache::builder().expire_after(Expiry);
        if let Some(capacity) = options.capacity {
            entries = entries.max_capacity(capacity);
        }
        Self {
            hits: metrics.counter(&format!("cache.{id}.hit")),
            misses: metrics.counter(&format!("cache.{id}.miss")),
            size: metrics.counter(&format!("cache.{id}.entries")),
            entries: entries.build(),
            negative_ttl: options.negative_ttl,
            rcode_max_ttl: options.rcode_max_ttl,
            id,
            next,
        }
    }

    /// A stored answer to this query, with TTLs reduced by its age.
    fn lookup(&self, key: &Key, query: &Message) -> Option<Message> {
        let entry = self.entries.get(key)?;
        let age = entry.stored.elapsed();
        if age >= entry.lifetime {
            return None;
        }
        let mut message = Message::from_vec(&entry.wire).ok()?;
        let age = u32::try_from(age.as_secs()).ok()?;
        for record in records_mut(&mut message) {
            record.ttl = record.ttl.checked_sub(age).filter(|ttl| *ttl > 0)?;
        }
        message.metadata.id = query.metadata.id;
        message.metadata.recursion_desired = query.metadata.recursion_desired;
        // With the case of this query, not the one that was cached.
        message.queries.clone_from(&query.queries);
        Some(message)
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
    /// rate limiters and blocklists can't get here.
    fn store(&self, key: Key, answer: &UpstreamAnswer) {
        let message = answer.message();
        let lifetime = self.lifetime(message);
        if message.metadata.truncation || lifetime == 0 {
            return;
        }
        let Ok(wire) = message.to_vec() else { return };
        let entry = Entry {
            wire: wire.into(),
            stored: Instant::now(),
            lifetime: Duration::from_secs(lifetime.into()),
        };
        self.entries.insert(key, Arc::new(entry));
        self.size.set(self.entries.entry_count() as i64);
    }
}

#[async_trait]
impl Resolver for Cache {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let Some(key) = Key::new(query) else {
            return self.next.resolve(query, client).await;
        };
        if let Some(message) = self.lookup(&key, query) {
            self.hits.inc();
            return Ok(Answer::Upstream(UpstreamAnswer::new(message)));
        }
        self.misses.inc();
        let answer = self.next.resolve(query, client).await?;
        if let Answer::Upstream(answer) = &answer {
            self.store(key, answer);
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests;
