use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, records};
use tokio::time::Instant;

use crate::key::Key;

/// Answers that expire sooner aren't worth it.
const MIN_TTL: u32 = 2;

#[derive(Debug)]
pub struct PrefetchOptions {
    /// Forget a query that wasn't asked for this long.
    pub window: Duration,
    /// How often a query must be asked to be popular.
    pub threshold: u64,
    /// For how many different queries to count, or `None` for no limit.
    pub counted: Option<u64>,
    /// The highest number of popular queries, or `None` for no limit.
    pub max_items: Option<usize>,
}

/// Repeats popular queries as soon as their answers expire, so that a cache
/// behind this always has them.
pub struct Prefetch {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    id: String,
    next: Arc<dyn Resolver>,
    options: PrefetchOptions,
    counters: moka::sync::Cache<Key, Arc<Mutex<Counter>>>,
    /// Queries that are being repeated.
    pub(crate) popular: Mutex<HashSet<Key>>,
}

struct Counter {
    queries: u64,
    last: Instant,
}

impl Prefetch {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, options: PrefetchOptions) -> Self {
        let mut counters = moka::sync::Cache::builder().time_to_idle(options.window);
        if let Some(limit) = options.counted {
            counters = counters.max_capacity(limit);
        }
        Self {
            inner: Arc::new(Inner {
                id: id.into(),
                next,
                counters: counters.build(),
                popular: Mutex::default(),
                options,
            }),
        }
    }
}

/// When to ask again to replace this answer, if it is worth it.
fn expiry(answer: &Answer) -> Option<Duration> {
    let Answer::Upstream(answer) = answer else {
        return None;
    };
    let message = answer.message();
    if message.metadata.response_code != ResponseCode::NoError || message.metadata.truncation {
        return None;
    }
    let ttl = records(message).map(|record| record.ttl).min()?;
    (ttl >= MIN_TTL).then(|| Duration::from_secs(ttl.into()))
}

/// Stops counting a query as popular when it isn't repeated anymore.
struct Repeated {
    inner: Arc<Inner>,
    key: Key,
}

impl Drop for Repeated {
    fn drop(&mut self) {
        self.inner.popular.lock().unwrap().remove(&self.key);
    }
}

impl Inner {
    /// Repeats a query until nobody else has asked it for some time.
    fn repeat(
        self: &Arc<Self>,
        key: Key,
        query: &Message,
        counter: Arc<Mutex<Counter>>,
        mut pause: Duration,
    ) {
        {
            let mut popular = self.popular.lock().unwrap();
            let is_full = self.options.max_items.is_some_and(|m| popular.len() >= m);
            if popular.contains(&key) || is_full {
                return;
            }
            popular.insert(key.clone());
        }
        let repeated = Repeated {
            inner: self.clone(),
            key,
        };
        let query = query.clone();
        let client = ClientInfo {
            source_ip: Ipv4Addr::UNSPECIFIED.into(),
            tenant: None,
            listener: "prefetch".into(),
            server_name: None,
            http_path: None,
            trace: Default::default(),
        };
        tokio::spawn(async move {
            let inner = &repeated.inner;
            loop {
                tokio::time::sleep(pause).await;
                if counter.lock().unwrap().last.elapsed() > inner.options.window {
                    return;
                }
                let answer = inner.next.resolve(&query, &client).await;
                match answer.ok().as_ref().and_then(expiry) {
                    Some(next) => pause = next,
                    // The next client that asks can start it again.
                    None => return,
                }
            }
        });
    }
}

#[async_trait]
impl Resolver for Prefetch {
    fn id(&self) -> &str {
        &self.inner.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let inner = &self.inner;
        let answer = inner.next.resolve(query, client).await?;
        let (Some(expiry), Some(key)) = (expiry(&answer), Key::new(query)) else {
            return Ok(answer);
        };
        let now = Instant::now();
        let counter = inner.counters.get_with_by_ref(&key, || {
            Arc::new(Mutex::new(Counter {
                queries: 0,
                last: now,
            }))
        });
        let queries = {
            let mut counter = counter.lock().unwrap();
            if now.saturating_duration_since(counter.last) > inner.options.window {
                counter.queries = 0;
            }
            counter.last = now;
            counter.queries += 1;
            counter.queries
        };
        if queries >= inner.options.threshold {
            inner.repeat(key, query, counter, expiry);
        }
        Ok(answer)
    }
}
