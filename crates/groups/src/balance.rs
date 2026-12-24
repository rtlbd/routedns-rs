//! Groups that choose between equal resolvers.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::warn;

use crate::Failures;

/// Uses one resolver after the other. A failed query isn't tried again.
pub struct RoundRobin {
    id: String,
    resolvers: Vec<Arc<dyn Resolver>>,
    next: AtomicUsize,
    routes: CounterMap,
    failures: CounterMap,
}

impl RoundRobin {
    pub fn new(
        id: impl Into<String>,
        resolvers: Vec<Arc<dyn Resolver>>,
        metrics: &Metrics,
    ) -> Self {
        assert!(!resolvers.is_empty());
        let id = id.into();
        let available: Counter = metrics.counter(&format!("router.{id}.available"));
        available.set(resolvers.len() as i64);
        Self {
            routes: metrics.map(&format!("router.{id}.route")),
            failures: metrics.map(&format!("router.{id}.failure")),
            id,
            resolvers,
            next: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl Resolver for RoundRobin {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.resolvers.len();
        let resolver = &self.resolvers[index];
        self.routes.inc(resolver.id());
        let result = resolver.resolve(query, client).await;
        if result.is_err() {
            self.failures.inc(resolver.id());
        }
        result
    }
}

/// Uses a random resolver. One that fails isn't used for a while, and the
/// query goes to another one.
pub struct Random {
    id: String,
    resolvers: Vec<Arc<dyn Resolver>>,
    reset_after: Duration,
    criteria: Failures,
    /// For each resolver, when to use it again after a failure.
    paused_until: Mutex<Vec<Option<Instant>>>,
    routes: CounterMap,
    failures: CounterMap,
    failovers: Counter,
    available: Counter,
}

impl Random {
    pub fn new(
        id: impl Into<String>,
        resolvers: Vec<Arc<dyn Resolver>>,
        reset_after: Duration,
        criteria: Failures,
        metrics: &Metrics,
    ) -> Self {
        assert!(!resolvers.is_empty());
        let id = id.into();
        let available = metrics.counter(&format!("router.{id}.available"));
        available.set(resolvers.len() as i64);
        Self {
            routes: metrics.map(&format!("router.{id}.route")),
            failures: metrics.map(&format!("router.{id}.failure")),
            failovers: metrics.counter(&format!("router.{id}.failover")),
            available,
            paused_until: Mutex::new(vec![None; resolvers.len()]),
            id,
            resolvers,
            reset_after,
            criteria,
        }
    }

    /// Picks one that this query hasn't tried. If all others are paused, a
    /// paused one is still better than no answer.
    fn pick(&self, tried: &[usize]) -> Option<usize> {
        let mut paused_until = self.paused_until.lock().unwrap();
        let now = Instant::now();
        for until in paused_until.iter_mut() {
            until.take_if(|until| *until <= now);
        }
        let active = paused_until.iter().filter(|until| until.is_none()).count();
        self.available.set(active as i64);
        let untried = (0..self.resolvers.len()).filter(|index| !tried.contains(index));
        let (active, paused): (Vec<_>, Vec<_>) =
            untried.partition(|index| paused_until[*index].is_none());
        let choice = if active.is_empty() { paused } else { active };
        if choice.is_empty() {
            return None;
        }
        Some(choice[rand::random_range(0..choice.len())])
    }

    fn failed(&self, index: usize) {
        let resolver = self.resolvers[index].id();
        self.failures.inc(resolver);
        let mut paused_until = self.paused_until.lock().unwrap();
        if paused_until[index].is_none() && !self.reset_after.is_zero() {
            warn!(group = %self.id, resolver, "not using this resolver for a while");
            self.failovers.inc();
        }
        paused_until[index] = Some(Instant::now() + self.reset_after);
        let active = paused_until.iter().filter(|until| until.is_none()).count();
        self.available.set(active as i64);
    }
}

#[async_trait]
impl Resolver for Random {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut last = Err(ResolveError(format!("{}: no resolvers", self.id)));
        let mut tried = Vec::new();
        while let Some(index) = self.pick(&tried) {
            tried.push(index);
            let resolver = &self.resolvers[index];
            self.routes.inc(resolver.id());
            last = resolver.resolve(query, client).await;
            if !self.criteria.is_failure(&last) {
                break;
            }
            self.failed(index);
        }
        last
    }
}

/// Asks all resolvers at once, and uses the first good answer.
pub struct Fastest {
    id: String,
    resolvers: Vec<Arc<dyn Resolver>>,
}

impl Fastest {
    pub fn new(id: impl Into<String>, resolvers: Vec<Arc<dyn Resolver>>) -> Self {
        assert!(!resolvers.is_empty());
        Self {
            id: id.into(),
            resolvers,
        }
    }
}

#[async_trait]
impl Resolver for Fastest {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        // Those that are still running at the end are cancelled.
        let mut running = JoinSet::new();
        let shared = Arc::new((query.clone(), client.clone()));
        for resolver in &self.resolvers {
            let (resolver, shared) = (resolver.clone(), shared.clone());
            running.spawn(async move { resolver.resolve(&shared.0, &shared.1).await });
        }
        let mut last = Err(ResolveError(format!("{}: no resolvers", self.id)));
        while let Some(result) = running.join_next().await {
            last = result.unwrap_or_else(|e| Err(ResolveError(format!("{}: {e}", self.id))));
            let servfail = |m: &Message| m.metadata.response_code == ResponseCode::ServFail;
            if let Ok(answer) = &last
                && !answer.message().is_some_and(servfail)
            {
                break;
            }
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fake, a, client, code};

    fn fakes() -> (Vec<Arc<Fake>>, Vec<Arc<dyn Resolver>>) {
        let fakes: Vec<_> = ["one", "two", "three"].map(Fake::new).into();
        let resolvers = fakes.iter().map(|f| f.clone() as Arc<dyn Resolver>);
        let resolvers = resolvers.collect();
        (fakes, resolvers)
    }

    fn seen(fakes: &[Arc<Fake>]) -> Vec<usize> {
        fakes.iter().map(|f| f.take().len()).collect()
    }

    #[tokio::test]
    async fn round_robin_takes_turns() {
        let (fakes, resolvers) = fakes();
        let metrics = Metrics::default();
        let group = RoundRobin::new("g", resolvers, &metrics);
        fakes[1].fail();
        let client = client("192.0.2.1", "");
        let mut errors = 0;
        for _ in 0..6 {
            errors += usize::from(group.resolve(&a("a."), &client).await.is_err());
        }
        assert_eq!((seen(&fakes), errors), (vec![2, 2, 2], 2));
        assert_eq!(metrics.map("router.g.failure").get("two"), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn random_avoids_failed_resolvers() {
        let (fakes, resolvers) = fakes();
        let metrics = Metrics::default();
        let pause = Duration::from_secs(60);
        let group = Random::new("g", resolvers, pause, Failures::default(), &metrics);
        let available = metrics.counter("router.g.available");
        let client = client("192.0.2.1", "");
        let ask = async || group.resolve(&a("a."), &client).await;
        fakes[0].fail();
        for _ in 0..200 {
            ask().await.unwrap();
        }
        let counts = seen(&fakes);
        assert_eq!(counts[0], 1);
        assert!(counts[1] > 50 && counts[2] > 50, "{counts:?}");
        assert_eq!(available.get(), 2);

        // With all of them paused, each is still tried once.
        fakes.iter().for_each(|f| f.fail());
        assert!(ask().await.is_err());
        assert!(ask().await.is_err());
        assert_eq!(seen(&fakes), [2, 2, 2]);
        assert_eq!(available.get(), 0);
        fakes[2].code(ResponseCode::NoError);
        ask().await.unwrap();

        tokio::time::advance(pause).await;
        ask().await.ok();
        assert!(available.get() >= 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fastest_good_answer_wins() {
        let (fakes, resolvers) = fakes();
        let group = Fastest::new("g", resolvers);
        let client = client("192.0.2.1", "");
        fakes[0].fail();
        fakes[1].code(ResponseCode::ServFail);
        fakes[2].code(ResponseCode::NXDomain);
        fakes[2].delay(Duration::from_secs(1));
        assert_eq!(
            code(&group, &a("a."), &client).await,
            ResponseCode::NXDomain
        );
        assert_eq!(seen(&fakes), [1, 1, 1]);
        fakes[0].code(ResponseCode::NoError);
        let started = Instant::now();
        assert_eq!(code(&group, &a("a."), &client).await, ResponseCode::NoError);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }
}
