use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver};
use tokio::time::Instant;
use tracing::{info, warn};

/// Uses the first resolver. If it fails, the next one takes over for all
/// queries, until there was no failure for `reset_after`.
pub struct FailBack {
    id: String,
    resolvers: Vec<Arc<dyn Resolver>>,
    /// If zero, every query starts with the first resolver.
    reset_after: Duration,
    /// Treat a SERVFAIL response as a failure.
    servfail_error: bool,
    state: Mutex<State>,
    routes: CounterMap,
    failures: CounterMap,
    failovers: Counter,
    available: Counter,
}

struct State {
    active: usize,
    last_failure: Instant,
}

impl FailBack {
    pub fn new(
        id: impl Into<String>,
        resolvers: Vec<Arc<dyn Resolver>>,
        reset_after: Duration,
        servfail_error: bool,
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
            state: Mutex::new(State {
                active: 0,
                last_failure: Instant::now(),
            }),
            id,
            resolvers,
            reset_after,
            servfail_error,
        }
    }

    fn active(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        if state.active != 0 && state.last_failure.elapsed() >= self.reset_after {
            info!(group = %self.id, resolver = self.resolvers[0].id(), "failing back");
            self.activate(&mut state, 0);
        }
        state.active
    }

    fn failed(&self, index: usize) {
        self.failures.inc(self.resolvers[index].id());
        if self.reset_after.is_zero() {
            return;
        }
        let mut state = self.state.lock().unwrap();
        // Otherwise a concurrent query has already moved on.
        if state.active == index {
            state.last_failure = Instant::now();
            let next = (index + 1) % self.resolvers.len();
            warn!(group = %self.id, from = self.resolvers[index].id(), to = self.resolvers[next].id(), "failing over");
            self.activate(&mut state, next);
            self.failovers.inc();
        }
    }

    fn activate(&self, state: &mut State, index: usize) {
        state.active = index;
        self.available.set((self.resolvers.len() - index) as i64);
    }

    fn is_failure(&self, result: &Result<Answer, ResolveError>) -> bool {
        match result {
            Err(_) => true,
            Ok(answer) => {
                self.servfail_error
                    && answer
                        .message()
                        .is_some_and(|m| m.metadata.response_code == ResponseCode::ServFail)
            }
        }
    }
}

#[async_trait]
impl Resolver for FailBack {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let first = self.active();
        let mut last = Err(ResolveError(format!("{}: no resolvers", self.id)));
        for offset in 0..self.resolvers.len() {
            let index = (first + offset) % self.resolvers.len();
            let resolver = &self.resolvers[index];
            self.routes.inc(resolver.id());
            last = resolver.resolve(query, client).await;
            if !self.is_failure(&last) {
                break;
            }
            self.failed(index);
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fake, a, client, code};

    struct Setup {
        fakes: Vec<Arc<Fake>>,
        group: FailBack,
        metrics: Metrics,
    }

    fn setup(reset_after: u64, servfail_error: bool) -> Setup {
        let metrics = Metrics::default();
        let fakes: Vec<_> = ["one", "two", "three"].map(Fake::new).into();
        let resolvers = fakes.iter().map(|f| f.clone() as Arc<dyn Resolver>);
        let group = FailBack::new(
            "g",
            resolvers.collect(),
            Duration::from_secs(reset_after),
            servfail_error,
            &metrics,
        );
        Setup {
            fakes,
            group,
            metrics,
        }
    }

    impl Setup {
        async fn ask(&self) -> Result<ResponseCode, ResolveError> {
            let answer = self.group.resolve(&a("a."), &client("192.0.2.1", "")).await;
            answer.map(|a| a.message().unwrap().metadata.response_code)
        }

        /// How many queries each resolver got since the last call.
        fn seen(&self) -> Vec<usize> {
            self.fakes.iter().map(|f| f.take().len()).collect()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fails_over_and_back() {
        let s = setup(60, false);
        let available = s.metrics.counter("router.g.available");
        s.fakes[0].fail();
        s.ask().await.unwrap();
        s.ask().await.unwrap();
        assert_eq!(s.seen(), [1, 2, 0]);
        assert_eq!(available.get(), 2);

        // Still down: tried once more after the pause.
        tokio::time::advance(Duration::from_secs(60)).await;
        s.ask().await.unwrap();
        s.ask().await.unwrap();
        assert_eq!(s.seen(), [1, 2, 0]);

        s.fakes[0].code(ResponseCode::NoError);
        tokio::time::advance(Duration::from_secs(60)).await;
        s.ask().await.unwrap();
        assert_eq!(s.seen(), [1, 0, 0]);
        assert_eq!(available.get(), 3);
        assert_eq!(s.metrics.counter("router.g.failover").get(), 2);
        assert_eq!(s.metrics.map("router.g.failure").get("one"), 2);
    }

    #[tokio::test]
    async fn tries_each_resolver_once() {
        let s = setup(60, false);
        s.fakes.iter().for_each(|f| f.fail());
        assert!(s.ask().await.is_err());
        assert_eq!(s.seen(), [1, 1, 1]);
    }

    #[tokio::test]
    async fn servfail_counts_as_failure_only_if_configured() {
        for (configured, expected, seen) in [
            (false, ResponseCode::ServFail, [1, 0, 0]),
            (true, ResponseCode::NoError, [1, 1, 0]),
        ] {
            let s = setup(60, configured);
            s.fakes[0].code(ResponseCode::ServFail);
            let client = client("192.0.2.1", "");
            assert_eq!(code(&s.group, &a("a."), &client).await, expected);
            assert_eq!(s.seen(), seen);
        }
    }

    #[tokio::test]
    async fn zero_reset_starts_over_for_each_query() {
        let s = setup(0, false);
        s.fakes[0].fail();
        s.ask().await.unwrap();
        s.ask().await.unwrap();
        assert_eq!(s.seen(), [2, 2, 0]);
    }
}
