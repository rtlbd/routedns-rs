use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use ipnet::IpNet;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, TenantId, reply};

#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub requests: u32,
    /// Length of the period in seconds. Periods start at multiples of it.
    pub window: u64,
}

/// Counts requests per key in the current period.
struct Windows<K> {
    limit: Limit,
    state: Mutex<(u64, HashMap<K, u32>)>,
}

impl<K: Eq + Hash> Windows<K> {
    fn new(limit: Limit) -> Self {
        assert!(limit.window > 0);
        Self {
            limit,
            state: Mutex::default(),
        }
    }

    fn allow(&self, key: K) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        self.allow_at(key, now.unwrap_or_default().as_secs())
    }

    fn allow_at(&self, key: K, now: u64) -> bool {
        let window = now / self.limit.window;
        let mut state = self.state.lock().unwrap();
        if state.0 != window {
            // A new map, since clearing would keep the memory of a peak.
            *state = (window, HashMap::new());
        }
        let count = state.1.entry(key).or_default();
        *count = count.saturating_add(1);
        *count <= self.limit.requests
    }
}

/// Limits the queries of each client address or network.
pub struct IpRateLimiter {
    id: String,
    next: Arc<dyn Resolver>,
    /// Answers the queries over the limit. Without it they are dropped.
    over_limit: Option<Arc<dyn Resolver>>,
    prefix4: u8,
    prefix6: u8,
    windows: Windows<IpNet>,
    queries: Counter,
    exceeded: Counter,
    dropped: Counter,
}

impl IpRateLimiter {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        over_limit: Option<Arc<dyn Resolver>>,
        limit: Limit,
        (prefix4, prefix6): (u8, u8),
        metrics: &Metrics,
    ) -> Self {
        assert!(prefix4 <= 32 && prefix6 <= 128);
        let id = id.into();
        Self {
            queries: metrics.counter(&format!("router.{id}.query")),
            exceeded: metrics.counter(&format!("router.{id}.exceed")),
            dropped: metrics.counter(&format!("router.{id}.drop")),
            windows: Windows::new(limit),
            id,
            next,
            over_limit,
            prefix4,
            prefix6,
        }
    }
}

#[async_trait]
impl Resolver for IpRateLimiter {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        self.queries.inc();
        let prefix = match client.source_ip {
            IpAddr::V4(_) => self.prefix4,
            IpAddr::V6(_) => self.prefix6,
        };
        let network = IpNet::new_assert(client.source_ip, prefix).trunc();
        if self.windows.allow(network) {
            return self.next.resolve(query, client).await;
        }
        self.exceeded.inc();
        client.trace.limited();
        match &self.over_limit {
            Some(resolver) => resolver.resolve(query, client).await,
            None => {
                self.dropped.inc();
                Ok(Answer::Drop)
            }
        }
    }
}

/// Limits the queries of each tenant, however many clients they come from.
/// Queries without a tenant aren't limited.
pub struct TenantRateLimiter {
    id: String,
    next: Arc<dyn Resolver>,
    /// Answers the queries over the limit. Without it they are refused.
    over_limit: Option<Arc<dyn Resolver>>,
    windows: Windows<TenantId>,
    queries: Counter,
    exceeded: Counter,
    refused: Counter,
    tenant_answers: CounterMap,
    tenant_queries: CounterMap,
    tenant_exceeded: CounterMap,
    tenant_refused: CounterMap,
}

impl TenantRateLimiter {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        over_limit: Option<Arc<dyn Resolver>>,
        limit: Limit,
        metrics: &Metrics,
    ) -> Self {
        let id = id.into();
        Self {
            queries: metrics.counter(&format!("router.{id}.query")),
            exceeded: metrics.counter(&format!("router.{id}.exceed")),
            refused: metrics.counter(&format!("router.{id}.refuse")),
            tenant_answers: metrics.map("tenant.queries"),
            tenant_queries: metrics.map("tenant.rate-limit.query"),
            tenant_exceeded: metrics.map("tenant.rate-limit.exceed"),
            tenant_refused: metrics.map("tenant.rate-limit.refuse"),
            windows: Windows::new(limit),
            id,
            next,
            over_limit,
        }
    }
}

/// Only codes that can be a DNS label get their own metrics, so that garbage
/// doesn't.
fn has_metrics(tenant: &TenantId) -> bool {
    let code = tenant.as_str();
    (2..=63).contains(&code.len())
        && !code.starts_with('-')
        && !code.ends_with('-')
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[async_trait]
impl Resolver for TenantRateLimiter {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        self.queries.inc();
        let Some(tenant) = &client.tenant else {
            return self.next.resolve(query, client).await;
        };
        let count = |metric: &CounterMap| {
            if has_metrics(tenant) {
                metric.inc(tenant.as_str());
            }
        };
        count(&self.tenant_queries);
        if self.windows.allow(tenant.clone()) {
            let answer = self.next.resolve(query, client).await?;
            if !matches!(answer, Answer::Drop) {
                count(&self.tenant_answers);
            }
            return Ok(answer);
        }
        self.exceeded.inc();
        client.trace.limited();
        count(&self.tenant_exceeded);
        if let Some(resolver) = &self.over_limit {
            return resolver.resolve(query, client).await;
        }
        self.refused.inc();
        count(&self.tenant_refused);
        Ok(Answer::Policy(reply(query, ResponseCode::Refused)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fake, a, client, code};

    #[test]
    fn counts_per_key_and_window() {
        let windows = Windows::new(Limit {
            requests: 2,
            window: 60,
        });
        assert!(windows.allow_at("a", 60));
        assert!(windows.allow_at("a", 119));
        assert!(!windows.allow_at("a", 119));
        assert!(windows.allow_at("b", 119));
        assert!(windows.allow_at("a", 120));
    }

    // Long enough that a test never crosses into the next window.
    const LIMIT: Limit = Limit {
        requests: 1,
        window: u64::MAX,
    };

    #[tokio::test]
    async fn limits_networks() {
        let (next, metrics) = (Fake::new("next"), Metrics::default());
        let limiter = IpRateLimiter::new("ip", next.clone(), None, LIMIT, (24, 64), &metrics);
        for (ip, dropped) in [
            ("192.0.2.1", false),
            ("192.0.2.200", true),
            ("192.0.3.1", false),
            ("2001:db8::1", false),
            ("2001:db8::2", true),
            ("2001:db8:0:1::1", false),
        ] {
            let answer = limiter.resolve(&a("a."), &client(ip, "")).await.unwrap();
            assert_eq!(matches!(answer, Answer::Drop), dropped, "{ip}");
        }
        assert_eq!(next.take().len(), 4);
        assert_eq!(metrics.counter("router.ip.drop").get(), 2);
    }

    #[tokio::test]
    async fn limits_tenants() {
        let (next, metrics) = (Fake::new("next"), Metrics::default());
        let limiter = TenantRateLimiter::new("t", next.clone(), None, LIMIT, &metrics);
        for (ip, tenant, expected) in [
            ("192.0.2.1", "ACME", ResponseCode::NoError),
            ("192.0.2.2", "acme", ResponseCode::Refused),
            ("192.0.2.1", "other", ResponseCode::NoError),
            ("192.0.2.1", "", ResponseCode::NoError),
            ("192.0.2.1", "", ResponseCode::NoError),
        ] {
            assert_eq!(
                code(&limiter, &a("a."), &client(ip, tenant)).await,
                expected,
                "{tenant}"
            );
        }
        assert_eq!(metrics.map("tenant.queries").get("acme"), 1);
        assert_eq!(metrics.map("tenant.rate-limit.query").get("acme"), 2);
        assert_eq!(metrics.map("tenant.rate-limit.refuse").get("acme"), 1);
    }
}
