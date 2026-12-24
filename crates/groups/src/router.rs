use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver};

pub struct Route {
    /// Record types that take this route. Empty means all of them.
    pub types: Vec<RecordType>,
    pub resolver: Arc<dyn Resolver>,
}

/// Sends each query to the first route that matches.
pub struct Router {
    id: String,
    routes: Vec<Route>,
    routed: CounterMap,
    failures: CounterMap,
}

impl Router {
    pub fn new(id: impl Into<String>, routes: Vec<Route>, metrics: &Metrics) -> Self {
        let id = id.into();
        let available: Counter = metrics.counter(&format!("router.{id}.available"));
        available.set(routes.len() as i64);
        Self {
            routed: metrics.map(&format!("router.{id}.route")),
            failures: metrics.map(&format!("router.{id}.failure")),
            id,
            routes,
        }
    }
}

#[async_trait]
impl Resolver for Router {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let record_type = query.queries.first().map(|q| q.query_type());
        let route = self
            .routes
            .iter()
            .find(|r| r.types.is_empty() || record_type.is_some_and(|t| r.types.contains(&t)));
        let Some(route) = route else {
            return Err(ResolveError(format!("{}: no route for the query", self.id)));
        };
        self.routed.inc(route.resolver.id());
        let result = route.resolver.resolve(query, client).await;
        if result.is_err() {
            self.failures.inc(route.resolver.id());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fake, client, query};

    #[tokio::test]
    async fn first_match_wins() {
        let metrics = Metrics::default();
        let (mail, rest) = (Fake::new("mail"), Fake::new("rest"));
        let mut routes = vec![Route {
            types: vec![RecordType::MX, RecordType::TXT],
            resolver: mail.clone(),
        }];
        let ask = async |router: &Router, record_type| {
            let client = client("192.0.2.1", "");
            router.resolve(&query("a.", record_type), &client).await
        };
        let router = Router::new("incomplete", std::mem::take(&mut routes), &metrics);
        ask(&router, RecordType::TXT).await.unwrap();
        assert!(ask(&router, RecordType::A).await.is_err());

        for (types, resolver) in [(vec![RecordType::MX], &mail), (vec![], &rest)] {
            routes.push(Route {
                types,
                resolver: resolver.clone(),
            });
        }
        let router = Router::new("r", routes, &metrics);
        rest.fail();
        ask(&router, RecordType::MX).await.unwrap();
        assert!(ask(&router, RecordType::A).await.is_err());
        assert_eq!((mail.take().len(), rest.take().len()), (2, 1));
        assert_eq!(metrics.map("router.r.route").get("mail"), 1);
        assert_eq!(metrics.map("router.r.failure").get("rest"), 1);
    }
}
