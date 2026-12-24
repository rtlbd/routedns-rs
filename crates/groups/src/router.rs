use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::Message;
use hickory_proto::rr::{DNSClass, RecordType};
use ipnet::IpNet;
use jiff::ZonedDateTime;
use jiff::civil::{DateTime, Weekday};
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver};
use regex::Regex;

use crate::modify::{client_subnet, name_regex};

/// Which queries take a route. Every condition has to be met, and those that
/// aren't set always are.
#[derive(Debug, Default)]
pub struct Conditions {
    pub types: Vec<RecordType>,
    pub class: Option<DNSClass>,
    pub name: Option<Regex>,
    pub source: Option<IpNet>,
    /// The address that the client sent along (ECS).
    pub ecs_source: Option<IpNet>,
    pub weekdays: Vec<Weekday>,
    /// Local time in minutes, inclusive.
    pub after: Option<u16>,
    /// Exclusive.
    pub before: Option<u16>,
    pub http_path: Option<Regex>,
    pub listener: Option<Regex>,
    pub server_name: Option<Regex>,
    /// Take this route if the conditions are not met.
    pub invert: bool,
}

impl Conditions {
    /// Compiles an expression for `name` or `server_name`, where upper and
    /// lower case are the same.
    pub fn name_regex(expression: &str) -> anyhow::Result<Regex> {
        name_regex(expression)
    }

    fn matches(&self, query: &Message, client: &ClientInfo, now: impl Fn() -> DateTime) -> bool {
        self.are_met(query, client, now) != self.invert
    }

    fn are_met(&self, query: &Message, client: &ClientInfo, now: impl Fn() -> DateTime) -> bool {
        let question = query.queries.first();
        let matches = |regex: &Option<Regex>, text: &dyn Fn() -> Option<String>| {
            let Some(regex) = regex else { return true };
            regex.is_match(&text().unwrap_or_default())
        };
        let text = |text: &Option<Arc<str>>| text.as_deref().map(str::to_owned);
        let types = &self.types;
        if !types.is_empty() && !question.is_some_and(|q| types.contains(&q.query_type()))
            || self
                .class
                .is_some_and(|class| question.is_none_or(|q| q.query_class() != class))
            || !matches(&self.name, &|| question.map(|q| q.name().to_ascii()))
            || !matches(&self.listener, &|| Some(client.listener.to_string()))
            || !matches(&self.http_path, &|| text(&client.http_path))
            || !matches(&self.server_name, &|| text(&client.server_name))
            || self
                .source
                .is_some_and(|net| !net.contains(&client.source_ip))
            || self
                .ecs_source
                .is_some_and(|net| client_subnet(query).is_none_or(|s| !net.contains(&s.addr())))
        {
            return false;
        }
        if self.weekdays.is_empty() && self.after.is_none() && self.before.is_none() {
            return true;
        }
        let now = now();
        let minute = now.hour() as u16 * 60 + now.minute() as u16;
        (self.weekdays.is_empty() || self.weekdays.contains(&now.weekday()))
            && self.after.is_none_or(|after| after <= minute)
            && self.before.is_none_or(|before| minute < before)
    }
}

pub struct Route {
    pub conditions: Conditions,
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
        let now = || ZonedDateTime::now().datetime();
        let mut routes = self.routes.iter();
        let route = routes.find(|route| route.conditions.matches(query, client, now));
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
    use hickory_proto::op::Edns;
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};

    use super::*;
    use crate::testing::{Fake, client, query};

    #[tokio::test]
    async fn first_match_wins() {
        let metrics = Metrics::default();
        let (mail, rest) = (Fake::new("mail"), Fake::new("rest"));
        let mut routes = vec![Route {
            conditions: Conditions {
                types: vec![RecordType::MX, RecordType::TXT],
                ..Conditions::default()
            },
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
                conditions: Conditions {
                    types,
                    ..Conditions::default()
                },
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

    #[test]
    fn conditions() {
        let mut query = query("www.Twitter.com.", RecordType::A);
        let mut edns = Edns::new();
        let subnet = ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0);
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
        query.set_edns(edns);
        let mut client = client("192.0.2.1", "");
        client.http_path = Some("/family".into());
        // A Saturday.
        let now = || jiff::civil::date(2026, 12, 26).at(9, 30, 0, 0);
        let regex = |text| Some(name_regex(text).unwrap());
        let net = |text: &str| Some(text.parse().unwrap());
        type Set = Box<dyn Fn(&mut Conditions)>;
        let cases: [(Set, bool); 20] = [
            (Box::new(|_| ()), true),
            (Box::new(|c| c.class = Some(DNSClass::IN)), true),
            (Box::new(|c| c.class = Some(DNSClass::CH)), false),
            (
                Box::new(move |c| c.name = regex(r"(^|\.)twitter\.com\.$")),
                true,
            ),
            (Box::new(move |c| c.name = regex("^twitter")), false),
            (Box::new(move |c| c.source = net("192.0.2.0/24")), true),
            (Box::new(move |c| c.source = net("10.0.0.0/8")), false),
            (Box::new(move |c| c.ecs_source = net("198.51.0.0/16")), true),
            (Box::new(move |c| c.ecs_source = net("10.0.0.0/8")), false),
            (Box::new(move |c| c.listener = regex("^local-")), true),
            (Box::new(move |c| c.listener = regex("udp")), false),
            (Box::new(move |c| c.http_path = regex("^/family$")), true),
            (Box::new(move |c| c.server_name = regex("dns")), false),
            (Box::new(|c| c.weekdays = vec![Weekday::Saturday]), true),
            (Box::new(|c| c.weekdays = vec![Weekday::Monday]), false),
            (Box::new(|c| c.after = Some(9 * 60 + 30)), true),
            (Box::new(|c| c.after = Some(9 * 60 + 31)), false),
            (Box::new(|c| c.before = Some(9 * 60 + 30)), false),
            (Box::new(|c| c.before = Some(9 * 60 + 31)), true),
            (Box::new(|c| c.types = vec![RecordType::MX]), false),
        ];
        for (index, (set, expected)) in cases.iter().enumerate() {
            for invert in [false, true] {
                let mut conditions = Conditions {
                    invert,
                    ..Conditions::default()
                };
                set(&mut conditions);
                let result = conditions.matches(&query, &client, now);
                assert_eq!(result, *expected != invert, "case {index}");
            }
        }
    }
}
