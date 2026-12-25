//! Bangladeshi names: who has a subscription gets them from resolvers of their
//! own, and all others don't get them at all.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver};

use crate::lists::{List, without_comments};
use crate::own_names::{Action, OwnNames, topmost};
use crate::rules::{lookup_form, normalize};
use crate::static_answer::blocked;

/// Names that all stand for those below them as well, however they are written:
/// `a.example`, `.a.example` or `*.a.example`.
#[derive(Debug, Default)]
pub struct BdNames(HashSet<Box<str>>);

impl BdNames {
    /// The entry furthest up that covers this name, which is in the form for
    /// lookups.
    fn find(&self, name: &str) -> Option<String> {
        topmost(name, |parent| self.0.contains(parent).then_some(())).map(|(name, ())| name)
    }
}

impl List for BdNames {
    type Format = ();

    fn parse<'a>((): &(), lines: impl Iterator<Item = &'a str>) -> anyhow::Result<(Self, usize)> {
        let mut invalid = 0;
        let names = without_comments(lines).filter_map(|line| {
            let name = line.strip_prefix('*').unwrap_or(line);
            let below = name.strip_prefix('.');
            // A whole top-level domain needs the dot, or else it is a mistake.
            let is_clear = below.is_some() || name.contains('.');
            let name = normalize(below.unwrap_or(name)).filter(|_| is_clear);
            invalid += usize::from(name.is_none());
            name
        });
        let names = names.collect();
        Ok((Self(names), invalid))
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

/// What is on the list now. Routes are numbers, since only the group knows the
/// resolvers.
#[derive(Default)]
pub struct BdTable {
    /// Those that someone added by hand come before all lists.
    pub own: OwnNames<usize>,
    /// The first that has a name decides where it goes.
    pub lists: Vec<BdList>,
}

pub struct BdList {
    /// What it is, for the admin API.
    pub origin: &'static str,
    pub name: Option<String>,
    pub route: usize,
    pub names: Arc<BdNames>,
}

/// Why a name is on the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BdFound {
    pub origin: &'static str,
    pub list: Option<String>,
    /// Such as `a.example`, which includes all below it.
    pub rule: String,
    pub route: usize,
}

/// The list that several groups use together. It is empty in the beginning.
#[derive(Default)]
pub struct BdDomains(RwLock<Arc<BdTable>>);

impl BdDomains {
    pub fn replace(&self, table: BdTable) {
        *self.0.write().unwrap() = Arc::new(table);
    }

    pub fn find(&self, name: &str) -> Option<BdFound> {
        let table = self.0.read().unwrap().clone();
        if let Some((rule, route)) = table.own.find(name) {
            return Some(BdFound {
                origin: "names",
                list: None,
                rule,
                route,
            });
        }
        let name = lookup_form(name);
        table.lists.iter().find_map(|list| {
            Some(BdFound {
                origin: list.origin,
                list: list.name.clone(),
                rule: list.names.find(&name)?,
                route: list.route,
            })
        })
    }
}

/// Sends queries for Bangladeshi names to their route, or says that they don't
/// exist.
pub struct BdDomainList {
    id: String,
    next: Arc<dyn Resolver>,
    domains: Arc<BdDomains>,
    /// Without any, clients don't get these names.
    routes: Vec<Arc<dyn Resolver>>,
    /// What someone has blocked by hand is blocked here as well.
    own_names: Arc<OwnNames>,
    listed: Counter,
    others: Counter,
}

impl BdDomainList {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        domains: Arc<BdDomains>,
        routes: Vec<Arc<dyn Resolver>>,
        own_names: Arc<OwnNames>,
        metrics: &Metrics,
    ) -> Self {
        let id = id.into();
        Self {
            listed: metrics.counter(&format!("router.{id}.listed")),
            others: metrics.counter(&format!("router.{id}.others")),
            id,
            next,
            domains,
            routes,
            own_names,
        }
    }
}

#[async_trait]
impl Resolver for BdDomainList {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let name = query.queries.first().map(|q| q.name().to_ascii());
        let found = name.as_ref().and_then(|name| self.domains.find(name));
        let (Some(name), Some(found)) = (name, found) else {
            self.others.inc();
            return self.next.resolve(query, client).await;
        };
        self.listed.inc();
        let is_blocked = matches!(self.own_names.find(&name), Some((_, Action::Block)));
        match self.routes.get(found.route).filter(|_| !is_blocked) {
            Some(resolver) => resolver.resolve(query, client).await,
            None => Ok(blocked(query, ResponseCode::NXDomain, None, None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::RecordType;

    use super::*;
    use crate::testing::{Fake, a, client, code, query};

    fn names(lines: &[&str]) -> Arc<BdNames> {
        Arc::new(BdNames::parse(&(), lines.iter().copied()).unwrap().0)
    }

    #[test]
    fn all_forms_mean_the_same() {
        let lines = [
            "# comment",
            ".a.example # why",
            "*.b.example",
            "C.example.",
            ".bd",
            "",
            "com",
            "*",
            "0.0.0.0 x.example",
            "ads*.example",
        ];
        let (list, invalid) = BdNames::parse(&(), lines.into_iter()).unwrap();
        assert_eq!((list.len(), invalid), (4, 4));
        for (name, rule) in [
            ("a.example", Some("a.example")),
            ("b.example", Some("b.example")),
            ("x.y.c.example", Some("c.example")),
            ("www.gov.bd", Some("bd")),
            ("xa.example", None),
            ("example", None),
            ("a.example.test", None),
            ("x.com", None),
        ] {
            assert_eq!(list.find(name).as_deref(), rule, "{name}");
        }
    }

    #[tokio::test]
    async fn only_some_get_these_names() {
        let (next, first, second) = (Fake::new("n"), Fake::new("1"), Fake::new("2"));
        let domains = Arc::new(BdDomains::default());
        let own_names = Arc::new(OwnNames::default());
        let metrics = Metrics::default();
        let group = |id: &str, routes| {
            let (domains, own) = (domains.clone(), own_names.clone());
            BdDomainList::new(id, next.clone(), domains, routes, own, &metrics)
        };
        let valid = group("valid", vec![first.clone(), second.clone()]);
        let expired = group("expired", Vec::new());
        let client = client("192.0.2.1", "");
        let ask = async |name: &str, kind| {
            let query = query(name, kind);
            let codes = (
                code(&valid, &query, &client).await,
                code(&expired, &query, &client).await,
            );
            let expired = codes.1 == ResponseCode::NoError;
            assert!(codes.0 == ResponseCode::NoError || !expired);
            let asked = (next.take().len(), first.take().len(), second.take().len());
            (codes.0 == ResponseCode::NoError, expired, asked)
        };
        // Nothing is on the list yet.
        let other = (true, true, (2, 0, 0));
        assert_eq!(ask("a.example.", RecordType::A).await, other);

        let table = BdTable::default();
        let own = [("own.example".into(), 1), ("x.a.example".into(), 1)];
        table.own.replace(own);
        let list = |route, names| BdList {
            origin: "list",
            name: Some(format!("list {route}")),
            route,
            names,
        };
        let lists = vec![
            list(0, names(&[".a.example"])),
            list(1, names(&["a.example", "b.example"])),
        ];
        domains.replace(BdTable { lists, ..table });
        let (to_first, to_second) = ((true, false, (0, 1, 0)), (true, false, (0, 0, 1)));
        for (name, expected) in [
            ("a.example.", to_first),
            ("WWW.A.example.", to_first),
            ("b.example.", to_second),
            ("own.example.", to_second),
            // The name counts more than the list.
            ("x.a.example.", to_second),
            ("example.", other),
            ("c.example.", other),
        ] {
            for kind in [RecordType::A, RecordType::HTTPS, RecordType::TXT] {
                assert_eq!(ask(name, kind).await, expected, "{name} {kind}");
            }
        }
        let found = domains.find("Y.b.example.").unwrap();
        assert_eq!(
            (found.list.as_deref(), found.rule.as_str()),
            (Some("list 1"), "b.example")
        );

        let own = [
            ("b.example".into(), Action::Block),
            ("a.example".into(), Action::Allow),
        ];
        own_names.replace(own);
        assert_eq!(
            ask("b.example.", RecordType::A).await,
            (false, false, (0, 0, 0))
        );
        assert_eq!(ask("a.example.", RecordType::A).await, to_first);
        assert_eq!(metrics.counter("router.expired.others").get(), 7);
        code(&expired, &a("c.example."), &client).await;
        assert_eq!(metrics.counter("router.expired.others").get(), 8);
    }
}
