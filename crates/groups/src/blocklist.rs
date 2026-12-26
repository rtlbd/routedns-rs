//! Groups that block queries by a list.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR};
use hickory_proto::rr::{RData, Record, RecordType};
use rdns_core::metrics::{Counter, Metrics};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, policy_reply};
use tracing::debug;

use crate::bd_domains::BdDomains;
use crate::lists::{Found, NameLists, NetworkLists};
use crate::modify::client_subnet;
use crate::own_names::{Action, OwnNames};
use crate::rules::Match;
use crate::static_answer::{ExtendedError, blocked};

const SPOOFED_TTL: u32 = 3600;

/// Sends queries for names on a list elsewhere, or blocks them.
pub struct Blocklist {
    id: String,
    next: Arc<dyn Resolver>,
    blocklist: Arc<NameLists>,
    options: BlocklistOptions,
    allowed: Counter,
    denied: Counter,
}

#[derive(Default)]
pub struct BlocklistOptions {
    /// Where queries for listed names go. Without it they are blocked.
    pub on_match: Option<Arc<dyn Resolver>>,
    /// Exceptions from the blocklist.
    pub allowlist: Option<Arc<NameLists>>,
    /// Where queries for those go, if not to the same as all others.
    pub on_allowed: Option<Arc<dyn Resolver>>,
    pub error: Option<ExtendedError>,
    /// Names that count more than all lists.
    pub names: Option<Arc<OwnNames>>,
    /// Names that no list may block, only those above.
    pub exempt: Option<Arc<BdDomains>>,
}

impl Blocklist {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        blocklist: Arc<NameLists>,
        options: BlocklistOptions,
        metrics: &Metrics,
    ) -> Self {
        let id = id.into();
        Self {
            allowed: metrics.counter(&format!("router.{id}.allow")),
            denied: metrics.counter(&format!("router.{id}.deny")),
            id,
            next,
            blocklist,
            options,
        }
    }
}

#[async_trait]
impl Resolver for Blocklist {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let Some(question) = query.queries.first() else {
            return self.next.resolve(query, client).await;
        };
        let own = self.options.names.as_ref();
        let own = own.and_then(|names| names.find(&question.name().to_ascii()));
        if own.is_none()
            && let Some(exempt) = &self.options.exempt
            && exempt.find(&question.name().to_ascii()).is_some()
        {
            self.allowed.inc();
            return self.next.resolve(query, client).await;
        }
        let allowlist = self.options.allowlist.as_ref();
        let is_allowed = match own {
            Some((_, action)) => action == Action::Allow,
            None => allowlist.is_some_and(|list| list.find_query(query).is_some()),
        };
        if is_allowed {
            self.allowed.inc();
            let resolver = self.options.on_allowed.as_ref().unwrap_or(&self.next);
            return resolver.resolve(query, client).await;
        }
        let own = own.map(|(name, _)| ("own names".to_owned(), (Match::Blocked, name)));
        let Some((list, (found, rule))) = own.or_else(|| self.blocklist.find_query(query)) else {
            self.allowed.inc();
            return self.next.resolve(query, client).await;
        };
        self.denied.inc();
        client.trace.rule(&self.id, &list, &rule);
        let record = |data| Record::from_rdata(question.name().clone(), SPOOFED_TTL, data);
        let on_match = &self.options.on_match;
        let answers: Vec<Record> = match found {
            Match::Pointers(names) => names
                .into_iter()
                .map(|name| record(RData::PTR(PTR(name))))
                .collect(),
            _ if on_match.is_some() => Vec::new(),
            Match::Addresses(addresses) => addresses
                .into_iter()
                .filter_map(|address| match (question.query_type(), address) {
                    (RecordType::A, IpAddr::V4(ip)) => Some(record(RData::A(A(ip)))),
                    (RecordType::AAAA, IpAddr::V6(ip)) => Some(record(RData::AAAA(AAAA(ip)))),
                    _ => None,
                })
                .collect(),
            Match::Blocked => Vec::new(),
        };
        if !answers.is_empty() {
            let mut message = policy_reply(query, ResponseCode::NoError);
            message.answers = answers;
            return Ok(Answer::Policy(message));
        }
        if let Some(resolver) = on_match {
            return resolver.resolve(query, client).await;
        }
        let error = self.options.error.as_ref();
        let found = Found { list, rule };
        Ok(blocked(query, ResponseCode::NXDomain, error, Some(&found)))
    }
}

/// Blocks clients by their address.
pub struct ClientBlocklist {
    id: String,
    next: Arc<dyn Resolver>,
    on_match: Option<Arc<dyn Resolver>>,
    lists: Arc<NetworkLists>,
    /// Look at the address that the client sent along, if there is one (ECS).
    use_ecs: bool,
    allowed: Counter,
    denied: Counter,
}

impl ClientBlocklist {
    /// Queries of listed clients go to `on_match`, or else are refused.
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        on_match: Option<Arc<dyn Resolver>>,
        lists: Arc<NetworkLists>,
        use_ecs: bool,
        metrics: &Metrics,
    ) -> Self {
        let id = id.into();
        Self {
            allowed: metrics.counter(&format!("router.{id}.allow")),
            denied: metrics.counter(&format!("router.{id}.deny")),
            id,
            next,
            on_match,
            lists,
            use_ecs,
        }
    }
}

#[async_trait]
impl Resolver for ClientBlocklist {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let subnet = client_subnet(query).filter(|_| self.use_ecs);
        let address = subnet.map_or(client.source_ip, |subnet| subnet.addr());
        let Some((list, rule)) = self.lists.find(|list| list.find(address)) else {
            self.allowed.inc();
            return self.next.resolve(query, client).await;
        };
        self.denied.inc();
        client.trace.rule(&self.id, &list, &rule);
        match &self.on_match {
            Some(resolver) => resolver.resolve(query, client).await,
            None => Ok(blocked(query, ResponseCode::Refused, None, None)),
        }
    }
}

/// What to look for in answers.
pub enum ResponseLists {
    /// Addresses in A and AAAA records.
    Networks(Arc<NetworkLists>),
    /// Names that records refer to, and texts.
    Names(Arc<NameLists>),
}

impl ResponseLists {
    /// `None` if this record has nothing to look for. Otherwise the rule, if
    /// there is one for it.
    fn check(&self, data: &RData) -> Option<Option<Found>> {
        let (list, rule) = match self {
            Self::Networks(lists) => {
                let address = data.ip_addr()?;
                lists.find(|list| list.find(address))
            }
            Self::Names(lists) => {
                let name = name_in(data)?;
                lists.find_name(&name)
            }
        }
        .unzip();
        Some(list.zip(rule).map(|(list, rule)| Found { list, rule }))
    }
}

fn name_in(data: &RData) -> Option<String> {
    Some(match data {
        RData::CNAME(name) => name.to_ascii(),
        RData::MX(mx) => mx.exchange.to_ascii(),
        RData::NS(name) => name.to_ascii(),
        RData::PTR(name) => name.to_ascii(),
        RData::SRV(srv) => srv.target.to_ascii(),
        RData::SOA(soa) => soa.mname.to_ascii(),
        RData::SVCB(svcb) => svcb.target_name.to_ascii(),
        RData::HTTPS(https) => https.0.target_name.to_ascii(),
        RData::TXT(txt) => {
            let parts = txt.txt_data.iter().map(|t| String::from_utf8_lossy(t));
            parts.collect::<Vec<_>>().join(" ")
        }
        _ => return None,
    })
}

/// Blocks answers by what is in them.
pub struct ResponseBlocklist {
    id: String,
    next: Arc<dyn Resolver>,
    lists: ResponseLists,
    options: ResponseBlocklistOptions,
}

#[derive(Default)]
pub struct ResponseBlocklistOptions {
    /// Where to send the query instead of blocking the answer.
    pub on_match: Option<Arc<dyn Resolver>>,
    /// Only remove the records that are listed, unless none are left then.
    pub filter: bool,
    /// Block what is not on the list.
    pub inverted: bool,
    pub error: Option<ExtendedError>,
}

impl ResponseBlocklist {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        lists: ResponseLists,
        options: ResponseBlocklistOptions,
    ) -> Self {
        Self {
            id: id.into(),
            next,
            lists,
            options,
        }
    }

    /// Whether this record is unwanted, and the rule if there is one.
    fn unwanted(&self, record: &Record) -> Option<Option<Found>> {
        let found = self.lists.check(&record.data)?;
        (found.is_some() != self.options.inverted).then_some(found)
    }
}

#[async_trait]
impl Resolver for ResponseBlocklist {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut answer = self.next.resolve(query, client).await?;
        let Some(message) = answer.message_mut() else {
            return Ok(answer);
        };
        if message.metadata.response_code != ResponseCode::NoError {
            return Ok(answer);
        }
        let found = rdns_core::records(message).find_map(|r| self.unwanted(r));
        let Some(found) = found else {
            return Ok(answer);
        };
        if self.options.filter {
            let was_empty = message.answers.is_empty();
            message.answers.retain(|r| self.unwanted(r).is_none());
            message.authorities.retain(|r| self.unwanted(r).is_none());
            message.additionals.retain(|r| self.unwanted(r).is_none());
            if was_empty || !message.answers.is_empty() {
                return Ok(answer);
            }
        }
        debug!(group = %self.id, ?found, "answer blocked");
        let (list, rule) = found.as_ref().map_or(("", ""), |f| (&f.list, &f.rule));
        client.trace.rule(&self.id, list, rule);
        if let Some(resolver) = &self.options.on_match {
            return resolver.resolve(query, client).await;
        }
        let error = self.options.error.as_ref();
        let code = ResponseCode::NXDomain;
        Ok(blocked(query, code, error, found.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
    use hickory_proto::rr::rdata::{CNAME, TXT};
    use rdns_core::{Service, reply};

    use super::*;
    use crate::lists::{List, Lists, Source, inline};
    use crate::modify::{EcsModifier, EcsOperation};
    use crate::networks::NetworkFormat;
    use crate::rules::Format;
    use crate::static_answer::EXTENDED_ERROR;
    use crate::template::Template;
    use crate::testing::{Fake, a, client, code, query};

    async fn lists<T: List>(sources: Vec<Source<T::Format>>) -> Arc<Lists<T>> {
        let lists = Arc::new(Lists::new("b", sources, None));
        lists.clone().start().await.unwrap();
        lists
    }

    fn error() -> Option<ExtendedError> {
        let text = "{{ .Blocklist }}: {{ .BlocklistRule }}";
        Some(ExtendedError {
            code: 15,
            text: Template::parse(text).unwrap(),
        })
    }

    /// The text of the extended error in this answer.
    fn error_text(answer: &Answer) -> String {
        let edns = answer.message().unwrap().edns.as_ref().unwrap();
        let option = edns.option(EdnsCode::from(EXTENDED_ERROR)).unwrap();
        let EdnsOption::Unknown(_, data) = option else {
            panic!("unexpected {option:?}");
        };
        assert_eq!(data[..2], [0, 15]);
        String::from_utf8(data[2..].to_vec()).unwrap()
    }

    #[tokio::test]
    async fn blocks_spoofs_and_routes() {
        let (next, special) = (Fake::new("next"), Fake::new("special"));
        let metrics = Metrics::default();
        let names = lists(vec![
            inline(
                "names",
                Format::Domain,
                &["# why", ".blocked.example # this"],
            ),
            inline("hosts", Format::Hosts, &["192.0.2.7 host.example"]),
        ])
        .await;
        let client = client("192.0.2.1", "");
        let options = BlocklistOptions {
            error: error(),
            ..BlocklistOptions::default()
        };
        let list = Blocklist::new("b", next.clone(), names.clone(), options, &metrics);
        for (question, expected, records) in [
            (a("x.blocked.example."), ResponseCode::NXDomain, 0),
            (a("host.example."), ResponseCode::NoError, 1),
            (
                query("host.example.", RecordType::AAAA),
                ResponseCode::NXDomain,
                0,
            ),
            (
                query("7.2.0.192.in-addr.arpa.", RecordType::PTR),
                ResponseCode::NoError,
                1,
            ),
        ] {
            let answer = list.resolve(&question, &client).await.unwrap();
            assert!(matches!(answer, Answer::Policy(_)));
            let message = answer.message().unwrap();
            assert_eq!(message.metadata.response_code, expected);
            assert_eq!(message.answers.len(), records);
            assert_eq!(message.edns.is_some(), records == 0);
            if question.queries[0].name().num_labels() == 3 {
                assert_eq!(error_text(&answer), "names: .blocked.example");
            }
        }
        assert!(next.take().is_empty());
        code(&list, &a("other.example."), &client).await;
        assert_eq!(next.take().len(), 1);
        assert_eq!(metrics.counter("router.b.deny").get(), 4);
        assert_eq!(metrics.counter("router.b.allow").get(), 1);

        let options = BlocklistOptions {
            on_match: Some(special.clone()),
            ..BlocklistOptions::default()
        };
        let list = Blocklist::new("c", next.clone(), names, options, &metrics);
        code(&list, &a("x.blocked.example."), &client).await;
        code(&list, &a("host.example."), &client).await;
        assert_eq!((next.take().len(), special.take().len()), (0, 2));
    }

    #[tokio::test]
    async fn allowlist_comes_first() {
        let (next, special) = (Fake::new("next"), Fake::new("special"));
        let metrics = Metrics::default();
        let blocklist = lists(vec![inline("b", Format::Domain, &[".example"])]).await;
        let allowlist = lists(vec![inline("a", Format::Domain, &["good.example"])]).await;
        let client = client("192.0.2.1", "");
        for on_allowed in [None, Some(special.clone() as Arc<dyn Resolver>)] {
            let other = on_allowed.is_some();
            let options = BlocklistOptions {
                allowlist: Some(allowlist.clone()),
                on_allowed,
                ..BlocklistOptions::default()
            };
            let list = Blocklist::new("b", next.clone(), blocklist.clone(), options, &metrics);
            let blocked = code(&list, &a("bad.example."), &client).await;
            assert_eq!(blocked, ResponseCode::NXDomain);
            let allowed = code(&list, &a("good.example."), &client).await;
            assert_eq!(allowed, ResponseCode::NoError);
            let expected = if other { (0, 1) } else { (1, 0) };
            assert_eq!((next.take().len(), special.take().len()), expected);
        }
    }

    #[tokio::test]
    async fn blocks_clients() {
        let next = Fake::new("next");
        let metrics = Metrics::default();
        let networks = lists(vec![inline("n", NetworkFormat::Cidr, &["192.0.2.0/24"])]).await;
        let list = |use_ecs| {
            let list = networks.clone();
            ClientBlocklist::new("c", next.clone(), None, list, use_ecs, &metrics)
        };
        let (bad, good) = (client("192.0.2.9", ""), client("198.51.100.1", ""));
        assert_eq!(
            code(&list(false), &a("a."), &bad).await,
            ResponseCode::Refused
        );
        assert_eq!(
            code(&list(false), &a("a."), &good).await,
            ResponseCode::NoError
        );
        assert_eq!(metrics.counter("router.c.deny").get(), 1);
        assert_eq!(metrics.counter("router.c.allow").get(), 1);

        // With an address of the other kind in the query.
        for (use_ecs, expected) in [
            (true, ResponseCode::Refused),
            (false, ResponseCode::NoError),
        ] {
            let operation = EcsOperation::Add {
                address: Some(bad.source_ip),
                prefix4: 32,
                prefix6: 128,
                only_if_missing: false,
            };
            let with_ecs = EcsModifier::new("e", Arc::new(list(use_ecs)), operation);
            assert_eq!(code(&with_ecs, &a("a."), &good).await, expected);
        }
    }

    fn respond_with(next: &Fake, data: Vec<RData>) {
        next.respond(move |query| {
            let mut message = reply(query, ResponseCode::NoError);
            for data in &data {
                let name = query.queries[0].name().clone();
                message.add_answer(Record::from_rdata(name, 60, data.clone()));
            }
            Ok(message)
        });
    }

    #[tokio::test]
    async fn blocks_answers_by_address() {
        let next = Fake::new("next");
        let address = |last| RData::A(A::new(192, 0, 2, last));
        let alias = RData::CNAME(CNAME(Name::root()));
        let networks = lists(vec![inline("n", NetworkFormat::Cidr, &["192.0.2.1"])]).await;
        let ask = async |filter, inverted| {
            let options = ResponseBlocklistOptions {
                filter,
                inverted,
                error: error(),
                ..ResponseBlocklistOptions::default()
            };
            let lists = ResponseLists::Networks(networks.clone());
            let list = ResponseBlocklist::new("r", next.clone(), lists, options);
            let answer = list.resolve(&a("a."), &client("192.0.2.1", "")).await;
            answer.unwrap()
        };
        let records = |answer: &Answer| match answer {
            Answer::Upstream(answer) => Some(answer.message().answers.len()),
            _ => None,
        };
        respond_with(&next, vec![alias.clone(), address(1), address(2)]);
        let answer = ask(false, false).await;
        assert_eq!(records(&answer), None);
        assert_eq!(error_text(&answer), "n: 192.0.2.1/32");
        assert_eq!(records(&ask(true, false).await), Some(2));
        assert_eq!(records(&ask(false, true).await), None);
        assert_eq!(records(&ask(true, true).await), Some(2));
        respond_with(&next, vec![address(1)]);
        assert_eq!(records(&ask(true, false).await), None);
        assert_eq!(records(&ask(false, true).await), Some(1));
        respond_with(&next, vec![address(2)]);
        assert_eq!(records(&ask(false, false).await), Some(1));
        // Nothing was wrong with these, there is just nothing to look at.
        respond_with(&next, vec![]);
        assert_eq!(records(&ask(true, true).await), Some(0));
    }

    #[tokio::test]
    async fn blocks_answers_by_name() {
        let next = Fake::new("next");
        let lists = lists(vec![inline("n", Format::Domain, &["*.evil.example"])]).await;
        let special = Fake::new("special");
        let options = ResponseBlocklistOptions {
            on_match: Some(special.clone()),
            ..ResponseBlocklistOptions::default()
        };
        let lists = ResponseLists::Names(lists);
        let list = ResponseBlocklist::new("r", next.clone(), lists, options);
        let alias = |name| RData::CNAME(CNAME(Name::from_ascii(name).unwrap()));
        let text = |text: &str| RData::TXT(TXT::try_from(text.to_owned()).unwrap());
        for (data, expected) in [
            (alias("cdn.EVIL.example."), 1),
            (alias("evil.example."), 0),
            (text("x.evil.example"), 1),
            (text("see x.evil.example or else"), 0),
        ] {
            respond_with(&next, vec![data]);
            code(&list, &a("a."), &client("192.0.2.1", "")).await;
            assert_eq!(special.take().len(), expected);
        }
    }
}
