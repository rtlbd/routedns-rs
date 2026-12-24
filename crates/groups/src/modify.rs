use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use hickory_proto::op::{Edns, Message, ResponseCode};
use hickory_proto::rr::Name;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use ipnet::IpNet;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, policy_reply, records, records_mut};
use regex::{Regex, RegexBuilder};

/// How to find the one TTL that all records of an answer get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlSelect {
    Lowest,
    Highest,
    Average,
    First,
    Last,
    /// Anything between the limits.
    Random,
}

/// Keeps the TTL of every record in an answer between two values.
pub struct TtlModifier {
    id: String,
    next: Arc<dyn Resolver>,
    select: Option<TtlSelect>,
    min: u32,
    max: u32,
}

impl TtlModifier {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        select: Option<TtlSelect>,
        min: u32,
        max: u32,
    ) -> Self {
        assert!(min <= max);
        Self {
            id: id.into(),
            next,
            select,
            min,
            max,
        }
    }

    /// The same TTL for all records, if there is to be one.
    fn common(&self, message: &Message) -> Option<u32> {
        let mut ttls = records(message).map(|record| record.ttl);
        match self.select? {
            TtlSelect::Lowest => ttls.min(),
            TtlSelect::Highest => ttls.max(),
            TtlSelect::First => ttls.next(),
            TtlSelect::Last => ttls.last(),
            TtlSelect::Random => Some(rand::random_range(self.min..=self.max)),
            TtlSelect::Average => {
                let (sum, count) = ttls.fold((0, 0), |(sum, count), ttl| {
                    (sum + u64::from(ttl), count + 1)
                });
                sum.checked_div(count).map(|average| average as u32)
            }
        }
    }
}

#[async_trait]
impl Resolver for TtlModifier {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut answer = self.next.resolve(query, client).await?;
        if let Some(message) = answer.message_mut() {
            let common = self.common(message);
            for record in records_mut(message) {
                record.ttl = common.unwrap_or(record.ttl).clamp(self.min, self.max);
            }
        }
        Ok(answer)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum EcsOperation {
    /// Send this address, or that of the client, in place of any other.
    Add {
        address: Option<IpAddr>,
        prefix4: u8,
        prefix6: u8,
        /// Leave the address alone if the client sent one.
        only_if_missing: bool,
    },
    /// Shorten the address that the client sent, if any.
    Privacy { prefix4: u8, prefix6: u8 },
    /// Remove the address that the client sent.
    Delete,
}

/// Changes the client subnet (ECS) that is sent upstream.
pub struct EcsModifier {
    id: String,
    next: Arc<dyn Resolver>,
    operation: EcsOperation,
}

impl EcsModifier {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, operation: EcsOperation) -> Self {
        Self {
            id: id.into(),
            next,
            operation,
        }
    }
}

/// The address that the client sent along, if any.
pub(crate) fn client_subnet(query: &Message) -> Option<&ClientSubnet> {
    match query.edns.as_ref()?.option(EdnsCode::Subnet) {
        Some(EdnsOption::Subnet(subnet)) => Some(subnet),
        _ => None,
    }
}

fn new_edns() -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    edns
}

fn subnet(address: IpAddr, prefix4: u8, prefix6: u8, at_most: u8) -> EdnsOption {
    let prefix = match address {
        IpAddr::V4(_) => prefix4.min(32),
        IpAddr::V6(_) => prefix6.min(128),
    };
    let network = IpNet::new_assert(address, prefix.min(at_most)).trunc();
    let subnet = ClientSubnet::new(network.addr(), network.prefix_len(), 0);
    EdnsOption::Subnet(subnet)
}

#[async_trait]
impl Resolver for EcsModifier {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let current = client_subnet(query);
        let replacement = match self.operation {
            EcsOperation::Add {
                only_if_missing: true,
                ..
            } if current.is_some() => return self.next.resolve(query, client).await,
            EcsOperation::Add {
                address,
                prefix4,
                prefix6,
                ..
            } => {
                let address = address.unwrap_or(client.source_ip);
                Some(subnet(address, prefix4, prefix6, u8::MAX))
            }
            // Never claim to know more bits than the client sent.
            EcsOperation::Privacy { prefix4, prefix6 } => {
                current.map(|c| subnet(c.addr(), prefix4, prefix6, c.source_prefix()))
            }
            EcsOperation::Delete => None,
        };
        if current.is_none() && replacement.is_none() {
            return self.next.resolve(query, client).await;
        }
        let mut query = query.clone();
        let edns = query.edns.get_or_insert_with(new_edns);
        edns.options_mut().remove(EdnsCode::Subnet);
        if let Some(option) = replacement {
            edns.options_mut().insert(option);
        }
        self.next.resolve(&query, client).await
    }
}

/// Sets or removes an EDNS option in queries.
pub struct EdnsModifier {
    id: String,
    next: Arc<dyn Resolver>,
    code: EdnsCode,
    /// `None` to remove it.
    option: Option<EdnsOption>,
}

impl EdnsModifier {
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        code: u16,
        data: Option<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        let code = EdnsCode::from(code);
        let parse = |data: Vec<u8>| EdnsOption::try_from((code, data.as_slice()));
        let option = data.map(parse).transpose();
        Ok(Self {
            id: id.into(),
            next,
            code,
            option: option.context("invalid data for this option")?,
        })
    }
}

#[async_trait]
impl Resolver for EdnsModifier {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut query = query.clone();
        if let Some(edns) = &mut query.edns {
            edns.options_mut().remove(self.code);
        }
        if let Some(option) = &self.option {
            let edns = query.edns.get_or_insert_with(new_edns);
            edns.options_mut().insert(option.clone());
        }
        self.next.resolve(&query, client).await
    }
}

/// Removes all records that aren't part of the answer itself.
pub struct ResponseMinimize {
    id: String,
    next: Arc<dyn Resolver>,
}

impl ResponseMinimize {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>) -> Self {
        Self {
            id: id.into(),
            next,
        }
    }
}

#[async_trait]
impl Resolver for ResponseMinimize {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut answer = self.next.resolve(query, client).await?;
        if let Some(message) = answer.message_mut() {
            message.authorities.clear();
            message.additionals.clear();
        }
        Ok(answer)
    }
}

/// Reduces an answer to records of the type that was asked for, as if aliases
/// didn't exist.
pub struct ResponseCollapse {
    id: String,
    next: Arc<dyn Resolver>,
    /// The response code if no records are left.
    null_code: ResponseCode,
}

impl ResponseCollapse {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, null_code: ResponseCode) -> Self {
        Self {
            id: id.into(),
            next,
            null_code,
        }
    }
}

#[async_trait]
impl Resolver for ResponseCollapse {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut answer = self.next.resolve(query, client).await?;
        if let (Some(message), Some(question)) = (answer.message_mut(), query.queries.first())
            && message.metadata.response_code == ResponseCode::NoError
        {
            message.answers.retain(|record| {
                record.record_type() == question.query_type()
                    && record.dns_class == question.query_class()
            });
            for record in &mut message.answers {
                record.name = question.name().clone();
            }
            if message.answers.is_empty() {
                *message = policy_reply(query, self.null_code);
            }
        }
        Ok(answer)
    }
}

/// Changes the names in queries, and changes them back in answers.
pub struct Replace {
    id: String,
    next: Arc<dyn Resolver>,
    /// Applied one after the other.
    rules: Vec<(Regex, String)>,
}

impl Replace {
    /// `$1` in a replacement stands for the first group of the expression.
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        rules: Vec<(String, String)>,
    ) -> anyhow::Result<Self> {
        let compile = |(from, to): (String, String)| Ok((name_regex(&from)?, to));
        Ok(Self {
            id: id.into(),
            next,
            rules: rules
                .into_iter()
                .map(compile)
                .collect::<anyhow::Result<_>>()?,
        })
    }
}

/// An expression for names, for which upper and lower case are the same.
pub(crate) fn name_regex(expression: &str) -> anyhow::Result<Regex> {
    let regex = RegexBuilder::new(expression).case_insensitive(true).build();
    regex.with_context(|| format!("invalid regular expression {expression:?}"))
}

#[async_trait]
impl Resolver for Replace {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let Some(old) = query.queries.first().map(|q| q.name().clone()) else {
            return self.next.resolve(query, client).await;
        };
        let old_text = old.to_ascii();
        let mut text = old_text.clone();
        for (from, to) in &self.rules {
            text = from.replace_all(&text, to).into_owned();
        }
        if text == old_text {
            return self.next.resolve(query, client).await;
        }
        let mut new = Name::from_ascii(&text)
            .map_err(|e| ResolveError(format!("{}: invalid name {text:?}: {e}", self.id)))?;
        new.set_fqdn(true);
        let mut changed = query.clone();
        changed.queries[0].set_name(new.clone());
        let mut answer = self.next.resolve(&changed, client).await?;
        if let Some(message) = answer.message_mut() {
            message.queries.clone_from(&query.queries);
            for record in &mut message.answers {
                if record.name == new {
                    record.name = old.clone();
                }
            }
        }
        Ok(answer)
    }
}

/// Sends a query to another resolver if the answer was truncated.
pub struct TruncateRetry {
    id: String,
    next: Arc<dyn Resolver>,
    retry: Arc<dyn Resolver>,
}

impl TruncateRetry {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>, retry: Arc<dyn Resolver>) -> Self {
        Self {
            id: id.into(),
            next,
            retry,
        }
    }
}

#[async_trait]
impl Resolver for TruncateRetry {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let answer = self.next.resolve(query, client).await?;
        if answer.message().is_some_and(|m| m.metadata.truncation) {
            return self.retry.resolve(query, client).await;
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::{A, CNAME};
    use hickory_proto::rr::{RData, Record};
    use rdns_core::reply;

    use super::*;
    use crate::testing::{Fake, a, client};

    #[tokio::test]
    async fn clamps_ttl_and_keeps_the_origin() {
        let next = Fake::new("next");
        next.respond(|query| {
            let mut message = reply(query, ResponseCode::NoError);
            for ttl in [5, 500, 50_000] {
                let name = query.queries[0].name().clone();
                let data = RData::A(A::new(192, 0, 2, 1));
                message.add_answer(Record::from_rdata(name, ttl, data));
            }
            Ok(message)
        });
        let modifier = TtlModifier::new("ttl", next.clone(), None, 300, 3600);
        let answer = modifier.resolve(&a("a."), &client("192.0.2.1", "")).await;
        let answer = answer.unwrap();
        assert!(matches!(answer, Answer::Upstream(_)));
        let answers = &answer.message().unwrap().answers;
        let ttls: Vec<_> = answers.iter().map(|r| r.ttl).collect();
        assert_eq!(ttls, [300, 500, 3600]);

        for (select, expected) in [
            (TtlSelect::Lowest, 5..=5),
            (TtlSelect::Highest, 50_000..=50_000),
            (TtlSelect::Average, 16_835..=16_835),
            (TtlSelect::First, 5..=5),
            (TtlSelect::Last, 50_000..=50_000),
            (TtlSelect::Random, 1..=60_000),
        ] {
            let modifier = TtlModifier::new("ttl", next.clone(), Some(select), 1, 60_000);
            let answer = modifier.resolve(&a("a."), &client("192.0.2.1", "")).await;
            let answer = answer.unwrap().into_message().unwrap();
            let ttl = answer.answers[0].ttl;
            assert!(expected.contains(&ttl), "{select:?}: {ttl}");
            assert!(answer.answers.iter().all(|r| r.ttl == ttl));
        }
    }

    async fn sent(operation: EcsOperation, ecs: Option<(&str, u8)>) -> Option<(String, u8)> {
        let next = Fake::new("next");
        let modifier = EcsModifier::new("ecs", next.clone(), operation);
        let mut query = a("a.");
        if let Some((address, prefix)) = ecs {
            let subnet = ClientSubnet::new(address.parse().unwrap(), prefix, 0);
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
            query.set_edns(edns);
        }
        let client = client("203.0.113.77", "");
        modifier.resolve(&query, &client).await.unwrap();
        // As it looks on the wire.
        let query = Message::from_vec(&next.take()[0].to_vec().unwrap()).unwrap();
        let edns = query.edns?;
        match edns.option(EdnsCode::Subnet)? {
            EdnsOption::Subnet(s) => Some((s.addr().to_string(), s.source_prefix())),
            _ => None,
        }
    }

    #[tokio::test]
    async fn ecs_operations() {
        let privacy = EcsOperation::Privacy {
            prefix4: 16,
            prefix6: 64,
        };
        let some = |address: &str, prefix| Some((address.to_owned(), prefix));
        assert_eq!(sent(privacy, None).await, None);
        assert_eq!(
            sent(privacy, Some(("198.51.100.7", 32))).await,
            some("198.51.0.0", 16)
        );
        assert_eq!(
            sent(privacy, Some(("198.0.0.0", 8))).await,
            some("198.0.0.0", 8)
        );
        assert_eq!(
            sent(privacy, Some(("2001:db8:1:2:3::4", 128))).await,
            some("2001:db8:1:2::", 64)
        );
        assert_eq!(
            sent(EcsOperation::Delete, Some(("198.51.100.7", 32))).await,
            None
        );
        let add = |address| EcsOperation::Add {
            address,
            prefix4: 24,
            prefix6: 48,
            only_if_missing: false,
        };
        assert_eq!(sent(add(None), None).await, some("203.0.113.0", 24));
        assert_eq!(
            sent(add(Some("192.0.2.9".parse().unwrap())), Some(("::1", 128))).await,
            some("192.0.2.0", 24)
        );

        let mut keep = add(None);
        if let EcsOperation::Add {
            only_if_missing, ..
        } = &mut keep
        {
            *only_if_missing = true;
        }
        assert_eq!(sent(keep, None).await, some("203.0.113.0", 24));
        assert_eq!(
            sent(keep, Some(("198.51.100.7", 32))).await,
            some("198.51.100.7", 32)
        );
    }

    #[tokio::test]
    async fn sets_and_removes_options() {
        let next = Fake::new("next");
        let client = client("192.0.2.1", "");
        let set = EdnsModifier::new("e", next.clone(), 65001, Some(vec![1, 2])).unwrap();
        set.resolve(&a("a."), &client).await.unwrap();
        // As it looks on the wire.
        let query = Message::from_vec(&next.take()[0].to_vec().unwrap()).unwrap();
        let code = EdnsCode::from(65001);
        let option = query.edns.as_ref().unwrap().option(code).unwrap();
        assert_eq!(*option, EdnsOption::Unknown(65001, vec![1, 2]));
        let remove = EdnsModifier::new("e", next.clone(), 65001, None).unwrap();
        remove.resolve(&query, &client).await.unwrap();
        assert!(next.take()[0].edns.as_ref().unwrap().option(code).is_none());
        assert!(EdnsModifier::new("e", next, 8, Some(vec![9])).is_err());
    }

    /// `alias.` as an alias of `target.` with an address, and more.
    fn chain(query: &Message) -> Message {
        let target = Name::from_ascii("target.").unwrap();
        let mut message = reply(query, ResponseCode::NoError);
        let name = query.queries[0].name().clone();
        let address = || RData::A(A::new(192, 0, 2, 1));
        message.answers = vec![
            Record::from_rdata(name, 60, RData::CNAME(CNAME(target.clone()))),
            Record::from_rdata(target.clone(), 60, address()),
        ];
        message.authorities = vec![Record::from_rdata(target.clone(), 60, address())];
        message.additionals = vec![Record::from_rdata(target, 60, address())];
        message
    }

    #[tokio::test]
    async fn minimizes_and_collapses() {
        let next = Fake::new("next");
        next.respond(|query| Ok(chain(query)));
        let client = client("192.0.2.1", "");
        let minimize = ResponseMinimize::new("m", next.clone());
        let answer = minimize.resolve(&a("alias."), &client).await.unwrap();
        let message = answer.into_message().unwrap();
        assert_eq!(message.answers.len(), 2);
        assert!(message.authorities.is_empty() && message.additionals.is_empty());

        let collapse = ResponseCollapse::new("c", next, ResponseCode::NXDomain);
        let answer = collapse.resolve(&a("alias."), &client).await.unwrap();
        let message = answer.into_message().unwrap();
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].name.to_ascii(), "alias.");
        let mail = crate::testing::query("alias.", hickory_proto::rr::RecordType::MX);
        let answer = collapse.resolve(&mail, &client).await.unwrap();
        let message = answer.into_message().unwrap();
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert!(message.answers.is_empty());
    }

    #[tokio::test]
    async fn replaces_names_both_ways() {
        let next = Fake::new("next");
        next.respond(|query| Ok(chain(query)));
        let rules = [(r"^(.*)\.test\.$", "$1.example.com."), ("x", "y")];
        let rules = rules.map(|(from, to)| (from.to_owned(), to.to_owned()));
        let replace = Replace::new("r", next.clone(), rules.into()).unwrap();
        let client = client("192.0.2.1", "");
        let answer = replace.resolve(&a("Ax.TEST."), &client).await.unwrap();
        let sent = next.take().remove(0);
        assert_eq!(sent.queries[0].name().to_ascii(), "Ay.eyample.com.");
        let message = answer.into_message().unwrap();
        assert_eq!(message.queries[0].name().to_ascii(), "Ax.TEST.");
        assert_eq!(message.answers[0].name.to_ascii(), "Ax.TEST.");
        assert_eq!(message.answers[1].name.to_ascii(), "target.");
        replace.resolve(&a("other."), &client).await.unwrap();
        assert_eq!(next.take()[0].queries[0].name().to_ascii(), "other.");
        assert!(Replace::new("r", next, vec![("(".into(), String::new())]).is_err());
    }

    #[tokio::test]
    async fn retries_truncated_answers() {
        let (next, retry) = (Fake::new("next"), Fake::new("retry"));
        let group = TruncateRetry::new("t", next.clone(), retry.clone());
        let client = client("192.0.2.1", "");
        group.resolve(&a("a."), &client).await.unwrap();
        assert!(retry.take().is_empty());
        next.respond(|query| {
            let mut message = reply(query, ResponseCode::NoError);
            message.metadata.truncation = true;
            Ok(message)
        });
        let answer = group.resolve(&a("a."), &client).await.unwrap();
        assert!(!answer.message().unwrap().metadata.truncation);
        assert_eq!(retry.take().len(), 1);
    }
}
