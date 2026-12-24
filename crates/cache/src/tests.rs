use std::sync::Mutex;

use hickory_proto::op::{Edns, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::ClientSubnet;
use hickory_proto::rr::{Name, RData, Record};
use rdns_core::{policy_reply, reply};
use tokio::time::advance;

use super::*;

type Respond = dyn Fn(&Message) -> Answer + Send + Sync;

struct Upstream {
    queries: Mutex<usize>,
    respond: Box<Respond>,
    delay: Duration,
}

#[async_trait]
impl Resolver for Upstream {
    fn id(&self) -> &str {
        "upstream"
    }

    async fn resolve(&self, query: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        *self.queries.lock().unwrap() += 1;
        tokio::time::sleep(self.delay).await;
        Ok((self.respond)(query))
    }
}

struct Setup {
    cache: Cache,
    upstream: Arc<Upstream>,
    metrics: Metrics,
}

fn setup(respond: impl Fn(&Message) -> Answer + Send + Sync + 'static) -> Setup {
    slow_setup(Duration::ZERO, respond)
}

fn slow_setup(
    delay: Duration,
    respond: impl Fn(&Message) -> Answer + Send + Sync + 'static,
) -> Setup {
    let upstream = Arc::new(Upstream {
        queries: Mutex::default(),
        respond: Box::new(respond),
        delay,
    });
    let metrics = Metrics::default();
    let options = Options {
        backend: Backend::Memory(Some(100)),
        negative_ttl: 300,
        rcode_max_ttl: [(ResponseCode::ServFail, 60), (ResponseCode::NXDomain, 300)].into(),
        prefetch_trigger: 10,
        prefetch_eligible: 10,
    };
    Setup {
        cache: Cache::new("c", upstream.clone(), options, &metrics).unwrap(),
        upstream,
        metrics,
    }
}

impl Setup {
    async fn ask(&self, query: &Message) -> Message {
        let client = ClientInfo {
            source_ip: "192.0.2.1".parse().unwrap(),
            tenant: None,
            listener: "test".into(),
        };
        let answer = self.cache.resolve(query, &client).await.unwrap();
        answer.into_message().unwrap()
    }

    fn upstream_queries(&self) -> usize {
        *self.upstream.queries.lock().unwrap()
    }

    /// Whether the answer is still cached after this many seconds, and not
    /// one second later.
    async fn assert_lifetime(&self, seconds: u64) {
        let query = query("a.");
        self.ask(&query).await;
        advance(Duration::from_secs(seconds - 1)).await;
        self.ask(&query).await;
        assert_eq!(self.upstream_queries(), 1);
        advance(Duration::from_secs(1)).await;
        self.ask(&query).await;
        assert_eq!(self.upstream_queries(), 2);
    }
}

fn query(name: &str) -> Message {
    let mut message = Message::query();
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message
}

fn answer(query: &Message, code: ResponseCode, ttls: &[u32]) -> Answer {
    let mut message = reply(query, code);
    for ttl in ttls {
        let name = query.queries[0].name().clone();
        let data = RData::A(A::new(192, 0, 2, 1));
        message.add_answer(Record::from_rdata(name, *ttl, data));
    }
    Answer::Upstream(UpstreamAnswer::new(message))
}

#[tokio::test(start_paused = true)]
async fn serves_from_memory_until_the_lowest_ttl() {
    let s = setup(|q| answer(q, ResponseCode::NoError, &[600, 100]));
    let mut first = query("Example.com.");
    first.metadata.id = 1;
    s.ask(&first).await;
    advance(Duration::from_secs(40)).await;

    let mut second = query("eXample.COM.");
    second.metadata.id = 2;
    let message = s.ask(&second).await;
    assert_eq!(message.metadata.id, 2);
    assert_eq!(message.queries[0].name().to_ascii(), "eXample.COM.");
    let ttls: Vec<_> = message.answers.iter().map(|r| r.ttl).collect();
    assert_eq!(ttls, [560, 60]);
    assert_eq!(s.upstream_queries(), 1);
    assert_eq!(s.metrics.counter("cache.c.hit").get(), 1);
    assert_eq!(s.metrics.counter("cache.c.miss").get(), 1);

    advance(Duration::from_secs(60)).await;
    s.ask(&first).await;
    assert_eq!(s.upstream_queries(), 2);
}

#[tokio::test(start_paused = true)]
async fn lifetimes_by_response_code() {
    let empty = setup(|q| answer(q, ResponseCode::NoError, &[]));
    empty.assert_lifetime(300).await;
    let nxdomain = setup(|q| answer(q, ResponseCode::NXDomain, &[1800]));
    nxdomain.assert_lifetime(300).await;
    let nxdomain = setup(|q| answer(q, ResponseCode::NXDomain, &[50]));
    nxdomain.assert_lifetime(50).await;
    let servfail = setup(|q| answer(q, ResponseCode::ServFail, &[]));
    servfail.assert_lifetime(60).await;
}

#[tokio::test]
async fn never_keeps_policy_answers_or_short_ones() {
    let policy = setup(|q| Answer::Policy(policy_reply(q, ResponseCode::Refused)));
    let zero = setup(|q| answer(q, ResponseCode::NoError, &[0]));
    let truncated = setup(|q| {
        let mut answer = answer(q, ResponseCode::NoError, &[600]);
        answer.message_mut().unwrap().metadata.truncation = true;
        answer
    });
    for s in [policy, zero, truncated] {
        s.ask(&query("a.")).await;
        s.ask(&query("a.")).await;
        assert_eq!(s.upstream_queries(), 2);
    }
}

#[tokio::test]
async fn keeps_different_questions_apart() {
    let s = setup(|q| answer(q, ResponseCode::NoError, &[600]));
    let mut variants = vec![query("a."), query("b.a.")];
    let mut other_type = query("a.");
    other_type.queries[0].set_query_type(RecordType::AAAA);
    variants.push(other_type);
    let mut dnssec = query("a.");
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    dnssec.set_edns(edns);
    variants.push(dnssec);
    let mut unchecked = query("a.");
    unchecked.metadata.checking_disabled = true;
    variants.push(unchecked);
    for address in ["192.0.2.0", "198.51.100.0"] {
        let mut subnet = query("a.");
        let mut edns = Edns::new();
        let option = ClientSubnet::new(address.parse().unwrap(), 24, 0);
        edns.options_mut().insert(EdnsOption::Subnet(option));
        subnet.set_edns(edns);
        variants.push(subnet);
    }
    for _ in 0..2 {
        for variant in &variants {
            s.ask(variant).await;
        }
        assert_eq!(s.upstream_queries(), variants.len());
    }
}

#[tokio::test]
async fn respects_the_capacity() {
    let s = setup(|q| answer(q, ResponseCode::NoError, &[600]));
    for i in 0..1000 {
        s.ask(&query(&format!("n{i}."))).await;
    }
    let Store::Memory(entries) = &s.cache.inner.store else {
        panic!("not in memory");
    };
    entries.run_pending_tasks();
    assert!(entries.entry_count() <= 100);
}

const SECOND: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn equal_queries_share_an_answer() {
    let s = slow_setup(SECOND, |q| answer(q, ResponseCode::NoError, &[600]));
    let mut other = query("A.example.");
    other.metadata.id = 9;
    let (first, second, different) = (query("a.example."), other, query("b.example."));
    let (_, message, _) = tokio::join!(s.ask(&first), s.ask(&second), s.ask(&different));
    assert_eq!(message.metadata.id, 9);
    assert_eq!(message.queries, second.queries);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(s.upstream_queries(), 2);
    assert!(s.cache.inner.in_flight.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn policy_answers_are_not_shared() {
    let s = slow_setup(SECOND, |q| {
        Answer::Policy(policy_reply(q, ResponseCode::Refused))
    });
    let query = query("a.");
    tokio::join!(s.ask(&query), s.ask(&query), s.ask(&query));
    assert_eq!(s.upstream_queries(), 3);
}

#[tokio::test(start_paused = true)]
async fn an_answer_is_kept_when_the_client_leaves() {
    let s = slow_setup(SECOND, |q| answer(q, ResponseCode::NoError, &[600]));
    let query = query("a.");
    let asked = tokio::time::timeout(SECOND / 2, s.ask(&query)).await;
    assert!(asked.is_err());
    tokio::time::sleep(SECOND).await;
    s.ask(&query).await;
    assert_eq!(s.upstream_queries(), 1);
    assert_eq!(s.metrics.counter("cache.c.hit").get(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_panic_does_not_block_the_name() {
    let s = setup(|_| panic!("on purpose"));
    let client = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        tenant: None,
        listener: "test".into(),
    };
    for _ in 0..2 {
        assert!(s.cache.resolve(&query("a."), &client).await.is_err());
    }
    assert_eq!(s.upstream_queries(), 2);
}

#[tokio::test(start_paused = true)]
async fn refreshes_popular_answers_before_they_expire() {
    let s = slow_setup(SECOND, |q| answer(q, ResponseCode::NoError, &[100]));
    let query = query("a.");
    s.ask(&query).await;
    advance(SECOND * 89).await;
    s.ask(&query).await;
    assert_eq!(s.upstream_queries(), 1);
    advance(SECOND * 2).await;
    // Both get the old answer at once, and only one query is sent.
    for _ in 0..2 {
        assert_eq!(s.ask(&query).await.answers[0].ttl, 9);
    }
    tokio::time::sleep(SECOND * 2).await;
    assert_eq!(s.upstream_queries(), 2);
    assert_eq!(s.metrics.counter("cache.c.prefetch").get(), 1);
    assert_eq!(s.ask(&query).await.answers[0].ttl, 99);
}

#[tokio::test(start_paused = true)]
async fn a_failed_refresh_keeps_the_old_answer() {
    let asked = Mutex::new(0);
    let s = setup(move |q| {
        let mut asked = asked.lock().unwrap();
        *asked += 1;
        match *asked {
            1 => answer(q, ResponseCode::NoError, &[100]),
            _ => answer(q, ResponseCode::ServFail, &[]),
        }
    });
    let query = query("a.");
    s.ask(&query).await;
    advance(SECOND * 95).await;
    s.ask(&query).await;
    tokio::time::sleep(SECOND).await;
    assert_eq!(s.upstream_queries(), 2);
    let message = s.ask(&query).await;
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test(start_paused = true)]
async fn short_answers_are_not_refreshed() {
    let s = setup(|q| answer(q, ResponseCode::NoError, &[10]));
    let query = query("a.");
    s.ask(&query).await;
    advance(SECOND * 5).await;
    s.ask(&query).await;
    tokio::time::sleep(SECOND).await;
    assert_eq!(s.upstream_queries(), 1);
}
