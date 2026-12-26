use std::sync::Mutex;

use hickory_proto::op::{Edns, Query};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::rdata::{A, CNAME};
use rdns_core::reply;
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

fn options() -> Options {
    Options {
        backend: Backend::Memory {
            capacity: Some(100),
            file: None,
        },
        negative_ttl: 300,
        rcode_max_ttl: [(ResponseCode::ServFail, 60), (ResponseCode::NXDomain, 300)].into(),
        prefetch_trigger: 10,
        prefetch_eligible: 10,
        shuffle: None,
        harden_below_nxdomain: false,
        flush_query: None,
    }
}

fn client() -> ClientInfo {
    ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        tenant: None,
        listener: "test".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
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
    Setup {
        cache: Cache::new("c", upstream.clone(), options(), &metrics).unwrap(),
        upstream,
        metrics,
    }
}

impl Setup {
    async fn ask(&self, query: &Message) -> Message {
        let answer = self.cache.resolve(query, &client()).await.unwrap();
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
    assert!(s.cache.inner.flights.is_empty());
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
    let client = client();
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

/// Like [`setup`], with other options.
fn setup_with(
    change: impl FnOnce(&mut Options),
    respond: impl Fn(&Message) -> Answer + Send + Sync + 'static,
) -> Setup {
    let mut options = options();
    change(&mut options);
    let mut s = setup(respond);
    s.cache = Cache::new("c", s.upstream.clone(), options, &s.metrics).unwrap();
    s
}

/// An alias and three addresses.
fn addresses(query: &Message) -> Answer {
    let mut message = reply(query, ResponseCode::NoError);
    let name = query.queries[0].name().clone();
    let alias = RData::CNAME(CNAME(name.clone()));
    let addresses = (1..=3).map(|last| RData::A(A::new(192, 0, 2, last)));
    for data in std::iter::once(alias).chain(addresses) {
        message.add_answer(Record::from_rdata(name.clone(), 600, data));
    }
    Answer::Upstream(UpstreamAnswer::new(message))
}

#[tokio::test]
async fn changes_the_order_of_addresses() {
    let order = |message: Message| -> Vec<u8> {
        assert!(matches!(message.answers[0].data, RData::CNAME(_)));
        let last = |r: &Record| match r.data {
            RData::A(a) => a.0.octets()[3],
            _ => panic!("not an address"),
        };
        message.answers[1..].iter().map(last).collect()
    };
    let s = setup_with(|o| o.shuffle = Some(Shuffle::RoundRobin), addresses);
    let (a, b) = (query("a."), query("b."));
    s.ask(&a).await;
    s.ask(&b).await;
    for expected in [[3, 1, 2], [2, 3, 1], [1, 2, 3], [3, 1, 2]] {
        // Other names don't use up a turn.
        for query in [&a, &b] {
            assert_eq!(order(s.ask(query).await), expected);
        }
    }
    let s = setup_with(|o| o.shuffle = Some(Shuffle::Random), addresses);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        seen.insert(order(s.ask(&a).await));
    }
    assert_eq!(seen.len(), 6);
    assert_eq!(s.upstream_queries(), 1);
}

#[tokio::test]
async fn nothing_exists_below_a_missing_name() {
    let respond = |q: &Message| {
        let name = q.queries[0].name().to_ascii();
        let mut result = match name.as_str() {
            "exists.test." => answer(q, ResponseCode::NoError, &[600]),
            _ => answer(q, ResponseCode::NXDomain, &[]),
        };
        if name == "alias.test." {
            let alias = addresses(q).into_message().unwrap().answers.remove(0);
            result.message_mut().unwrap().add_answer(alias);
        }
        result
    };
    for harden in [true, false] {
        let s = setup_with(|o| o.harden_below_nxdomain = harden, respond);
        for name in ["missing.test.", "exists.test.", "alias.test."] {
            s.ask(&query(name)).await;
        }
        let below = query("a.b.Missing.test.");
        let message = s.ask(&below).await;
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(message.queries, below.queries);
        assert_eq!(s.upstream_queries(), if harden { 3 } else { 4 });
        let before = s.upstream_queries();
        s.ask(&query("a.exists.test.")).await;
        s.ask(&query("a.alias.test.")).await;
        assert_eq!(s.upstream_queries(), before + 2);
    }
}

#[tokio::test]
async fn a_query_removes_all_answers() {
    let flush = Name::from_ascii("flush.test.").unwrap();
    let s = setup_with(|o| o.flush_query = Some(flush), addresses);
    for _ in 0..2 {
        s.ask(&query("a.")).await;
        s.ask(&query("a.")).await;
        let message = s.ask(&query("Flush.test.")).await;
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
    }
    assert_eq!(s.upstream_queries(), 2);
}

#[tokio::test]
async fn answers_survive_in_a_file() {
    let path = std::env::temp_dir().join(format!("rdns-test-cache-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = CacheFile {
        path: path.clone(),
        save_interval: None,
    };
    let start = async || {
        let backend = Backend::Memory {
            capacity: None,
            file: Some(file.clone()),
        };
        let s = setup_with(|o| o.backend = backend, addresses);
        let cache = Arc::new(s.cache);
        cache.clone().start().await.unwrap();
        (cache, s.upstream)
    };
    let mut variants = vec![query("a."), query("b.test.")];
    for address in ["192.0.2.0", "2001:db8::"] {
        let mut subnet = query("a.");
        subnet.metadata.checking_disabled = true;
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        let option = ClientSubnet::new(address.parse().unwrap(), 24, 0);
        edns.options_mut().insert(EdnsOption::Subnet(option));
        subnet.set_edns(edns);
        variants.push(subnet);
    }
    let client = client();
    for expected in [variants.len(), 0] {
        let (cache, upstream) = start().await;
        for variant in &variants {
            let answer = cache.resolve(variant, &client).await.unwrap();
            assert_eq!(answer.message().unwrap().answers.len(), 4);
        }
        assert_eq!(*upstream.queries.lock().unwrap(), expected);
        cache.stop().await;
    }
    // Something else must not keep the server from starting.
    std::fs::write(&path, b"rdns-cache-1\n\0\0\0\x09x").unwrap();
    let (cache, upstream) = start().await;
    cache.resolve(&variants[0], &client).await.unwrap();
    assert_eq!(*upstream.queries.lock().unwrap(), 1);
    std::fs::remove_file(&path).unwrap();
}

#[tokio::test(start_paused = true)]
async fn dedup_shares_answers_but_keeps_none() {
    let s = slow_setup(SECOND, addresses);
    let dedup = RequestDedup::new("d", s.upstream.clone());
    let (client, query) = (client(), query("a."));
    let ask = || dedup.resolve(&query, &client);
    let (first, second) = tokio::join!(ask(), ask());
    for answer in [first, second] {
        assert_eq!(answer.unwrap().message().unwrap().answers.len(), 4);
    }
    assert_eq!(s.upstream_queries(), 1);
    ask().await.unwrap();
    assert_eq!(s.upstream_queries(), 2);
}

#[tokio::test(start_paused = true)]
async fn prefetch_repeats_popular_queries() {
    let s = setup(|q| answer(q, ResponseCode::NoError, &[100]));
    let options = PrefetchOptions {
        window: SECOND * 250,
        threshold: 3,
        counted: None,
        max_items: Some(1),
    };
    let prefetch = Prefetch::new("p", s.upstream.clone(), options);
    let client = client();
    let ask = async |name| {
        prefetch.resolve(&query(name), &client).await.unwrap();
    };
    for _ in 0..2 {
        ask("a.").await;
        ask("rare.").await;
    }
    tokio::time::sleep(SECOND * 101).await;
    assert_eq!(s.upstream_queries(), 4);
    ask("a.").await;
    ask("a.").await;
    // There is only room for one.
    ask("rare.").await;
    assert_eq!(s.upstream_queries(), 7);
    tokio::time::sleep(SECOND * 201).await;
    assert_eq!(s.upstream_queries(), 9);
    // Nobody wants it anymore.
    tokio::time::sleep(SECOND * 1000).await;
    assert_eq!(s.upstream_queries(), 9);
    assert!(prefetch.inner.popular.lock().unwrap().is_empty());
}
