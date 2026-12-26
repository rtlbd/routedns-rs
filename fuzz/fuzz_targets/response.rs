//! An answer of an upstream server, through groups that read and change
//! answers.
#![no_main]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, Mutex};

use async_trait::async_trait;
use hickory_proto::op::{Edns, Message, ResponseCode};
use libfuzzer_sys::fuzz_target;
use rdns_cache::{Backend, Cache, Options, Shuffle};
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer, pad};
use rdns_groups::{ResponseCollapse, ResponseMinimize, TtlModifier, TtlSelect};
use rdns_lua::{Script, ScriptOptions};
use tokio::runtime::Runtime;

const SCRIPT: &str = r#"
function Resolve(msg, ci)
    local answer, err = Resolvers[1]:resolve(msg, ci)
    if err or not answer then return answer, err end
    for _, part in ipairs({ "answer", "ns", "extra" }) do
        local records = {}
        for i, rr in ipairs(answer[part]) do records[i] = rr end
        answer[part] = records
    end
    return answer
end
"#;

/// The upstream server.
#[derive(Default)]
struct Fixed(Mutex<Option<Message>>);

#[async_trait]
impl Resolver for Fixed {
    fn id(&self) -> &str {
        "fixed"
    }

    async fn resolve(&self, _: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        let answer = self.0.lock().unwrap().clone().unwrap();
        Ok(Answer::Upstream(UpstreamAnswer::new(answer)))
    }
}

struct Setup {
    runtime: Runtime,
    upstream: Arc<Fixed>,
    resolvers: Vec<Arc<dyn Resolver>>,
}

static SETUP: LazyLock<Setup> = LazyLock::new(|| {
    let runtime = Runtime::new().unwrap();
    let _guard = runtime.enter();
    let upstream = Arc::new(Fixed::default());
    let ttl = TtlModifier::new("ttl", upstream.clone(), Some(TtlSelect::Average), 10, 3600);
    let ttl: Arc<dyn Resolver> = Arc::new(ttl);
    let options = Options {
        backend: Backend::Memory {
            capacity: Some(10),
            file: None,
        },
        negative_ttl: 60,
        rcode_max_ttl: HashMap::new(),
        prefetch_trigger: 0,
        prefetch_eligible: 0,
        shuffle: Some(Shuffle::RoundRobin),
        harden_below_nxdomain: true,
        flush_query: None,
    };
    let cache = Cache::new("cache", ttl.clone(), options, &Metrics::default()).unwrap();
    let options = ScriptOptions {
        script: SCRIPT.into(),
        concurrency: 1,
        sandbox: true,
    };
    let resolvers: Vec<Arc<dyn Resolver>> = vec![
        Arc::new(cache),
        Arc::new(Script::new("script", options, vec![ttl.clone()]).unwrap()),
        Arc::new(ResponseMinimize::new("minimize", ttl.clone())),
        Arc::new(ResponseCollapse::new("collapse", ttl, ResponseCode::NXDomain)),
    ];
    Setup {
        runtime,
        upstream,
        resolvers,
    }
});

fuzz_target!(|data: &[u8]| {
    let Ok(response) = Message::from_vec(data) else {
        return;
    };
    let mut query = Message::query();
    query.queries.clone_from(&response.queries);
    query.edns = Some(Edns::new());
    let client = ClientInfo {
        source_ip: Ipv4Addr::LOCALHOST.into(),
        tenant: None,
        listener: "fuzz".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
    };
    *SETUP.upstream.0.lock().unwrap() = Some(response);
    for resolver in &SETUP.resolvers {
        // The second time, the answer is in the cache.
        for _ in 0..2 {
            let answer = SETUP.runtime.block_on(resolver.resolve(&query, &client));
            let Some(mut answer) = answer.ok().and_then(Answer::into_message) else {
                continue;
            };
            pad(&mut answer, 468);
            if let Ok(wire) = answer.to_vec() {
                Message::from_vec(&wire).expect("clients can read the answer");
            }
        }
    }
});
