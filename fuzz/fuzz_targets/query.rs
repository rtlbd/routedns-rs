//! A query of a client, through groups that read and change queries.
#![no_main]

use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock};

use hickory_proto::op::Message;
use libfuzzer_sys::fuzz_target;
use rdns_core::{ClientInfo, Resolver, TenantId, pad};
use routedns_rs::config::Config;
use routedns_rs::pipeline::build;
use tokio::runtime::Runtime;

const CONFIG: &str = include_str!("query.toml");

static RESOLVER: LazyLock<(Runtime, Arc<dyn Resolver>)> = LazyLock::new(|| {
    let runtime = Runtime::new().unwrap();
    let pipeline = build(Config::parse(CONFIG).unwrap()).unwrap();
    for service in &pipeline.services {
        runtime.block_on(service.clone().start()).unwrap();
    }
    (runtime, pipeline.listeners[0].resolver.clone())
});

fuzz_target!(|data: &[u8]| {
    let Ok(query) = Message::from_vec(data) else {
        return;
    };
    let client = ClientInfo {
        source_ip: Ipv4Addr::LOCALHOST.into(),
        tenant: TenantId::new("acme"),
        listener: "fuzz".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
    };
    let (runtime, resolver) = &*RESOLVER;
    // An error is an answer as well: the client gets SERVFAIL.
    let Ok(answer) = runtime.block_on(resolver.resolve(&query, &client)) else {
        return;
    };
    let Some(mut answer) = answer.into_message() else {
        return;
    };
    pad(&mut answer, 468);
    if let Ok(wire) = answer.to_vec() {
        assert!(answer.edns.is_none() || wire.len() % 468 == 0 || wire.len() > 65_000);
        Message::from_vec(&wire).expect("clients can read the answer");
    }
});
