//! Turns a configuration into listeners connected to resolvers.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use hickory_proto::op::ResponseCode;
use rdns_core::{Resolver, StaticResponder};

use crate::config::{Config, Group, Protocol};
use crate::tcp::TcpListener;

/// Validates the configuration and builds everything it describes, without
/// opening any socket.
pub fn build(config: Config) -> anyhow::Result<Vec<TcpListener>> {
    ensure!(!config.listeners.is_empty(), "no listeners are configured");

    let mut resolvers: BTreeMap<String, Arc<dyn Resolver>> = BTreeMap::new();
    for (id, group) in config.groups {
        let resolver = build_group(&id, group).with_context(|| format!("group {id:?}"))?;
        resolvers.insert(id, resolver);
    }

    let mut listeners = Vec::new();
    for (id, listener) in config.listeners {
        let Some(resolver) = resolvers.get(&listener.resolver) else {
            bail!(
                "listener {id:?} uses resolver {:?}, which doesn't exist",
                listener.resolver
            );
        };
        match listener.protocol {
            Protocol::Tcp => listeners.push(TcpListener {
                id: id.into(),
                address: listener.address,
                resolver: resolver.clone(),
                allowed_net: listener.allowed_net,
                proxy_protocol: listener.proxy_protocol,
                limits: Default::default(),
            }),
        }
    }
    Ok(listeners)
}

fn build_group(id: &str, group: Group) -> anyhow::Result<Arc<dyn Resolver>> {
    match group {
        Group::StaticResponder { rcode } => {
            // Higher codes only exist in EDNS, which this group doesn't send.
            ensure!(rcode <= 15, "rcode {rcode} is not between 0 and 15");
            Ok(Arc::new(StaticResponder::new(
                id,
                ResponseCode::from_low(rcode),
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(text: &str) -> String {
        let config = Config::parse(text).unwrap();
        format!("{:#}", build(config).err().expect("must be rejected"))
    }

    #[test]
    fn rejects_inconsistent_configuration() {
        let listener = r#"
            [listeners.a]
            address = "127.0.0.1:0"
            protocol = "tcp"
            resolver = "b"
        "#;
        assert!(error("").contains("no listeners"));
        assert!(error(listener).contains("doesn't exist"));
        let group = "[groups.b]\ntype = \"static-responder\"\nrcode = 16";
        assert!(error(&format!("{listener}\n{group}")).contains("rcode 16"));
    }
}
