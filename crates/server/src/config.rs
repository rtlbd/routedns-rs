//! The configuration file. It uses the TOML layout of RouteDNS, but a key or
//! type that isn't supported is an error instead of being silently ignored.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use anyhow::Context;
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub listeners: BTreeMap<String, Listener>,
    #[serde(default)]
    pub groups: BTreeMap<String, Group>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Listener {
    pub address: SocketAddr,
    pub protocol: Protocol,
    pub resolver: String,
    /// Clients that may send queries. Empty means everyone.
    #[serde(default)]
    pub allowed_net: Vec<IpNet>,
    /// Require a PROXY protocol header on every connection.
    #[serde(default)]
    pub proxy_protocol: bool,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Tcp,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Group {
    StaticResponder {
        #[serde(default)]
        rcode: u8,
    },
}

impl Config {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        toml::from_str(text).context("invalid configuration")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        [listeners.local-tcp]
        address = "0.0.0.0:5301"
        protocol = "tcp"
        resolver = "refused"
        allowed-net = ["0.0.0.0/0", "::/0"]
        proxy-protocol = true

        [groups.refused]
        type = "static-responder"
        rcode = 5
    "#;

    #[test]
    fn accepts_routedns_layout() {
        let config = Config::parse(VALID).unwrap();
        assert!(config.listeners["local-tcp"].proxy_protocol);
        assert!(matches!(
            config.groups["refused"],
            Group::StaticResponder { rcode: 5 }
        ));
    }

    #[test]
    fn rejects_unknown_keys_everywhere() {
        for (from, to) in [
            ("[groups.refused]", "[unknown]\n[groups.refused]"),
            ("proxy-protocol", "proxy-protocl"),
            ("rcode = 5", "rcode = 5\nrcod = 5"),
            ("static-responder", "no-such-type"),
            ("\"tcp\"", "\"carrier-pigeon\""),
        ] {
            let text = VALID.replacen(from, to, 1);
            assert_ne!(text, VALID);
            assert!(Config::parse(&text).is_err(), "accepted {to:?}");
        }
    }
}
