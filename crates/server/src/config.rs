//! The configuration file. It uses the TOML layout of RouteDNS, but a key or
//! type that isn't supported is an error instead of being silently ignored.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use anyhow::Context;
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub listeners: BTreeMap<String, Listener>,
    #[serde(default)]
    pub resolvers: BTreeMap<String, Upstream>,
    #[serde(default)]
    pub groups: BTreeMap<String, Group>,
    #[serde(default)]
    pub routers: BTreeMap<String, Router>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "protocol",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum Listener {
    Udp {
        address: SocketAddr,
        resolver: String,
        #[serde(default)]
        allowed_net: Vec<IpNet>,
    },
    Tcp {
        address: SocketAddr,
        resolver: String,
        /// Clients that may send queries. Empty means everyone.
        #[serde(default)]
        allowed_net: Vec<IpNet>,
        /// Require a PROXY protocol header on every connection.
        #[serde(default)]
        proxy_protocol: bool,
    },
    Dot {
        address: SocketAddr,
        resolver: String,
        #[serde(default)]
        allowed_net: Vec<IpNet>,
        #[serde(default)]
        proxy_protocol: bool,
        server_crt: PathBuf,
        server_key: PathBuf,
        /// Require client certificates that are signed by `ca`.
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
    },
    Doh {
        address: SocketAddr,
        resolver: String,
        #[serde(default)]
        allowed_net: Vec<IpNet>,
        #[serde(default)]
        proxy_protocol: bool,
        /// With QUIC it is HTTP/3, or else HTTP/1.1 and HTTP/2.
        #[serde(default)]
        transport: HttpTransport,
        /// Plain HTTP, for use behind a reverse proxy.
        #[serde(default)]
        no_tls: bool,
        server_crt: Option<PathBuf>,
        server_key: Option<PathBuf>,
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
        #[serde(default)]
        frontend: Frontend,
    },
    Doq {
        address: SocketAddr,
        resolver: String,
        #[serde(default)]
        allowed_net: Vec<IpNet>,
        server_crt: PathBuf,
        server_key: PathBuf,
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
    },
    /// Metrics over HTTP, or HTTPS if there is a certificate.
    Admin {
        address: SocketAddr,
        #[serde(default)]
        allowed_net: Vec<IpNet>,
        server_crt: Option<PathBuf>,
        server_key: Option<PathBuf>,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpTransport {
    #[default]
    Tcp,
    Quic,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Frontend {
    /// Reverse proxies whose `X-Forwarded-For` header is believed.
    pub trusted_proxy: Option<IpNet>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Upstream {
    /// Host and optional port, or a URL for HTTPS.
    pub address: String,
    pub protocol: UpstreamProtocol,
    /// Name to verify in the certificate, if it isn't the host.
    pub server_name: Option<String>,
    /// Certificates to trust instead of those of the system.
    pub ca: Option<PathBuf>,
    /// Certificate and key to show to the server.
    pub client_crt: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// Address to use instead of looking up the host.
    pub bootstrap_address: Option<IpAddr>,
    /// Only for HTTPS. With QUIC it is HTTP/3.
    pub transport: Option<HttpTransport>,
    pub doh: Option<Doh>,
    /// The longest response to ask for. Only for UDP.
    pub edns0_udp_size: Option<u16>,
    /// In seconds.
    pub query_timeout: Option<u64>,
    /// Send queries along with the handshake, if possible. Only for QUIC.
    #[serde(default, rename = "enable-0rtt")]
    pub enable_0rtt: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Doh {
    #[serde(default)]
    pub method: HttpMethod,
    /// In seconds.
    pub idle_timeout: Option<u64>,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    #[default]
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

/// The `resolvers` of a group that uses exactly one.
#[derive(Debug, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct Next(pub String);

impl TryFrom<Vec<String>> for Next {
    type Error = &'static str;

    fn try_from(resolvers: Vec<String>) -> Result<Self, Self::Error> {
        let [resolver] = <[String; 1]>::try_from(resolvers)
            .map_err(|_| "resolvers must contain exactly one resolver")?;
        Ok(Self(resolver))
    }
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum Group {
    StaticResponder {
        #[serde(default)]
        rcode: u8,
    },
    RateLimiter {
        resolvers: Next,
        limit_resolver: Option<String>,
        requests: u32,
        #[serde(default = "default_ip_window")]
        window: u64,
        #[serde(default = "default_ip_prefix4")]
        prefix4: u8,
        #[serde(default = "default_ip_prefix6")]
        prefix6: u8,
    },
    TenantRateLimiter {
        resolvers: Next,
        limit_resolver: Option<String>,
        requests: u32,
        #[serde(default = "default_tenant_window")]
        window: u64,
    },
    #[serde(rename = "blocklist-v2")]
    Blocklist {
        resolvers: Next,
        blocklist_resolver: Option<String>,
        #[serde(default)]
        blocklist_refresh: u64,
        #[serde(default)]
        blocklist_source: Vec<List>,
        /// Rules in the configuration itself.
        #[serde(default)]
        blocklist: Vec<String>,
        #[serde(default)]
        blocklist_format: ListFormat,
    },
    Cache {
        resolvers: Next,
        #[serde(default = "default_negative_ttl")]
        cache_negative_ttl: u32,
        /// By number of the response code.
        #[serde(default)]
        cache_rcode_max_ttl: BTreeMap<String, u32>,
        /// Refresh answers that are used when they have fewer seconds left.
        #[serde(default)]
        cache_prefetch_trigger: u32,
        /// But not those that lasted no longer than this to begin with.
        #[serde(default)]
        cache_prefetch_eligible: u32,
        #[serde(default)]
        backend: CacheBackend,
    },
    TtlModifier {
        resolvers: Next,
        #[serde(default)]
        ttl_min: u32,
        #[serde(default)]
        ttl_max: u32,
    },
    EcsModifier {
        resolvers: Next,
        ecs_op: EcsOp,
        ecs_address: Option<IpAddr>,
        #[serde(default)]
        ecs_prefix4: u8,
        #[serde(default)]
        ecs_prefix6: u8,
    },
    FailBack {
        resolvers: Vec<String>,
        #[serde(default = "default_reset_after")]
        reset_after: u64,
        #[serde(default)]
        servfail_error: bool,
    },
    QueryLog {
        resolvers: Next,
        output_format: LogFormat,
        output_file: Option<PathBuf>,
    },
}

fn default_ip_window() -> u64 {
    60
}
fn default_ip_prefix4() -> u8 {
    24
}
fn default_ip_prefix6() -> u8 {
    56
}
fn default_tenant_window() -> u64 {
    1
}
fn default_negative_ttl() -> u32 {
    60
}
fn default_reset_after() -> u64 {
    60
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct List {
    pub format: ListFormat,
    /// URL or path of a file.
    pub source: String,
    #[serde(default)]
    pub allow_failure: bool,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListFormat {
    #[default]
    Domain,
    Hosts,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum CacheBackend {
    Memory {
        /// Number of answers. Zero means no limit.
        #[serde(default)]
        size: u64,
    },
    /// A Valkey or Redis server.
    Redis {
        redis_address: String,
        redis_username: Option<String>,
        /// `${NAME}` stands for the environment variable of that name.
        redis_password: Option<String>,
        #[serde(default)]
        redis_db: u32,
        #[serde(default)]
        redis_key_prefix: String,
        #[serde(default)]
        redis_sync_set: bool,
    },
}

impl Default for CacheBackend {
    fn default() -> Self {
        Self::Memory { size: 0 }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EcsOp {
    Add,
    Privacy,
    Delete,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    Json,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Router {
    pub routes: Vec<Route>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The same as `types` with one element.
    #[serde(rename = "type")]
    pub record_type: Option<String>,
    #[serde(default)]
    pub types: Vec<String>,
    pub resolver: String,
}

impl Config {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        toml::from_str(text).context("invalid configuration")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_keys_everywhere() {
        let valid = include_str!("../../../examples/tenants.toml");
        Config::parse(valid).unwrap();
        for (from, to) in [
            ("[groups.adblock]", "[unknown]\n[groups.adblock]"),
            ("proxy-protocol", "proxy-protocl"),
            ("query-timeout", "query-timeot"),
            ("reset-after", "reset-aftr"),
            ("allow-failure = true", "allow-failur = true"),
            ("size = ", "sise = "),
            ("redis-db", "redis-bd"),
            ("enable-0rtt", "enable-0-rtt"),
            ("{ type = \"MX\"", "{ typ = \"MX\""),
            ("\"static-responder\"", "\"no-such-type\""),
            ("protocol = \"dot\"", "protocol = \"carrier-pigeon\""),
            ("[\"bd-ttl\"]", "[\"bd-ttl\", \"google-dot\"]"),
        ] {
            let text = valid.replacen(from, to, 1);
            assert_ne!(text, valid, "{from:?} isn't in the example");
            assert!(Config::parse(&text).is_err(), "accepted {to:?}");
        }
    }
}
