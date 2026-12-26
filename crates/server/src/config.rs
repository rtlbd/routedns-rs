//! The configuration file. It uses the TOML layout of RouteDNS, but a key or
//! type that isn't supported is an error instead of being silently ignored.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::Context;
use ipnet::IpNet;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use crate::passes::Mode;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Only for the reader of the file.
    pub title: Option<String>,
    /// Needed for listeners with `tenant-from-sni`.
    pub tenants: Option<Tenants>,
    pub bans: Option<Bans>,
    #[serde(rename = "connection-limits")]
    pub connection_limits: Option<ConnectionLimits>,
    #[serde(rename = "proxy-log")]
    pub proxy_log: Option<ProxyLog>,
    /// For SNI proxies with `subscribers`.
    pub passes: Option<Passes>,
    #[serde(rename = "site-routes")]
    pub site_routes: Option<SiteRoutes>,
    /// Tells the owner when something doesn't work.
    pub alerts: Option<Alerts>,
    #[serde(rename = "device-lock")]
    pub device_lock: Option<DeviceLock>,
    pub panel: Option<Panel>,
    pub links: Option<Links>,
    #[serde(default)]
    pub listeners: BTreeMap<String, Listener>,
    #[serde(default)]
    pub resolvers: BTreeMap<String, Upstream>,
    #[serde(default)]
    pub groups: BTreeMap<String, Group>,
    #[serde(default)]
    pub routers: BTreeMap<String, Router>,
}

/// A line for each connection through a proxy.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProxyLog {
    #[serde(default)]
    pub output_format: LogFormat,
    /// Or else the standard output.
    pub output_file: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Alerts {
    /// Which server it is, for the messages.
    pub name: Option<String>,
    /// Where to keep them for a restart.
    pub file: Option<PathBuf>,
    /// Where to send them.
    pub telegram: Option<Telegram>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Telegram {
    /// This and `chat` can be `${NAME}`, for a variable in the environment. If
    /// both are empty, nothing is sent.
    pub token: String,
    pub chat: String,
    #[serde(default = "default_telegram_url")]
    pub url: String,
}

fn default_telegram_url() -> String {
    "https://api.telegram.org".into()
}

/// Which addresses have used DNS with a subscription.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Passes {
    /// How long after the last connection for DNS, in seconds.
    #[serde(default = "default_pass_ttl")]
    pub ttl: u32,
    /// Where to keep them for a restart, and what the admin API changes.
    pub file: Option<PathBuf>,
}

impl Default for Passes {
    fn default() -> Self {
        Self {
            ttl: default_pass_ttl(),
            file: None,
        }
    }
}

/// Lets the admin API choose the servers of an SNI proxy for each name.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SiteRoutes {
    /// Where to keep them.
    pub file: PathBuf,
    /// Finds the address of a site that is reached directly.
    pub resolver: String,
    /// How often to check the servers, in seconds.
    #[serde(default = "default_check_interval")]
    pub check_interval: u64,
}

fn default_check_interval() -> u64 {
    30
}

/// Checks the servers that are told with the PROXY protocol who the client is.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Links {
    /// Where to keep what the admin API changes.
    pub file: Option<PathBuf>,
    /// How often to check them, in seconds.
    #[serde(default = "default_link_interval")]
    pub interval: u64,
}

fn default_link_interval() -> u64 {
    60
}

fn default_pass_ttl() -> u32 {
    3600
}

/// Where to find out about tenants that clients name in TLS.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Tenants {
    /// The server name is `<tenant>.<zone>`.
    pub zone: String,
    /// The files that HAProxy uses as well.
    pub map: PathBuf,
    pub suspended_map: PathBuf,
    /// How often to read them, in seconds.
    #[serde(default = "default_file_refresh")]
    pub refresh: u64,
    /// Writes `map` with the tenants from there.
    pub source: Option<TenantSource>,
}

/// The API of the customer database, which the tenant-updater asks as well.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TenantSource {
    /// This and `key` can be `${NAME}`, for a variable in the environment.
    pub url: String,
    pub key: String,
    /// How often to ask it, in seconds.
    #[serde(default = "default_source_interval")]
    pub interval: u64,
    /// The new list is refused if more tenants are missing, in percent.
    #[serde(default = "default_max_shrink")]
    pub max_shrink: u8,
    /// Of expiry times that don't name one.
    #[serde(default = "default_time_zone")]
    pub time_zone: String,
}

fn default_source_interval() -> u64 {
    60
}

fn default_max_shrink() -> u8 {
    50
}

fn default_time_zone() -> String {
    "Asia/Dhaka".into()
}

/// Addresses that don't get answers from any listener.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Bans {
    /// The file in which the API keeps the bans.
    pub file: PathBuf,
    /// How often to read it, in seconds.
    #[serde(default = "default_file_refresh")]
    pub refresh: u64,
}

fn yes() -> bool {
    true
}

fn default_file_refresh() -> u64 {
    5
}

/// Lets people sign in on the website of the panel, with listeners that have
/// `panel = true`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Panel {
    /// Where the panel is, such as `https://panel.example.com`. An entry can be
    /// `${NAME}`, for a list with commas in the environment. If nothing is left,
    /// there is no panel.
    pub origins: Vec<String>,
    /// Has the account, the last queries, and statistics.
    pub file: PathBuf,
    /// How many of the last queries to keep.
    #[serde(default = "default_queries")]
    pub queries: u64,
}

fn default_queries() -> u64 {
    1_000_000
}

/// For clients that connect directly, over all listeners together. The
/// defaults are what HAProxy allows.
#[derive(Debug, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ConnectionLimits {
    /// Connections at the same time.
    pub total: u32,
    /// For each address, or network of 64 bits with IPv6.
    pub address: ConnectionLimit,
    pub tenant: ConnectionLimit,
}

/// Limits the devices of each tenant that is known by the server name. The
/// defaults are those of HAProxy.
#[derive(Debug, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct DeviceLock {
    pub devices: usize,
    /// How long a device keeps its place after its last connection, in
    /// seconds.
    pub ttl: u32,
    /// With this token, the API can free the places through an admin listener.
    pub reset_token: Option<String>,
    /// Lists the devices in the API.
    pub report: Option<DeviceReport>,
}

/// The API of the customer database, which the device-binder uses as well.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DeviceReport {
    /// This and `key` can be `${NAME}`, for a variable in the environment.
    pub url: String,
    pub key: String,
    /// How soon to report a device again, in seconds. The API forgets those
    /// that it doesn't hear of.
    #[serde(default = "default_report_interval")]
    pub interval: u64,
}

fn default_report_interval() -> u64 {
    240
}

impl Default for DeviceLock {
    fn default() -> Self {
        Self {
            devices: 3,
            ttl: 600,
            reset_token: None,
            report: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ConnectionLimit {
    /// Connections at the same time.
    pub open: u32,
    /// New connections within `window`, which is in seconds.
    pub new: u32,
    pub window: u32,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            total: 5000,
            address: ConnectionLimit {
                open: 20,
                new: 60,
                window: 30,
            },
            tenant: ConnectionLimit {
                open: 30,
                new: 240,
                window: 60,
            },
        }
    }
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
        address: ListenAddress,
        resolver: String,
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
    },
    Tcp {
        address: ListenAddress,
        resolver: String,
        /// Clients that may send queries. Empty means everyone.
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        /// Require a PROXY protocol header on every connection.
        #[serde(default)]
        proxy_protocol: bool,
        /// The only ones that may connect, for their clients. Those with a
        /// tenant can use SNI proxies with `subscribers`.
        #[serde(default, deserialize_with = "some_networks")]
        trusted_proxy: Option<Vec<IpNet>>,
        /// Lets those encrypt their connections, if they have the same one. It
        /// can be `${NAME}`, for a variable in the environment. If that is
        /// empty, there is no encryption.
        shared_secret: Option<String>,
    },
    Dot {
        address: ListenAddress,
        resolver: String,
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        #[serde(default)]
        proxy_protocol: bool,
        server_crt: PathBuf,
        server_key: PathBuf,
        /// Require client certificates that are signed by `ca`.
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
        /// Only serve clients that ask for the server name of a tenant.
        #[serde(default)]
        tenant_from_sni: bool,
        /// Answers the queries of expired tenants.
        inactive_resolver: Option<String>,
    },
    Doh {
        address: ListenAddress,
        resolver: String,
        #[serde(default, deserialize_with = "networks")]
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
        /// Only serve clients that ask for the server name of a tenant.
        #[serde(default)]
        tenant_from_sni: bool,
        /// Answers the queries of expired tenants.
        inactive_resolver: Option<String>,
        #[serde(default)]
        frontend: Frontend,
    },
    Dtls {
        address: ListenAddress,
        resolver: String,
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        server_crt: PathBuf,
        server_key: PathBuf,
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
    },
    Doq {
        address: ListenAddress,
        resolver: String,
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        server_crt: PathBuf,
        server_key: PathBuf,
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
        /// Only serve clients that ask for the server name of a tenant.
        #[serde(default)]
        tenant_from_sni: bool,
        /// Answers the queries of expired tenants.
        inactive_resolver: Option<String>,
    },
    /// Oblivious DNS over HTTPS.
    Odoh {
        address: ListenAddress,
        /// Answers the queries for the target.
        resolver: String,
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        server_crt: PathBuf,
        server_key: PathBuf,
        #[serde(default)]
        mutual_tls: bool,
        ca: Option<PathBuf>,
        #[serde(default)]
        odoh_mode: OdohMode,
        /// The key of the target is made from it, in hexadecimal. Without it,
        /// there is a new key after every start.
        key_seed: Option<String>,
        /// The target also answers queries that aren't oblivious.
        #[serde(default)]
        allow_doh: bool,
        /// The only targets that the proxy forwards to.
        odoh_targets: Option<Vec<String>>,
    },
    /// Forwards TLS connections by server name, without decrypting them.
    SniProxy {
        address: ListenAddress,
        /// More ports that are served in the same way.
        #[serde(default)]
        additional_ports: Vec<u16>,
        /// Clients that may connect. Empty means everyone.
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        /// The first one that matches is used.
        routes: Vec<SniRoute>,
        /// Whether clients need a subscription for the routes with names.
        subscribers: Option<Mode>,
    },
    /// For clients that are set to use an HTTP proxy.
    HttpProxy(ForwardProxy),
    /// For clients that are set to use a SOCKS5 proxy.
    Socks5(ForwardProxy),
    /// Metrics over HTTP, or HTTPS if there is a certificate.
    Admin {
        address: ListenAddress,
        #[serde(default, deserialize_with = "networks")]
        allowed_net: Vec<IpNet>,
        server_crt: Option<PathBuf>,
        server_key: Option<PathBuf>,
        /// Lets the admin panel see and change things.
        api: Option<AdminApi>,
        /// Lets people do the same after they signed in.
        #[serde(default)]
        panel: bool,
    },
}

impl Listener {
    /// Whether it finds tenants by the server name.
    pub(crate) fn serves_tenants(&self) -> bool {
        matches!(
            self,
            Self::Dot {
                tenant_from_sni: true,
                ..
            } | Self::Doh {
                tenant_from_sni: true,
                ..
            } | Self::Doq {
                tenant_from_sni: true,
                ..
            }
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AdminApi {
    /// Clients send it as `X-API-Key`. It can be `${NAME}`, for a variable in
    /// the environment.
    pub key: String,
    /// Another key, with which nothing can be changed.
    pub read_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ForwardProxy {
    pub address: ListenAddress,
    /// Finds the addresses of the sites.
    pub resolver: String,
    /// Clients that may connect. Without it, there have to be `users`.
    #[serde(default, deserialize_with = "some_networks")]
    pub allowed_net: Option<Vec<IpNet>>,
    /// `name:password` of those who may log in.
    pub users: Option<Vec<String>>,
    /// The only sites that clients may use, as in the routes of `sni-proxy`.
    pub names: Option<Vec<String>>,
    /// The only ports that clients may use.
    pub ports: Option<Vec<u16>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SniRoute {
    /// As in lists of domains: `.example.com` is the domain and everything
    /// below it. Without any, the route is for all names.
    pub names: Option<Vec<String>>,
    /// Instead of names: those that the bd-domain-list sends to this one of its
    /// routes, whatever is on the list at the moment.
    pub bd_route: Option<String>,
    /// Connect to the site itself, at the address that this resolver finds.
    pub resolver: Option<String>,
    /// Or to one of these: `ip:port`, `ip` for the port that the client uses,
    /// or `http://user:password@ip:port` for an HTTP proxy, and the same with
    /// `socks5://` for a SOCKS5 proxy. If it is only `direct`, the resolver is
    /// used, and otherwise not.
    pub servers: Option<Vec<String>>,
    pub balance: Option<Balance>,
    /// Tell the servers the address of the client with the PROXY protocol.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Whether its connections are in the log of the proxies.
    #[serde(default = "yes")]
    pub log: bool,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Balance {
    /// The first server that works. This is the default.
    FailBack,
    RoundRobin,
}

/// Such as `192.0.2.1:53`, `[2001:db8::1]:53`, or `:53` for every address of
/// this machine. The port can be left out.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
pub struct ListenAddress {
    ip: Option<IpAddr>,
    port: Option<u16>,
}

impl TryFrom<String> for ListenAddress {
    type Error = anyhow::Error;

    fn try_from(text: String) -> anyhow::Result<Self> {
        let port = text.strip_prefix(':').and_then(|port| port.parse().ok());
        let bare = text.trim_start_matches('[').trim_end_matches(']');
        let (ip, port) = if let Some(port) = port {
            (None, Some(port))
        } else if let Ok(address) = text.parse::<SocketAddr>() {
            (Some(address.ip()), Some(address.port()))
        } else if let Ok(ip) = bare.parse() {
            (Some(ip), None)
        } else {
            anyhow::bail!(
                "invalid address {text:?}: an IP address, a port like \":53\", or both are needed"
            );
        };
        Ok(Self { ip, port })
    }
}

impl ListenAddress {
    pub fn with_default(self, port: u16) -> SocketAddr {
        let ip = self.ip.unwrap_or_else(|| {
            // A socket for all IPv6 addresses accepts IPv4 as well.
            let has_ipv6 = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).is_ok();
            if has_ipv6 {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            }
        });
        SocketAddr::new(ip, self.port.unwrap_or(port))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpTransport {
    #[default]
    Tcp,
    Quic,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OdohMode {
    #[default]
    Target,
    Proxy,
    Dual,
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
    /// Host and optional port, or a URL for HTTPS. With oblivious DNS it is
    /// that of the proxy, and optional.
    #[serde(default)]
    pub address: String,
    pub protocol: UpstreamProtocol,
    /// URL of the server that answers oblivious queries.
    pub target: Option<String>,
    /// Its public key as it publishes it, in hexadecimal.
    pub target_config: Option<String>,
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
    /// Tell the server who the client is. Only for TCP and TLS.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Encrypt the connections to a server of ours that has the same one, along
    /// with who the client is. Only for TCP with the PROXY protocol.
    pub shared_secret: Option<String>,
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
    Dtls,
    Doh,
    Odoh,
    Doq,
}

impl UpstreamProtocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Dtls => "dtls",
            Self::Doh => "doh",
            Self::Odoh => "odoh",
            Self::Doq => "doq",
        }
    }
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
    StaticResponder(StaticAnswer),
    /// Like a static responder, with templates in the records.
    StaticTemplate(StaticAnswer),
    /// Never answers.
    Drop {},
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
        blocklist_format: Option<ListFormat>,
        /// Exceptions from the blocklist, with the same options.
        allowlist_resolver: Option<String>,
        #[serde(default)]
        allowlist_refresh: u64,
        #[serde(default)]
        allowlist_source: Vec<List>,
        #[serde(default)]
        allowlist: Vec<String>,
        allowlist_format: Option<ListFormat>,
        /// Where to keep the lists that the admin API adds to these.
        lists_file: Option<PathBuf>,
        edns0_ede: Option<ExtendedError>,
    },
    /// The names that only tenants with a subscription get.
    BdDomainList {
        /// Where all other names go.
        resolvers: Next,
        /// Which resolvers these names can go to. The first is the default.
        #[serde(default)]
        routes: Vec<String>,
        #[serde(default)]
        lists: Vec<BdList>,
        #[serde(default = "default_bd_refresh")]
        list_refresh: u64,
        /// These are always on the list.
        #[serde(default)]
        names: Vec<String>,
        /// These are, as long as one of the lists couldn't be loaded.
        #[serde(default)]
        fallback_names: Vec<String>,
        /// Where to keep what the admin API changes, and copies of the lists.
        lists_file: Option<PathBuf>,
        /// Another group with the list, instead of all the above besides
        /// `resolvers`. Clients of this one don't get the names.
        same_list_as: Option<String>,
    },
    /// An older form of it, with a single list.
    #[serde(rename = "blocklist")]
    OldBlocklist {
        resolvers: Next,
        #[serde(default)]
        blocklist: Vec<String>,
        source: Option<String>,
        format: Option<ListFormat>,
        #[serde(default)]
        refresh: u64,
    },
    /// Blocks answers with addresses from a list.
    #[serde(alias = "response-blocklist-cidr")]
    ResponseBlocklistIp {
        resolvers: Next,
        blocklist_resolver: Option<String>,
        #[serde(default)]
        blocklist_refresh: u64,
        #[serde(default)]
        blocklist_source: Vec<NetworkList>,
        #[serde(default)]
        blocklist: Vec<String>,
        #[serde(default)]
        blocklist_format: NetworkFormat,
        /// Database for the formats "location" and "asn".
        location_db: Option<PathBuf>,
        /// Remove the records instead of blocking the answer.
        #[serde(default)]
        filter: bool,
        /// Block everything that is not on the list.
        #[serde(default)]
        inverted: bool,
        edns0_ede: Option<ExtendedError>,
    },
    /// Blocks answers with names or texts from a list.
    ResponseBlocklistName {
        resolvers: Next,
        blocklist_resolver: Option<String>,
        #[serde(default)]
        blocklist_refresh: u64,
        #[serde(default)]
        blocklist_source: Vec<List>,
        #[serde(default)]
        blocklist: Vec<String>,
        blocklist_format: Option<ListFormat>,
        #[serde(default)]
        inverted: bool,
        edns0_ede: Option<ExtendedError>,
    },
    ClientBlocklist {
        resolvers: Next,
        blocklist_resolver: Option<String>,
        #[serde(default)]
        blocklist_refresh: u64,
        #[serde(default)]
        blocklist_source: Vec<NetworkList>,
        #[serde(default)]
        blocklist: Vec<String>,
        #[serde(default)]
        blocklist_format: NetworkFormat,
        /// Database for the formats "location" and "asn".
        location_db: Option<PathBuf>,
        /// Look at the address in the query, if there is one.
        #[serde(default)]
        use_ecs: bool,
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
        cache_answer_shuffle: Option<Shuffle>,
        #[serde(default)]
        cache_harden_below_nxdomain: bool,
        /// A query for this name empties the cache.
        cache_flush_query: Option<String>,
        /// An older way to set the size of a cache in memory.
        cache_size: Option<u64>,
        backend: Option<CacheBackend>,
    },
    /// Repeats popular queries, to keep the cache behind it filled.
    Prefetch {
        resolvers: Next,
        /// Such as `1h` or `15m`.
        #[serde(default = "default_prefetch_window")]
        prefetch_window: String,
        #[serde(default = "default_prefetch_threshold")]
        prefetch_threshold: u64,
        prefetch_cache_size: Option<u64>,
        /// Zero means no limit.
        #[serde(default)]
        prefetch_max_items: u32,
    },
    RequestDedup {
        resolvers: Next,
    },
    TtlModifier {
        resolvers: Next,
        ttl_select: Option<TtlSelect>,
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
    #[serde(rename = "edns0-modifier")]
    EdnsModifier {
        resolvers: Next,
        edns0_op: EdnsOp,
        edns0_code: u16,
        #[serde(default)]
        edns0_data: Vec<u8>,
    },
    /// Changes names in queries by regular expressions.
    Replace {
        resolvers: Next,
        replace: Vec<Replacement>,
    },
    ResponseMinimize {
        resolvers: Next,
    },
    ResponseCollapse {
        resolvers: Next,
        /// Response code if no records are left.
        #[serde(default)]
        null_rcode: u8,
    },
    TruncateRetry {
        resolvers: Next,
        retry_resolver: String,
    },
    FastestTcp {
        resolvers: Next,
        #[serde(default = "default_probe_port")]
        port: u16,
        #[serde(default)]
        wait_all: bool,
        #[serde(default)]
        success_ttl_min: u32,
    },
    RoundRobin {
        resolvers: Vec<String>,
    },
    Fastest {
        resolvers: Vec<String>,
    },
    Random {
        resolvers: Vec<String>,
        #[serde(default = "default_reset_after")]
        reset_after: u64,
        #[serde(default)]
        servfail_error: bool,
        #[serde(default)]
        empty_error: bool,
    },
    FailRotate {
        resolvers: Vec<String>,
        #[serde(default)]
        servfail_error: bool,
        #[serde(default)]
        empty_error: bool,
    },
    FailBack {
        resolvers: Vec<String>,
        #[serde(default = "default_reset_after")]
        reset_after: u64,
        #[serde(default)]
        servfail_error: bool,
        #[serde(default)]
        empty_error: bool,
    },
    QueryLog {
        resolvers: Next,
        #[serde(default)]
        output_format: LogFormat,
        output_file: Option<PathBuf>,
    },
    Syslog {
        resolvers: Next,
        /// The server of this machine if there is no network.
        network: Option<SyslogNetwork>,
        address: Option<String>,
        #[serde(default)]
        priority: Severity,
        #[serde(default = "default_tag")]
        tag: String,
        #[serde(default)]
        log_request: bool,
        #[serde(default)]
        log_response: bool,
        #[serde(default)]
        verbose: bool,
    },
    Lua {
        /// The script finds them in `Resolvers`, in this order.
        #[serde(default)]
        resolvers: Vec<String>,
        lua_script: Option<String>,
        /// A file with the script.
        lua_script_source: Option<PathBuf>,
        #[serde(default = "default_lua_concurrency")]
        lua_concurrency: usize,
        #[serde(default)]
        lua_no_sandbox: bool,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct StaticAnswer {
    #[serde(default)]
    pub rcode: u8,
    /// Records as in a zone file.
    #[serde(default)]
    pub answer: Vec<String>,
    #[serde(default)]
    pub ns: Vec<String>,
    #[serde(default)]
    pub extra: Vec<String>,
    #[serde(default)]
    pub truncate: bool,
    pub edns0_ede: Option<ExtendedError>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedError {
    /// As defined in RFC 8914.
    pub code: u16,
    /// A template.
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    pub from: String,
    pub to: String,
}

fn default_prefetch_window() -> String {
    "1h".into()
}
fn default_prefetch_threshold() -> u64 {
    5
}
fn default_probe_port() -> u16 {
    443
}
fn default_lua_concurrency() -> usize {
    4
}
fn default_tag() -> String {
    "routedns-rs".into()
}
fn default_bd_refresh() -> u64 {
    3600
}

fn default_ip_window() -> u64 {
    60
}
/// Networks or addresses. An entry can be `${NAME}`, for a list with commas in
/// the environment.
fn networks<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    let entries = Vec::<String>::deserialize(deserializer)?;
    parse_networks(entries, |name| std::env::var(name).ok())
        .map_err(|error| D::Error::custom(format!("{error:#}")))
}

fn some_networks<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<IpNet>>, D::Error> {
    networks(deserializer).map(Some)
}

/// An empty variable is an error, since without networks everyone is allowed.
fn parse_networks(
    entries: Vec<String>,
    variable: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Vec<IpNet>> {
    let mut networks = Vec::new();
    for entry in entries {
        for text in from_environment(entry, &variable)?.split(',') {
            let text = text.trim();
            let network = text.parse().or_else(|_| text.parse().map(IpAddr::into));
            networks.push(network.with_context(|| format!("invalid network {text:?}"))?);
        }
    }
    Ok(networks)
}

/// Replaces `${NAME}` by the value of that variable, and nothing else, so that
/// secrets don't have to be in the configuration.
pub(crate) fn from_environment(
    text: String,
    variable: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<String> {
    let name = text.strip_prefix("${").and_then(|t| t.strip_suffix('}'));
    let Some(name) = name else { return Ok(text) };
    variable(name)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("environment variable {name} is not set"))
}

/// The same, but the variable can be empty. It still has to be set, or else a
/// wrong name would go unnoticed.
pub(crate) fn optional_from_environment(
    text: String,
    variable: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Option<String>> {
    let name = text.strip_prefix("${").and_then(|t| t.strip_suffix('}'));
    if name.is_some_and(|name| variable(name).is_some_and(|value| value.is_empty())) {
        return Ok(None);
    }
    from_environment(text, variable).map(Some)
}

/// Entries can be a variable with a list, with commas. They can be empty.
pub(crate) fn lists_from_environment(
    entries: Vec<String>,
    variable: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Vec<String>> {
    let mut all = Vec::new();
    for entry in entries {
        let Some(text) = optional_from_environment(entry, &variable)? else {
            continue;
        };
        all.extend(text.split(',').map(|part| part.trim().to_owned()));
    }
    Ok(all)
}

/// The same for each word, such as the address in "IN 60 A ${ADDRESS}".
pub(crate) fn words_from_environment(
    text: &str,
    variable: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<String> {
    let words = text.split(' ');
    let words: Result<Vec<_>, _> = words
        .map(|word| from_environment(word.into(), &variable))
        .collect();
    Ok(words?.join(" "))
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
    /// For messages. Without it, the source is the name.
    pub name: Option<String>,
    #[serde(default)]
    pub format: ListFormat,
    /// Names in the format "domain" also match all names below them.
    #[serde(default)]
    pub include_subdomains: bool,
    /// URL or path of a file.
    pub source: String,
    /// Directory for copies of lists from the web, to start with them.
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub allow_failure: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BdList {
    pub source: String,
    /// Without it, the source is the name.
    pub name: Option<String>,
    pub route: Option<String>,
}

/// Which formats a list of names can have.
#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListFormat {
    #[default]
    Regexp,
    /// Hardware addresses of clients, instead of names.
    Mac,
    Domain,
    /// The syntax of ad blockers such as AdGuard.
    Adblock,
    Hosts,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkList {
    pub name: Option<String>,
    #[serde(default)]
    pub format: NetworkFormat,
    pub source: String,
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub allow_failure: bool,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkFormat {
    #[default]
    Cidr,
    /// GeoName IDs.
    Location,
    /// Numbers of autonomous systems.
    Asn,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Shuffle {
    Random,
    RoundRobin,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TtlSelect {
    Lowest,
    Highest,
    Average,
    First,
    Last,
    Random,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyslogNetwork {
    Udp,
    Tcp,
    Unix,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Like RouteDNS.
    #[default]
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Notice,
    Info,
    Debug,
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
        /// Where to keep the answers while the server doesn't run.
        filename: Option<PathBuf>,
        /// How often to write this file, in seconds, besides at the end.
        #[serde(default)]
        save_interval: u64,
    },
    /// A Valkey or Redis server.
    Redis {
        #[serde(default)]
        redis_network: RedisNetwork,
        /// Host and port, or the path of a socket.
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

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RedisNetwork {
    #[default]
    Tcp,
    Unix,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EcsOp {
    Add,
    AddIfMissing,
    Privacy,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdnsOp {
    Add,
    Delete,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Router {
    pub routes: Vec<Route>,
}

/// A route is taken if all conditions that it has are met.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Route {
    /// The same as `types` with one element.
    #[serde(rename = "type")]
    pub record_type: Option<String>,
    #[serde(default)]
    pub types: Vec<String>,
    pub class: Option<String>,
    /// A regular expression, like those below.
    pub name: Option<String>,
    /// Network of the client.
    pub source: Option<IpNet>,
    /// Network of the address in the query.
    pub ecs_source: Option<IpNet>,
    /// `mon` to `sun`, in local time.
    #[serde(default)]
    pub weekdays: Vec<String>,
    /// Such as `14:30`.
    pub after: Option<String>,
    pub before: Option<String>,
    pub doh_path: Option<String>,
    /// For the ID of the listener.
    pub listener: Option<String>,
    /// For the name that the client asked for in TLS.
    #[serde(rename = "servername")]
    pub server_name: Option<String>,
    /// Take the route if the conditions are not met.
    #[serde(default)]
    pub invert: bool,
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
    fn words_of_the_environment() {
        let replace = |text: &str| {
            let variable = |name: &str| (name == "IP").then(|| "192.0.2.1".to_owned());
            words_from_environment(text, variable).map_err(|error| error.to_string())
        };
        assert_eq!(replace("IN 60 A ${IP}").unwrap(), "IN 60 A 192.0.2.1");
        for text in ["IN TXT \"a  b\" ", "IN TXT \"$IP x${IP}\"", ""] {
            assert_eq!(replace(text).unwrap(), text);
        }
        let error = "environment variable OTHER is not set";
        assert_eq!(replace("IN A ${OTHER}").unwrap_err(), error);
    }

    #[test]
    fn networks_from_the_environment() {
        let parse = |entries: &[&str], value: &str| {
            let entries = entries.iter().map(|&entry| entry.into()).collect();
            let networks = parse_networks(entries, |name| {
                assert_eq!(name, "NETS");
                Some(value.into())
            });
            let networks = networks.map_err(|error| format!("{error:#}"))?;
            Ok::<_, String>(networks.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            parse(
                &["127.0.0.0/8", "${NETS}"],
                "192.0.2.1, 198.51.100.0/24,2001:db8::1"
            ),
            Ok(vec![
                "127.0.0.0/8".into(),
                "192.0.2.1/32".into(),
                "198.51.100.0/24".into(),
                "2001:db8::1/128".into(),
            ])
        );
        // Without networks, everyone would be allowed.
        for value in ["", " ", "192.0.2.1,", "192.0.2.1/33", "all"] {
            let error = parse(&["${NETS}"], value).unwrap_err();
            let expected = if value.is_empty() {
                "is not set"
            } else {
                "invalid network"
            };
            assert!(error.contains(expected), "{value:?}: {error}");
        }
        let config =
            "[listeners.a]\nprotocol = 'udp'\naddress = ':53'\nresolver = 'a'\nallowed-net = ['x']";
        let error = format!("{:#}", Config::parse(config).unwrap_err());
        assert!(error.contains("invalid network \"x\""), "{error}");
    }

    #[test]
    fn lists_from_the_environment() {
        let parse = |entries: &[&str]| {
            let entries = entries.iter().map(|&entry| entry.into()).collect();
            let list = lists_from_environment(entries, |name| match name {
                "TWO" => Some("https://a.example, https://b.example".into()),
                "EMPTY" => Some(String::new()),
                _ => None,
            });
            list.map_err(|error| error.to_string())
        };
        let (a, b, c) = (
            "https://a.example",
            "https://b.example",
            "https://c.example",
        );
        assert_eq!(
            parse(&[c, "${TWO}"]),
            Ok(vec![c.into(), a.into(), b.into()])
        );
        assert_eq!(parse(&["${EMPTY}"]), Ok(vec![]));
        let error = parse(&["${UNSET}"]).unwrap_err();
        assert!(error.contains("UNSET is not set"), "{error}");
    }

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
