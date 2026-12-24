//! Turns a configuration into listeners connected to resolvers.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use hickory_proto::op::ResponseCode;
use rdns_cache::{Backend, Cache, ValkeyOptions};
use rdns_core::metrics::Metrics;
use rdns_core::{Resolver, StaticResponder};
use rdns_groups::rules::Format;
use rdns_groups::{
    Blocklist, EcsModifier, EcsOperation, FailBack, IpRateLimiter, Limit, Location, LogWriter,
    QueryLog, Route, Router, Source, TenantRateLimiter, TtlModifier,
};
use rdns_upstream::{
    HttpMethod, HttpsClient, HttpsOptions, QuicClient, QuicOptions, StreamClient, Tls, UdpClient,
    UdpOptions,
};
use rustls::pki_types::ServerName;

use crate::admin::AdminListener;
use crate::config::{
    self, CacheBackend, Config, EcsOp, Group, HttpTransport, ListFormat, LogFormat, Upstream,
    UpstreamProtocol,
};
use crate::http::Http;
use crate::listener::{Limits, Listener, ListenerMetrics, Transport};
use crate::tls::TlsFiles;

/// Like RouteDNS.
const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Pipeline {
    pub listeners: Vec<Listener>,
    pub admin: Vec<AdminListener>,
    /// They have to be started before queries are answered.
    pub blocklists: Vec<Arc<Blocklist>>,
}

/// Validates the configuration and builds everything it describes, without
/// using the network.
pub fn build(config: Config) -> anyhow::Result<Pipeline> {
    let metrics = Arc::new(Metrics::default());
    let mut builder = Builder {
        nodes: BTreeMap::new(),
        built: HashMap::new(),
        path: Vec::new(),
        blocklists: Vec::new(),
        metrics: metrics.clone(),
        system_tls: None,
    };
    let upstreams = config.resolvers.into_iter().map(|(id, u)| (id, u.into()));
    let groups = config.groups.into_iter().map(|(id, g)| (id, g.into()));
    let routers = config.routers.into_iter().map(|(id, r)| (id, r.into()));
    for (id, node) in upstreams.chain(groups).chain(routers) {
        ensure!(
            builder.nodes.insert(id.clone(), node).is_none(),
            "{id:?} is defined more than once"
        );
    }
    // Everything, used or not, so that mistakes don't go unnoticed.
    while let Some(id) = builder.nodes.keys().next().cloned() {
        builder.resolver(&id)?;
    }

    let mut listeners = Vec::new();
    let mut admin = Vec::new();
    for (id, listener) in config.listeners {
        let context = format!("listener {id:?}");
        if let Err(error) = add_listener(id, listener, &mut builder, &mut listeners, &mut admin) {
            return Err(error.context(context));
        }
    }
    ensure!(!listeners.is_empty(), "no DNS listeners are configured");
    Ok(Pipeline {
        listeners,
        admin,
        blocklists: builder.blocklists,
    })
}

fn add_listener(
    id: String,
    listener: config::Listener,
    builder: &mut Builder,
    listeners: &mut Vec<Listener>,
    admin: &mut Vec<AdminListener>,
) -> anyhow::Result<()> {
    let metrics = builder.metrics.clone();
    let (address, resolver, allowed_net, transport) = match listener {
        config::Listener::Udp {
            address,
            resolver,
            allowed_net,
        } => (address, resolver, allowed_net, Transport::Udp),
        config::Listener::Tcp {
            address,
            resolver,
            allowed_net,
            proxy_protocol,
        } => {
            let transport = Transport::Tcp {
                proxy_protocol,
                tls: None,
                http: None,
            };
            (address, resolver, allowed_net, transport)
        }
        config::Listener::Dot {
            address,
            resolver,
            allowed_net,
            proxy_protocol,
            server_crt,
            server_key,
            mutual_tls,
            ca,
        } => {
            let transport = Transport::Tcp {
                proxy_protocol,
                tls: Some(tls_files(server_crt, server_key, mutual_tls, ca)?),
                http: None,
            };
            (address, resolver, allowed_net, transport)
        }
        config::Listener::Doq {
            address,
            resolver,
            allowed_net,
            server_crt,
            server_key,
            mutual_tls,
            ca,
        } => {
            let transport = Transport::Quic {
                tls: tls_files(server_crt, server_key, mutual_tls, ca)?,
                http: None,
            };
            (address, resolver, allowed_net, transport)
        }
        config::Listener::Doh {
            address,
            resolver,
            allowed_net,
            proxy_protocol,
            transport,
            no_tls,
            server_crt,
            server_key,
            mutual_tls,
            ca,
            frontend,
        } => {
            let tls = match (no_tls, server_crt, server_key) {
                (false, Some(cert), Some(key)) => Some(tls_files(cert, key, mutual_tls, ca)?),
                (true, None, None) if !mutual_tls && ca.is_none() => None,
                (true, ..) => bail!("no-tls can't be used with a certificate, ca or mutual-tls"),
                (false, ..) => bail!("server-crt and server-key are needed, or no-tls"),
            };
            let http = Some(Http::new(&id, frontend.trusted_proxy, &metrics));
            let transport = match (transport, tls) {
                (HttpTransport::Tcp, tls) => Transport::Tcp {
                    proxy_protocol,
                    tls,
                    http,
                },
                (HttpTransport::Quic, Some(tls)) => {
                    ensure!(!proxy_protocol, "proxy-protocol doesn't work over QUIC");
                    Transport::Quic { tls, http }
                }
                (HttpTransport::Quic, None) => bail!("no-tls doesn't work over QUIC"),
            };
            (address, resolver, allowed_net, transport)
        }
        config::Listener::Admin {
            address,
            allowed_net,
            server_crt,
            server_key,
        } => {
            let tls = match (server_crt, server_key) {
                (Some(cert), Some(key)) => Some(tls_files(cert, key, false, None)?),
                (None, None) => None,
                _ => bail!("both server-crt and server-key are needed, or neither"),
            };
            admin.push(AdminListener {
                id,
                address,
                allowed_net,
                tls,
                metrics,
            });
            return Ok(());
        }
    };
    listeners.push(Listener {
        resolver: builder.resolver(&resolver)?,
        metrics: ListenerMetrics::new(&id, &metrics),
        id: id.into(),
        address,
        allowed_net,
        limits: Limits::default(),
        transport,
    });
    Ok(())
}

fn tls_files(
    certificate: PathBuf,
    key: PathBuf,
    mutual_tls: bool,
    ca: Option<PathBuf>,
) -> anyhow::Result<TlsFiles> {
    ensure!(
        mutual_tls == ca.is_some(),
        "mutual-tls and ca only work together"
    );
    Ok(TlsFiles {
        certificate,
        key,
        client_ca: ca,
    })
}

enum Node {
    Upstream(Box<Upstream>),
    Group(Box<Group>),
    Router(config::Router),
}

impl From<Upstream> for Node {
    fn from(upstream: Upstream) -> Self {
        Self::Upstream(upstream.into())
    }
}

impl From<Group> for Node {
    fn from(group: Group) -> Self {
        Self::Group(group.into())
    }
}

impl From<config::Router> for Node {
    fn from(router: config::Router) -> Self {
        Self::Router(router)
    }
}

struct Builder {
    /// What isn't built yet.
    nodes: BTreeMap<String, Node>,
    built: HashMap<String, Arc<dyn Resolver>>,
    /// What is being built, outermost first.
    path: Vec<String>,
    blocklists: Vec<Arc<Blocklist>>,
    metrics: Arc<Metrics>,
    /// Loading the certificates of the system takes a while, so only once.
    system_tls: Option<Arc<rustls::ClientConfig>>,
}

impl Builder {
    /// The resolver with this ID, after building it and all that it uses.
    fn resolver(&mut self, id: &str) -> anyhow::Result<Arc<dyn Resolver>> {
        if let Some(resolver) = self.built.get(id) {
            return Ok(resolver.clone());
        }
        if self.path.iter().any(|p| p == id) {
            bail!("resolvers form a loop: {} -> {id}", self.path.join(" -> "));
        }
        let Some(node) = self.nodes.remove(id) else {
            bail!("resolver {id:?} doesn't exist");
        };
        self.path.push(id.to_owned());
        let resolver = match node {
            Node::Upstream(upstream) => self.upstream(id, *upstream),
            Node::Group(group) => self.group(id, *group),
            Node::Router(router) => self.router(id, router),
        }
        .with_context(|| format!("{id:?}"))?;
        self.path.pop();
        self.built.insert(id.to_owned(), resolver.clone());
        Ok(resolver)
    }

    fn optional(&mut self, id: Option<String>) -> anyhow::Result<Option<Arc<dyn Resolver>>> {
        id.map(|id| self.resolver(&id)).transpose()
    }

    fn upstream(&mut self, id: &str, upstream: Upstream) -> anyhow::Result<Arc<dyn Resolver>> {
        use UpstreamProtocol::{Doh, Doq, Dot, Tcp, Udp};
        let protocol = upstream.protocol;
        // Options that would be ignored are most likely mistakes.
        for (option, is_set, protocols) in [
            (
                "server-name",
                upstream.server_name.is_some(),
                &[Dot, Doq][..],
            ),
            ("ca", upstream.ca.is_some(), &[Dot, Doh, Doq]),
            (
                "client-crt",
                upstream.client_crt.is_some(),
                &[Dot, Doh, Doq],
            ),
            (
                "client-key",
                upstream.client_key.is_some(),
                &[Dot, Doh, Doq],
            ),
            ("enable-0rtt", upstream.enable_0rtt, &[Doq]),
            ("transport", upstream.transport.is_some(), &[Doh]),
            ("doh", upstream.doh.is_some(), &[Doh]),
            ("edns0-udp-size", upstream.edns0_udp_size.is_some(), &[Udp]),
        ] {
            ensure!(
                !is_set || protocols.contains(&protocol),
                "{option} has no effect with this protocol"
            );
        }
        let timeout = match upstream.query_timeout {
            Some(0) => bail!("query-timeout must not be 0"),
            Some(seconds) => Duration::from_secs(seconds),
            None => DEFAULT_QUERY_TIMEOUT,
        };
        let tls = if matches!(protocol, Udp | Tcp) {
            None
        } else {
            let client = match (&upstream.client_crt, &upstream.client_key) {
                (Some(certificate), Some(key)) => Some((certificate.as_path(), key.as_path())),
                (None, None) => None,
                _ => bail!("client-crt and client-key only work together"),
            };
            Some(self.tls(upstream.ca.as_deref(), client)?)
        };
        let bootstrap = upstream.bootstrap_address;
        if protocol == Doh {
            let doh = upstream.doh.unwrap_or_default();
            ensure!(doh.idle_timeout != Some(0), "idle-timeout must not be 0");
            let options = HttpsOptions {
                url: upstream.address,
                bootstrap,
                method: match doh.method {
                    config::HttpMethod::Get => HttpMethod::Get,
                    config::HttpMethod::Post => HttpMethod::Post,
                },
                timeout,
                idle_timeout: doh.idle_timeout.map(Duration::from_secs),
                tls: tls.expect("set above"),
                quic: upstream.transport == Some(HttpTransport::Quic),
            };
            return Ok(Arc::new(HttpsClient::new(id, options, &self.metrics)?));
        }

        let default_port = if tls.is_some() { 853 } else { 53 };
        let (name, port) = split_address(&upstream.address, default_port)?;
        let host = bootstrap.map_or_else(|| name.clone(), |ip| ip.to_string());
        let Some(config) = tls else {
            if protocol == Udp {
                let options = UdpOptions {
                    host,
                    port,
                    timeout,
                    payload: upstream.edns0_udp_size,
                };
                return Ok(Arc::new(UdpClient::new(id, options, &self.metrics)));
            }
            let options = rdns_upstream::Options {
                host,
                port,
                timeout,
                tls: None,
            };
            return Ok(Arc::new(StreamClient::new(id, options, &self.metrics)));
        };
        let name = upstream.server_name.unwrap_or(name);
        let server_name = ServerName::try_from(name.clone())
            .with_context(|| format!("invalid server name {name:?}"))?;
        if protocol == Doq {
            let options = QuicOptions {
                host,
                port,
                timeout,
                server_name: name,
                tls: config,
                early_data: upstream.enable_0rtt,
            };
            return Ok(Arc::new(QuicClient::new(id, options, &self.metrics)?));
        }
        let options = rdns_upstream::Options {
            host,
            port,
            timeout,
            tls: Some(Tls {
                server_name,
                config,
            }),
        };
        Ok(Arc::new(StreamClient::new(id, options, &self.metrics)))
    }

    fn tls(
        &mut self,
        ca: Option<&Path>,
        client: Option<(&Path, &Path)>,
    ) -> anyhow::Result<Arc<rustls::ClientConfig>> {
        if ca.is_some() || client.is_some() {
            return rdns_upstream::tls_config(ca, client);
        }
        if self.system_tls.is_none() {
            self.system_tls = Some(rdns_upstream::tls_config(None, None)?);
        }
        Ok(self.system_tls.clone().expect("set above"))
    }

    fn router(&mut self, id: &str, router: config::Router) -> anyhow::Result<Arc<dyn Resolver>> {
        ensure!(!router.routes.is_empty(), "there are no routes");
        let mut routes = Vec::new();
        for route in router.routes {
            let names = route.record_type.into_iter().chain(route.types);
            let types = names
                .map(|name| {
                    name.to_uppercase()
                        .parse()
                        .with_context(|| format!("invalid record type {name:?}"))
                })
                .collect::<anyhow::Result<_>>()?;
            routes.push(Route {
                types,
                resolver: self.resolver(&route.resolver)?,
            });
        }
        Ok(Arc::new(Router::new(id, routes, &self.metrics)))
    }

    fn group(&mut self, id: &str, group: Group) -> anyhow::Result<Arc<dyn Resolver>> {
        Ok(match group {
            Group::StaticResponder { rcode } => {
                Arc::new(StaticResponder::new(id, response_code(rcode)?))
            }
            Group::RateLimiter {
                resolvers,
                limit_resolver,
                requests,
                window,
                prefix4,
                prefix6,
            } => {
                ensure!(prefix4 <= 32, "prefix4 must not be over 32");
                ensure!(prefix6 <= 128, "prefix6 must not be over 128");
                Arc::new(IpRateLimiter::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    self.optional(limit_resolver)?,
                    limit(requests, window)?,
                    (prefix4, prefix6),
                    &self.metrics,
                ))
            }
            Group::TenantRateLimiter {
                resolvers,
                limit_resolver,
                requests,
                window,
            } => Arc::new(TenantRateLimiter::new(
                id,
                self.resolver(&resolvers.0)?,
                self.optional(limit_resolver)?,
                limit(requests, window)?,
                &self.metrics,
            )),
            Group::Blocklist {
                resolvers,
                blocklist_resolver,
                blocklist_refresh,
                blocklist_source,
                blocklist,
                blocklist_format,
            } => {
                let mut sources = Vec::new();
                if !blocklist.is_empty() {
                    sources.push(Source {
                        location: Location::Inline(blocklist),
                        format: list_format(blocklist_format),
                        allow_failure: false,
                    });
                }
                for list in blocklist_source {
                    let is_url = ["http://", "https://"]
                        .iter()
                        .any(|scheme| list.source.starts_with(scheme));
                    sources.push(Source {
                        location: if is_url {
                            Location::Http(list.source)
                        } else {
                            Location::File(list.source.into())
                        },
                        format: list_format(list.format),
                        allow_failure: list.allow_failure,
                    });
                }
                ensure!(!sources.is_empty(), "there is no blocklist");
                let refresh =
                    (blocklist_refresh > 0).then(|| Duration::from_secs(blocklist_refresh));
                let blocklist = Arc::new(Blocklist::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    self.optional(blocklist_resolver)?,
                    sources,
                    refresh,
                    &self.metrics,
                ));
                self.blocklists.push(blocklist.clone());
                blocklist
            }
            Group::Cache {
                resolvers,
                cache_negative_ttl,
                cache_rcode_max_ttl,
                cache_prefetch_trigger,
                cache_prefetch_eligible,
                backend,
            } => {
                let mut rcode_max_ttl = HashMap::new();
                for (code, ttl) in cache_rcode_max_ttl {
                    let number = code.parse().with_context(|| {
                        format!("invalid response code {code:?} in cache-rcode-max-ttl")
                    })?;
                    rcode_max_ttl.insert(response_code(number)?, ttl);
                }
                let options = rdns_cache::Options {
                    backend: cache_backend(backend)?,
                    negative_ttl: cache_negative_ttl,
                    rcode_max_ttl,
                    prefetch_trigger: cache_prefetch_trigger,
                    prefetch_eligible: cache_prefetch_eligible,
                };
                let next = self.resolver(&resolvers.0)?;
                Arc::new(Cache::new(id, next, options, &self.metrics)?)
            }
            Group::TtlModifier {
                resolvers,
                ttl_min,
                ttl_max,
            } => {
                let max = if ttl_max == 0 { u32::MAX } else { ttl_max };
                ensure!(ttl_min <= max, "ttl-min is over ttl-max");
                Arc::new(TtlModifier::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    ttl_min,
                    max,
                ))
            }
            Group::EcsModifier {
                resolvers,
                ecs_op,
                ecs_address,
                ecs_prefix4: prefix4,
                ecs_prefix6: prefix6,
            } => {
                ensure!(prefix4 <= 32, "ecs-prefix4 must not be over 32");
                ensure!(prefix6 <= 128, "ecs-prefix6 must not be over 128");
                ensure!(
                    ecs_address.is_none() || matches!(ecs_op, EcsOp::Add),
                    "ecs-address only has an effect with ecs-op \"add\""
                );
                let operation = match ecs_op {
                    EcsOp::Add => EcsOperation::Add {
                        address: ecs_address,
                        prefix4,
                        prefix6,
                    },
                    EcsOp::Privacy => EcsOperation::Privacy { prefix4, prefix6 },
                    EcsOp::Delete => EcsOperation::Delete,
                };
                Arc::new(EcsModifier::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    operation,
                ))
            }
            Group::FailBack {
                resolvers,
                reset_after,
                servfail_error,
            } => {
                ensure!(!resolvers.is_empty(), "there are no resolvers");
                let resolvers = resolvers
                    .iter()
                    .map(|id| self.resolver(id))
                    .collect::<anyhow::Result<_>>()?;
                Arc::new(FailBack::new(
                    id,
                    resolvers,
                    Duration::from_secs(reset_after),
                    servfail_error,
                    &self.metrics,
                ))
            }
            Group::QueryLog {
                resolvers,
                output_format: LogFormat::Json,
                output_file,
            } => {
                let next = self.resolver(&resolvers.0)?;
                let writer = LogWriter::new(id, output_file.as_deref(), &self.metrics)
                    .context("can't open output-file")?;
                Arc::new(QueryLog::new(id, next, writer))
            }
        })
    }
}

fn cache_backend(backend: CacheBackend) -> anyhow::Result<Backend> {
    Ok(match backend {
        CacheBackend::Memory { size } => Backend::Memory((size > 0).then_some(size)),
        CacheBackend::Redis {
            redis_address,
            redis_username,
            redis_password,
            redis_db,
            redis_key_prefix,
            redis_sync_set,
        } => {
            let (host, port) = split_address(&redis_address, 6379)?;
            let password =
                redis_password.map(|text| from_environment(text, |n| std::env::var(n).ok()));
            Backend::Valkey(ValkeyOptions {
                host,
                port,
                username: redis_username,
                password: password.transpose().context("redis-password")?,
                database: redis_db.into(),
                key_prefix: redis_key_prefix,
                sync_set: redis_sync_set,
            })
        }
    })
}

/// Replaces `${NAME}` by the value of that variable, and nothing else, so that
/// secrets don't have to be in the configuration.
fn from_environment(
    text: String,
    variable: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<String> {
    let name = text.strip_prefix("${").and_then(|t| t.strip_suffix('}'));
    let Some(name) = name else { return Ok(text) };
    variable(name)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("environment variable {name} is not set"))
}

fn response_code(number: u8) -> anyhow::Result<ResponseCode> {
    // Higher codes only exist in EDNS, which isn't used here.
    ensure!(number <= 15, "rcode {number} is not between 0 and 15");
    Ok(ResponseCode::from_low(number))
}

fn limit(requests: u32, window: u64) -> anyhow::Result<Limit> {
    ensure!(requests > 0, "requests must not be 0");
    ensure!(window > 0, "window must not be 0");
    Ok(Limit { requests, window })
}

fn list_format(format: ListFormat) -> Format {
    match format {
        ListFormat::Domain => Format::Domain,
        ListFormat::Hosts => Format::Hosts,
    }
}

/// Splits `host`, `host:port`, `[v6]` or `[v6]:port`.
fn split_address(address: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, port) = rest
            .split_once(']')
            .with_context(|| format!("invalid address {address:?}"))?;
        (
            host,
            port.strip_prefix(':').or(port.is_empty().then_some("")),
        )
    } else {
        match address.rsplit_once(':') {
            Some((host, _)) if host.contains(':') => (address, Some("")),
            Some((host, port)) => (host, Some(port)),
            None => (address, Some("")),
        }
    };
    let port = match port {
        Some("") if !address.ends_with(':') => Some(default_port),
        Some(port) => port.parse().ok().filter(|port| *port != 0),
        None => None,
    };
    match port {
        Some(port) if !host.is_empty() => Ok((host.to_owned(), port)),
        _ => bail!("invalid address {address:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTENER: &str = r#"
        [listeners.a]
        address = "127.0.0.1:0"
        protocol = "tcp"
        resolver = "b"
    "#;

    fn error(text: &str) -> String {
        let config = Config::parse(text).unwrap();
        format!("{:#}", build(config).err().expect("must be rejected"))
    }

    #[test]
    fn example_is_valid() {
        let text = include_str!("../../../examples/tenants.toml");
        let text = text.replace("${VALKEY_PASSWORD}", "secret");
        let pipeline = build(Config::parse(&text).unwrap()).unwrap();
        assert_eq!(pipeline.listeners.len(), 2);
        assert_eq!(pipeline.admin.len(), 1);
        assert_eq!(pipeline.blocklists.len(), 3);
    }

    #[test]
    fn listeners_example_is_valid() {
        let text = include_str!("../../../examples/listeners.toml");
        let pipeline = build(Config::parse(text).unwrap()).unwrap();
        assert_eq!(pipeline.listeners.len(), 7);
    }

    #[test]
    fn rejects_inconsistent_listeners_and_resolvers() {
        const TLS: &str = "server-crt = 'c'\nserver-key = 'k'";
        for (listener, expected) in [
            ("protocol = 'doh'".to_owned(), "or no-tls"),
            (format!("protocol = 'doh'\nno-tls = true\n{TLS}"), "no-tls"),
            (
                "protocol = 'doh'\nno-tls = true\ntransport = 'quic'".into(),
                "QUIC",
            ),
            (
                format!("protocol = 'doh'\ntransport = 'quic'\nproxy-protocol = true\n{TLS}"),
                "proxy-protocol",
            ),
            (
                format!("protocol = 'dot'\nmutual-tls = true\n{TLS}"),
                "mutual-tls",
            ),
            (format!("protocol = 'doq'\nca = 'ca'\n{TLS}"), "mutual-tls"),
        ] {
            let error = error(&format!(
                "[listeners.a]\naddress = '127.0.0.1:0'\nresolver = 'b'\n{listener}\n\
                 [groups.b]\ntype = 'static-responder'"
            ));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        for (resolver, expected) in [
            ("protocol = 'udp'\nserver-name = 'a'", "server-name"),
            ("protocol = 'tcp'\nedns0-udp-size = 1", "edns0-udp-size"),
            ("protocol = 'dot'\ndoh = {}", "doh"),
            ("protocol = 'dot'\nclient-crt = 'c'", "client-key"),
            ("protocol = 'doh'\nenable-0rtt = true", "enable-0rtt"),
            ("protocol = 'doh'", "invalid URL"),
        ] {
            let error = error(&format!(
                "{LISTENER}\n[resolvers.b]\naddress = 'dns.test'\n{resolver}"
            ));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
    }

    #[test]
    fn rejects_inconsistent_configuration() {
        assert!(error("").contains("no DNS listeners"));
        assert!(error(LISTENER).contains("doesn't exist"));
        for (group, expected) in [
            ("type = 'static-responder'\nrcode = 16", "rcode 16"),
            (
                "type = 'rate-limiter'\nresolvers = ['c']\nrequests = 0",
                "requests",
            ),
            (
                "type = 'rate-limiter'\nresolvers = ['c']\nrequests = 1\nprefix4 = 33",
                "prefix4",
            ),
            (
                "type = 'tenant-rate-limiter'\nresolvers = ['c']\nrequests = 1\nwindow = 0",
                "window",
            ),
            (
                "type = 'ttl-modifier'\nresolvers = ['c']\nttl-min = 2\nttl-max = 1",
                "ttl-min",
            ),
            ("type = 'fail-back'\nresolvers = []", "no resolvers"),
            ("type = 'blocklist-v2'\nresolvers = ['c']", "no blocklist"),
            (
                "type = 'cache'\nresolvers = ['c']\ncache-rcode-max-ttl = { NXDOMAIN = 1 }",
                "NXDOMAIN",
            ),
            ("type = 'fail-back'\nresolvers = ['c', 'd']", "b -> d -> b"),
        ] {
            let text = format!(
                "{LISTENER}\n[groups.b]\n{group}\n[groups.c]\ntype = 'static-responder'\n\
                 [groups.d]\ntype = 'ttl-modifier'\nresolvers = ['b']"
            );
            let error = error(&text);
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        let twice = "[groups.b]\ntype = 'static-responder'\n[routers.b]\nroutes = []";
        assert!(error(&format!("{LISTENER}\n{twice}")).contains("more than once"));
    }

    #[test]
    fn password_from_the_environment() {
        let read = |text: &str| {
            from_environment(text.into(), |name| match name {
                "SET" => Some("se$cret".into()),
                "EMPTY" => Some(String::new()),
                _ => None,
            })
        };
        assert_eq!(read("${SET}").unwrap(), "se$cret");
        assert_eq!(read("a${SET}").unwrap(), "a${SET}");
        for missing in ["${EMPTY}", "${UNSET}"] {
            let error = read(missing).unwrap_err().to_string();
            assert!(error.contains("is not set"), "{error}");
        }
    }

    #[test]
    fn splits_addresses() {
        for (address, expected) in [
            ("8.8.8.8:53", Some(("8.8.8.8", 53))),
            ("dns.example", Some(("dns.example", 853))),
            ("dns.example:1", Some(("dns.example", 1))),
            ("[::1]:53", Some(("::1", 53))),
            ("[::1]", Some(("::1", 853))),
            ("::1", Some(("::1", 853))),
            ("dns.example:", None),
            ("dns.example:0", None),
            ("dns.example:x", None),
            ("[::1]x", None),
            (":53", None),
            ("", None),
        ] {
            let result = split_address(address, 853).ok();
            let expected = expected.map(|(host, port)| (host.to_owned(), port));
            assert_eq!(result, expected, "{address:?}");
        }
    }
}
