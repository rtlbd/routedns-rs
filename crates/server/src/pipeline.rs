//! Turns a configuration into listeners connected to resolvers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::Name;
use jiff::civil::{Time, Weekday};
use jiff::{SignedDuration, Timestamp};
use rdns_cache::{
    Backend, Cache, CacheFile, Prefetch, PrefetchOptions, RequestDedup, Shuffle, ValkeyOptions,
    ValkeyServer,
};
use rdns_core::metrics::Metrics;
use rdns_core::{Resolver, Service};
use rdns_groups::{
    BdDomainList, BdDomains, BdNames, Blocklist, BlocklistOptions, ClientBlocklist, Conditions,
    DropAll, EcsModifier, EcsOperation, EdnsModifier, ExtendedError, FailBack, Failures, Fastest,
    FastestTcp, Format, IpRateLimiter, Limit, List, Lists, Location, LogFormat, LogWriter,
    NameLists, NetworkFormat, NetworkLists, OwnNames, QueryLog, Random, Replace, ResponseBlocklist,
    ResponseBlocklistOptions, ResponseCollapse, ResponseLists, ResponseMinimize, RoundRobin, Route,
    Router, Source, StaticOptions, StaticResponder, Syslog, SyslogOptions, SyslogServer, Template,
    TenantRateLimiter, TruncateRetry, TtlModifier, TtlSelect,
};
use rdns_lua::{Script, ScriptOptions};
use rdns_upstream::{
    HttpMethod, HttpsClient, HttpsOptions, Link, MAX_MESSAGE, OdohClient, OdohForwarder,
    OdohOptions, QuicClient, QuicOptions, StreamClient, Tls, UdpClient, UdpOptions, dtls_settings,
};
use regex::Regex;
use rustls::pki_types::ServerName;
use tracing::{info, warn};

use crate::accounts::Accounts;
use crate::admin::{AdminListener, DeviceReset};
use crate::alerts::{self, Alerts, WatchedResolver};
use crate::bans::Bans;
use crate::bd_lists::{self, BdLists};
use crate::certificate::Certificate;
use crate::config::{
    self, CacheBackend, Config, EcsOp, EdnsOp, Group, HttpTransport, ListFormat, Next, OdohMode,
    RedisNetwork, SyslogNetwork, Upstream, UpstreamProtocol, from_environment,
    lists_from_environment, optional_from_environment, words_from_environment,
};
use crate::connections::{self, ConnectionLimits};
use crate::control::{self, Control};
use crate::device_lock::DeviceLock;
use crate::device_report::Report;
use crate::forward_proxy::{self, HttpProxy, Socks5, Users};
use crate::history::History;
use crate::http::Http;
use crate::links::{self, Contacts, Links};
use crate::listener::{Front, Limits, Listener, ListenerMetrics, Transport};
use crate::machine::{self, DiskCheck, Machine, MemoryCheck, PacketCheck};
use crate::managed_lists::ManagedLists;
use crate::odoh::{self, Odoh};
use crate::panel::{Panel, parse_origin};
use crate::passes::Passes;
use crate::proxy::{DIRECT, NamePattern, ProxyListener, ProxyLog, ProxyMetrics, Timeouts};
use crate::reports::{Endpoint, Reports};
use crate::sessions::Sessions;
use crate::site_routes::{self, SiteRoutes};
use crate::sni_proxy::{self, Names, SniProxy};
use crate::tenant_source;
use crate::tenants::{TenantAccess, Tenants};
use crate::tls::TlsFiles;

/// Like RouteDNS.
const LOCATION_DATABASE: &str = "/usr/share/GeoIP/GeoLite2-City.mmdb";
const ASN_DATABASE: &str = "/usr/share/GeoIP/GeoLite2-ASN.mmdb";
/// Searching through more would take too long.
const MAX_QUERIES: u64 = 10_000_000;
/// Listeners, connections to upstream servers, and logs.
const OTHER_FILES: u64 = 500;
/// How often lists of the admin API are loaded, if the group doesn't say it.
const LISTS_REFRESH: u64 = 24 * 60 * 60;
const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Pipeline {
    /// How many files can be open at the same time with the connection limits.
    pub max_files: Option<u64>,
    pub listeners: Vec<Listener>,
    pub admin: Vec<AdminListener>,
    pub sni_proxies: Vec<SniProxy>,
    pub http_proxies: Vec<HttpProxy>,
    pub socks_proxies: Vec<Socks5>,
    /// They have to be started before queries are answered, and stopped at the
    /// end.
    pub services: Vec<Arc<dyn Service>>,
}

/// Validates the configuration and builds everything it describes, without
/// using the network.
pub fn build(mut config: Config) -> anyhow::Result<Pipeline> {
    leave_out_panel(&mut config).context("panel: origins")?;
    let metrics = Arc::new(Metrics::default());
    let mut builder = Builder {
        nodes: BTreeMap::new(),
        built: HashMap::new(),
        path: Vec::new(),
        services: Vec::new(),
        metrics: metrics.clone(),
        system_tls: None,
        proxy_log: None,
        certificates: HashMap::new(),
        tenants: None,
        bans: None,
        managed_lists: None,
        list_files: Vec::new(),
        bd_lists: None,
        bd_domains: Arc::default(),
        own_names: Arc::default(),
        site_routes: None,
        connections: None,
        device_lock: None,
        passes: None,
        sessions: Arc::default(),
        reset: None,
        history: None,
        machine: None,
        panel: None,
        upstreams: Vec::new(),
        outgoing: Vec::new(),
        links: None,
        incoming: Arc::default(),
        serves_tenants: config
            .listeners
            .values()
            .any(config::Listener::serves_tenants),
        alerts: None,
        alternatives: HashSet::new(),
    };
    if let Some(options) = config.alerts {
        let has_api = |listener: &config::Listener| matches!(listener, config::Listener::Admin { api, panel, .. } if api.is_some() || *panel);
        ensure!(
            options.telegram.is_some() || config.listeners.values().any(has_api),
            "[alerts] has no effect without [alerts.telegram] or an admin listener with api or panel"
        );
        // Without any of them, it is at least that of the whole system.
        let panel = config.panel.as_ref().map(|panel| &panel.file);
        let file = panel.or(options.file.as_ref());
        let folder = file.map_or(Path::new("/"), |file| machine::folder(file));
        let disk = DiskCheck(folder.to_owned());
        let alerts = Alerts::new(options, alerts::INTERVAL).context("alerts")?;
        alerts.watch(Arc::new(disk));
        alerts.watch(Arc::new(MemoryCheck));
        alerts.watch(Arc::new(PacketCheck::default()));
        builder.alerts = Some(Arc::new(alerts));
        let groups = config.groups.values();
        builder.alternatives = groups.flat_map(alternatives).cloned().collect();
    }
    if let Some(bans) = config.bans {
        ensure!(bans.refresh > 0, "bans: refresh must not be 0");
        let refresh = Duration::from_secs(bans.refresh);
        let sessions = builder.sessions.clone();
        let bans = Arc::new(Bans::new(bans.file, refresh, sessions));
        builder.services.push(bans.clone());
        builder.bans = Some(bans);
    }
    let connections = config.connection_limits.as_ref().map(|l| l.total);
    if let Some(limits) = config.connection_limits {
        let limits = connection_limits(limits).context("connection-limits")?;
        builder.connections = Some(Arc::new(limits));
    }
    let has_proxy_log = config.proxy_log.is_some();
    if let Some(log) = config.proxy_log {
        let writer = LogWriter::new("proxy-log", log.output_file.as_deref(), &metrics);
        builder.proxy_log = Some(ProxyLog {
            writer: Arc::new(writer.context("proxy-log: can't open output-file")?),
            format: log_format(log.output_format),
        });
    }
    if let Some(lock) = config.device_lock {
        ensure!(
            lock.devices > 0 && lock.ttl > 0,
            "device-lock: devices and ttl must not be 0"
        );
        let ttl = Duration::from_secs(lock.ttl.into());
        let mut devices = DeviceLock::new(lock.devices, ttl);
        let has_report = lock.report.is_some();
        if let Some(report) = lock.report {
            let report = device_report(report, &metrics).context("device-lock.report")?;
            devices = devices.with_report(report);
        }
        let devices = Arc::new(devices);
        if has_report {
            builder.services.push(devices.clone());
        }
        if let Some(token) = lock.reset_token {
            let token = from_environment(token, |name| std::env::var(name).ok())
                .context("device-lock: reset-token")?;
            ensure!(!token.is_empty(), "device-lock: reset-token is empty");
            builder.reset = Some(DeviceReset {
                lock: devices.clone(),
                token,
            });
        }
        builder.device_lock = Some(devices);
    }
    if let Some(panel) = config.panel {
        let machine = Machine::open(&panel.file).context("panel: file")?;
        let machine = Arc::new(machine);
        builder.services.push(machine.clone());
        builder.machine = Some(machine);
        let (panel, history) = build_panel(panel, &metrics).context("panel")?;
        builder.services.push(history.clone());
        builder.services.push(panel.clone());
        builder.panel = Some(panel);
        builder.history = Some(history);
    }
    if let Some(tenants) = config.tenants {
        ensure!(tenants.refresh > 0, "tenants: refresh must not be 0");
        let zone = from_environment(tenants.zone, |name| std::env::var(name).ok());
        let zone = zone.context("tenants: zone")?;
        ensure!(!zone.trim_matches('.').is_empty(), "tenants: zone is empty");
        let refresh = Duration::from_secs(tenants.refresh);
        let (map, suspended) = (tenants.map, tenants.suspended_map);
        let source = tenants.source.map(|source| {
            let options = tenant_source::Options {
                url: from_environment(source.url, |name| std::env::var(name).ok())?,
                key: from_environment(source.key, |name| std::env::var(name).ok())?,
                interval: Duration::from_secs(source.interval),
                max_shrink: source.max_shrink,
                time_zone: source.time_zone,
            };
            tenant_source::Source::new(options, &metrics)
        });
        let source = source.transpose().context("tenants.source")?;
        let tenants = Tenants::new(
            &zone,
            map,
            suspended,
            refresh,
            source,
            &metrics,
            builder.sessions.clone(),
        );
        let tenants = Arc::new(tenants);
        builder.services.push(tenants.clone());
        builder.tenants = Some(tenants);
    }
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

    if let Some(options) = config.links {
        // The other server notices if this one is gone.
        ensure!(
            (1..=links::MAX_INTERVAL).contains(&options.interval),
            "links: interval must be from 1 to {}",
            links::MAX_INTERVAL
        );
        ensure!(
            !builder.outgoing.is_empty(),
            "[links] has no effect without a resolver with protocol \"tcp\" and proxy-protocol"
        );
        let interval = Duration::from_secs(options.interval);
        let outgoing = std::mem::take(&mut builder.outgoing);
        let links = Arc::new(Links::new(options.file, interval, outgoing));
        builder.services.push(links.clone());
        builder.links = Some(links);
    }

    builder.passes = passes(config.passes, &config.listeners, &builder)?;
    if let Some(passes) = &builder.passes {
        builder.services.push(passes.clone());
    }

    if let Some(options) = config.site_routes {
        let routes = site_routes(options, &config.listeners, &mut builder);
        let routes = routes.context("site-routes")?;
        builder.services.push(routes.clone());
        builder.site_routes = Some(routes);
    }

    let mut listeners = Vec::new();
    let mut admin = Vec::new();
    let mut sni_proxies = Vec::new();
    let mut http_proxies = Vec::new();
    let mut socks_proxies = Vec::new();
    for (id, listener) in config.listeners {
        let context = format!("listener {id:?}");
        let route_names = route_names(&listener);
        let result = match listener {
            config::Listener::SniProxy {
                address,
                additional_ports,
                allowed_net,
                routes,
                subscribers,
            } => sni_routes(routes, &mut builder).and_then(|routes| {
                let address = address.with_default(443);
                let mut listener = builder.proxy(id, address, allowed_net);
                listener.additional_ports = additional_ports;
                let mut proxy = SniProxy::new(listener, routes);
                if let (Some(_), Some(passes)) = (subscribers, &builder.passes) {
                    ensure!(
                        proxy.routes.iter().any(|r| !matches!(r.names, Names::All)),
                        "subscribers has no effect without a route with names or bd-route"
                    );
                    proxy = proxy.with_passes(passes.clone(), &builder.metrics);
                }
                if let Some(routes) = &builder.site_routes {
                    proxy = proxy.with_site_routes(routes.clone());
                }
                if let Some(alerts) = &builder.alerts {
                    proxy = proxy.with_alerts(alerts, route_names);
                }
                sni_proxies.push(proxy);
                Ok(())
            }),
            config::Listener::HttpProxy(proxy) => forward_proxy(id, proxy, 3128, &mut builder)
                .map(|options| http_proxies.push(HttpProxy(options))),
            config::Listener::Socks5(proxy) => forward_proxy(id, proxy, 1080, &mut builder)
                .map(|options| socks_proxies.push(Socks5(options))),
            listener => add_listener(id, listener, &mut builder, &mut listeners, &mut admin),
        };
        result.context(context)?;
    }
    let has_proxies =
        !sni_proxies.is_empty() || !http_proxies.is_empty() || !socks_proxies.is_empty();
    ensure!(
        !listeners.is_empty() || has_proxies,
        "no listeners for DNS and no proxies are configured"
    );
    ensure!(
        !has_proxy_log || has_proxies,
        "[proxy-log] has no effect without a proxy"
    );
    let gives_passes = |l: &Listener| l.front.as_ref().is_some_and(|f| f.passes.is_some());
    ensure!(
        builder.passes.is_none()
            || listeners
                .iter()
                .any(|l| l.tenants.is_some() || gives_passes(l)),
        "subscribers needs a listener with tenant-from-sni or trusted-proxy, or nobody gets a pass"
    );
    ensure!(
        builder.tenants.is_none()
            || listeners
                .iter()
                .any(|l| l.tenants.is_some() || gives_passes(l)),
        "[tenants] has no effect without a listener with tenant-from-sni"
    );
    ensure!(
        builder.device_lock.is_none() || listeners.iter().any(|l| l.tenants.is_some()),
        "[device-lock] has no effect without a listener with tenant-from-sni"
    );
    ensure!(
        builder.reset.is_none() || !admin.is_empty(),
        "device-lock: reset-token has no effect without an admin listener"
    );
    let endpoints = listeners.iter().map(|listener| Endpoint {
        id: listener.id.to_string(),
        protocol: listener.transport.name(),
        address: listener.address.to_string(),
    });
    let reports = Reports {
        history: builder.history,
        machine: builder.machine,
        listeners: endpoints.collect(),
        upstreams: builder.upstreams.into(),
    };
    let mut controls: Vec<_> = admin
        .iter_mut()
        .filter_map(|a| a.control.as_mut())
        .collect();
    ensure!(
        builder.panel.is_none() || controls.iter().any(|control| control.panel.is_some()),
        "[panel] has no effect without an admin listener with panel = true"
    );
    for control in &mut controls {
        control.reports = reports.clone();
    }
    let connects_directly = |transport: &Transport| match transport {
        Transport::Udp => false,
        Transport::Tcp { proxy_protocol, .. } => !proxy_protocol,
        Transport::Quic { .. } | Transport::Dtls(_) => true,
    };
    ensure!(
        builder.connections.is_none()
            || has_proxies
            || listeners
                .iter()
                .any(|l| l.tenants.is_some() || connects_directly(&l.transport)),
        "[connection-limits] has no effect: clients only come over UDP or through a proxy"
    );
    if let Some(alerts) = &builder.alerts {
        for certificate in builder.certificates.values() {
            alerts.watch(certificate.clone());
        }
        if let Some(tenants) = &builder.tenants {
            alerts.watch(tenants.clone());
        }
        if let Some(lists) = &builder.managed_lists {
            alerts.watch(lists.clone());
        }
        if let Some((_, lists)) = &builder.bd_lists {
            alerts.watch(lists.clone());
        }
        if let Some(links) = &builder.links {
            alerts.watch(links.clone());
        }
        if let Some(routes) = &builder.site_routes {
            alerts.watch(routes.clone());
        }
        alerts.watch(builder.incoming.clone());
        builder.services.push(alerts.clone());
    }
    // Those of proxies need another one for the site.
    let files = if has_proxies { 2 } else { 1 };
    Ok(Pipeline {
        max_files: connections.map(|total| files * u64::from(total) + OTHER_FILES),
        listeners,
        admin,
        sni_proxies,
        http_proxies,
        socks_proxies,
        services: builder.services,
    })
}

fn passes(
    options: Option<config::Passes>,
    listeners: &BTreeMap<String, config::Listener>,
    builder: &Builder,
) -> anyhow::Result<Option<Arc<Passes>>> {
    let modes = listeners
        .iter()
        .filter_map(|(id, listener)| match listener {
            config::Listener::SniProxy { subscribers, .. } => Some((id, (*subscribers)?)),
            _ => None,
        });
    let modes: Vec<_> = modes.collect();
    let Some((_, mode)) = modes.first().copied() else {
        ensure!(
            options.is_none(),
            "[passes] has no effect without an SNI proxy with subscribers"
        );
        return Ok(None);
    };
    if let Some((id, _)) = modes.iter().find(|(_, other)| *other != mode) {
        bail!("listener {id:?}: subscribers must be the same for all SNI proxies that have it");
    }
    let tenants = builder.tenants.clone();
    let tenants = tenants.context("subscribers needs [tenants]")?;
    let config::Passes { ttl, file } = options.unwrap_or_default();
    ensure!(ttl > 0, "passes: ttl must not be 0");
    let ttl = Duration::from_secs(ttl.into());
    Ok(Some(Arc::new(Passes::new(tenants, mode, ttl, file))))
}

/// Without the address of a panel in the environment, there is none, so that one
/// configuration is for both.
fn leave_out_panel(config: &mut Config) -> anyhow::Result<()> {
    let Some(panel) = &mut config.panel else {
        return Ok(());
    };
    ensure!(!panel.origins.is_empty(), "there are none");
    let origins = std::mem::take(&mut panel.origins);
    panel.origins = lists_from_environment(origins, |name| std::env::var(name).ok())?;
    if panel.origins.is_empty() {
        info!("there is no panel, since its origins are empty");
        config.panel = None;
        for listener in config.listeners.values_mut() {
            if let config::Listener::Admin { panel, .. } = listener {
                *panel = false;
            }
        }
    }
    Ok(())
}

fn build_panel(
    panel: config::Panel,
    metrics: &Metrics,
) -> anyhow::Result<(Arc<Panel>, Arc<History>)> {
    let config::Panel {
        origins,
        file,
        queries,
    } = panel;
    ensure!(
        (1..=MAX_QUERIES).contains(&queries),
        "queries must be 1 to {MAX_QUERIES}"
    );
    let headers = origins.iter().map(|origin| parse_origin(origin));
    let headers = headers.collect::<Result<_, _>>().context("origins")?;
    let lost = metrics.counter("panel.queries.lost");
    let history = History::open(&file, queries, lost).context("file")?;
    let accounts = Accounts::open(&file, origins).context("file")?;
    Ok((Arc::new(Panel::new(headers, accounts)), Arc::new(history)))
}

/// For a listener with one of them.
fn control(
    id: &str,
    api: Option<config::AdminApi>,
    has_panel: bool,
    builder: &Builder,
) -> anyhow::Result<Control> {
    let key = |key: String| {
        let key = from_environment(key, |name| std::env::var(name).ok())?;
        ensure!(
            key.len() >= control::MIN_KEY,
            "a key needs at least {} characters, such as those from: openssl rand -hex 32",
            control::MIN_KEY
        );
        Ok(key)
    };
    let (all, read) = api.map_or((None, None), |api| (Some(api.key), api.read_key));
    let read_key = read.map(key).transpose().context("api: read-key")?;
    let key = all.map(key).transpose().context("api: key")?;
    ensure!(
        read_key.is_none() || read_key != key,
        "api: key and read-key must be different"
    );
    let panel = has_panel.then(|| builder.panel.clone().context("panel = true needs [panel]"));
    Ok(Control {
        key,
        read_key,
        panel: panel.transpose()?,
        // The listeners aren't known yet.
        reports: Reports::default(),
        tenants: builder.tenants.clone(),
        bans: builder.bans.clone(),
        lists: builder.managed_lists.clone(),
        bd: builder.bd_lists.as_ref().map(|(_, lists)| lists.clone()),
        device_lock: builder.device_lock.clone(),
        passes: builder.passes.clone(),
        site_routes: builder.site_routes.clone(),
        links: builder.links.clone(),
        incoming: builder.incoming.clone(),
        alerts: builder.alerts.clone(),
        sessions: builder.sessions.clone(),
        serves_tenants: builder.serves_tenants,
        metrics: builder.metrics.clone(),
        started: Timestamp::now(),
        denied: builder.metrics.counter(&format!("listener.{id}.denied")),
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
    let mut sni = (false, None);
    let mut front = None;
    let (address, resolver, allowed_net, transport) = match listener {
        config::Listener::Udp {
            address,
            resolver,
            allowed_net,
        } => (
            address.with_default(53),
            resolver,
            allowed_net,
            Transport::Udp,
        ),
        config::Listener::Tcp {
            address,
            resolver,
            allowed_net,
            proxy_protocol,
            trusted_proxy,
            shared_secret,
        } => {
            ensure!(
                shared_secret.is_none() || trusted_proxy.is_some(),
                "shared-secret needs trusted-proxy"
            );
            if let Some(networks) = trusted_proxy {
                ensure!(
                    proxy_protocol,
                    "trusted-proxy has no effect without proxy-protocol"
                );
                ensure!(!networks.is_empty(), "trusted-proxy is empty");
                front = Some(Front {
                    networks,
                    passes: builder.passes.clone(),
                    link: link(&id, shared_secret)?,
                    incoming: builder.incoming.clone(),
                });
            }
            let transport = Transport::Tcp {
                proxy_protocol,
                tls: None,
                http: None,
            };
            (address.with_default(53), resolver, allowed_net, transport)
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
            tenant_from_sni,
            inactive_resolver,
        } => {
            sni = (tenant_from_sni, inactive_resolver);
            let transport = Transport::Tcp {
                proxy_protocol,
                tls: Some(builder.tls_files(server_crt, server_key, mutual_tls, ca)?),
                http: None,
            };
            (address.with_default(853), resolver, allowed_net, transport)
        }
        config::Listener::Dtls {
            address,
            resolver,
            allowed_net,
            server_crt,
            server_key,
            mutual_tls,
            ca,
        } => {
            let transport =
                Transport::Dtls(builder.tls_files(server_crt, server_key, mutual_tls, ca)?);
            (address.with_default(853), resolver, allowed_net, transport)
        }
        config::Listener::Doq {
            address,
            resolver,
            allowed_net,
            server_crt,
            server_key,
            mutual_tls,
            ca,
            tenant_from_sni,
            inactive_resolver,
        } => {
            sni = (tenant_from_sni, inactive_resolver);
            let transport = Transport::Quic {
                tls: builder.tls_files(server_crt, server_key, mutual_tls, ca)?,
                http: None,
            };
            (address.with_default(853), resolver, allowed_net, transport)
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
            tenant_from_sni,
            inactive_resolver,
            frontend,
        } => {
            ensure!(!no_tls || !tenant_from_sni, "tenant-from-sni needs TLS");
            sni = (tenant_from_sni, inactive_resolver);
            let tls = match (no_tls, server_crt, server_key) {
                (false, Some(cert), Some(key)) => {
                    Some(builder.tls_files(cert, key, mutual_tls, ca)?)
                }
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
            (address.with_default(443), resolver, allowed_net, transport)
        }
        config::Listener::Odoh {
            address,
            resolver,
            allowed_net,
            server_crt,
            server_key,
            mutual_tls,
            ca,
            odoh_mode,
            key_seed,
            allow_doh,
            odoh_targets,
        } => {
            let has_target = odoh_mode != OdohMode::Proxy;
            ensure!(
                has_target || (key_seed.is_none() && !allow_doh),
                "key-seed and allow-doh have no effect without a target"
            );
            let target = if has_target {
                let seed = key_seed.map(odoh_seed).transpose().context("key-seed")?;
                let seed = seed.unwrap_or_else(|| rand::random::<[u8; 32]>().into());
                Some(odoh::Target::new(&seed, allow_doh)?)
            } else {
                None
            };
            let proxy = if odoh_mode == OdohMode::Target {
                ensure!(
                    odoh_targets.is_none(),
                    "odoh-targets has no effect without a proxy"
                );
                None
            } else {
                ensure!(
                    odoh_targets.as_ref().is_none_or(|t| !t.is_empty()),
                    "odoh-targets is empty"
                );
                let tls = builder.tls(None, None)?;
                let targets = odoh_targets.unwrap_or_default();
                Some(OdohForwarder::new(targets, &tls).context("odoh-targets")?)
            };
            let odoh = Odoh { target, proxy };
            let transport = Transport::Tcp {
                proxy_protocol: false,
                tls: Some(builder.tls_files(server_crt, server_key, mutual_tls, ca)?),
                http: Some(Http::oblivious(&id, odoh, &metrics)),
            };
            (address.with_default(443), resolver, allowed_net, transport)
        }
        config::Listener::Admin {
            address,
            allowed_net,
            server_crt,
            server_key,
            api,
            panel,
        } => {
            let tls = match (server_crt, server_key) {
                (Some(cert), Some(key)) => Some(builder.tls_files(cert, key, false, None)?),
                (None, None) => None,
                _ => bail!("both server-crt and server-key are needed, or neither"),
            };
            let address = address.with_default(443);
            let has_control = api.is_some() || panel;
            let control = has_control.then(|| control(&id, api, panel, builder));
            let control = control.transpose()?;
            if control.is_some() && tls.is_none() && !address.ip().is_loopback() {
                warn!(listener = %id, "others may see the keys and passwords: there is no server-crt");
            }
            admin.push(AdminListener {
                id,
                address,
                allowed_net,
                tls,
                metrics,
                reset: builder.reset.clone(),
                control,
            });
            return Ok(());
        }
        config::Listener::SniProxy { .. }
        | config::Listener::HttpProxy(_)
        | config::Listener::Socks5(_) => unreachable!("they don't answer queries"),
    };
    let tenants = match sni {
        (false, None) => None,
        (false, Some(_)) => bail!("inactive-resolver has no effect without tenant-from-sni"),
        (true, None) => bail!("tenant-from-sni needs an inactive-resolver"),
        (true, Some(inactive)) => Some(TenantAccess {
            tenants: builder
                .tenants
                .clone()
                .context("tenant-from-sni needs [tenants]")?,
            inactive: builder.resolver(&inactive)?,
            passes: builder.passes.clone(),
        }),
    };
    listeners.push(Listener {
        tenants,
        bans: builder.bans.clone(),
        connections: builder.connections.clone(),
        device_lock: builder.device_lock.clone(),
        sessions: builder.sessions.clone(),
        resolver: builder.resolver(&resolver)?,
        metrics: ListenerMetrics::new(&id, &metrics),
        history: builder.history.clone(),
        id: id.into(),
        address,
        allowed_net,
        front,
        limits: Limits::default(),
        transport,
    });
    Ok(())
}

/// The encryption that belongs to a secret, unless it is empty.
fn link(id: &str, secret: Option<String>) -> anyhow::Result<Option<Link>> {
    let Some(secret) = secret else {
        return Ok(None);
    };
    let secret = optional_from_environment(secret, |name| std::env::var(name).ok());
    let Some(secret) = secret.context("shared-secret")? else {
        warn!(id, "shared-secret is empty, so there is no encryption");
        return Ok(None);
    };
    Link::new(&secret).context("shared-secret").map(Some)
}

fn device_report(report: config::DeviceReport, metrics: &Metrics) -> anyhow::Result<Report> {
    let url = from_environment(report.url, |name| std::env::var(name).ok())?;
    let key = from_environment(report.key, |name| std::env::var(name).ok())?;
    let interval = Duration::from_secs(report.interval);
    Report::new(&url, &key, interval, metrics)
}

fn log_format(format: config::LogFormat) -> LogFormat {
    match format {
        config::LogFormat::Text => LogFormat::Text,
        config::LogFormat::Json => LogFormat::Json,
    }
}

fn forward_proxy(
    id: String,
    proxy: config::ForwardProxy,
    default_port: u16,
    builder: &mut Builder,
) -> anyhow::Result<forward_proxy::Options> {
    let mut users = Users::default();
    for (user, number) in proxy.users.iter().flatten().zip(1..) {
        let user = from_environment(user.clone(), |name| std::env::var(name).ok());
        user.and_then(|user| users.add(&user))
            .with_context(|| format!("user {number}"))?;
    }
    let is_empty = proxy.users.as_ref().is_some_and(Vec::is_empty);
    ensure!(!is_empty, "users is empty");
    let networks = proxy.allowed_net.unwrap_or_default();
    // Others would use it for attacks, which seem to come from this server.
    let is_open = networks.is_empty() || networks.iter().any(|net| net.prefix_len() == 0);
    ensure!(
        proxy.users.is_some() || !is_open,
        "users or an allowed-net are needed, or anyone could use this server for any site"
    );
    let is_empty = proxy.names.as_ref().is_some_and(Vec::is_empty);
    ensure!(!is_empty, "names is empty");
    let names = proxy.names.iter().flatten().map(|n| NamePattern::parse(n));
    let is_empty = proxy.ports.as_ref().is_some_and(Vec::is_empty);
    ensure!(!is_empty, "ports is empty");
    let address = proxy.address.with_default(default_port);
    let mut listener = builder.proxy(id, address, networks);
    listener.any_site = true;
    Ok(forward_proxy::Options {
        listener,
        users,
        names: names.collect::<anyhow::Result<_>>()?,
        ports: proxy.ports.unwrap_or_default(),
        resolver: builder.resolver(&proxy.resolver)?,
    })
}

/// What to call the routes of an SNI proxy in alerts.
fn route_names(listener: &config::Listener) -> Vec<String> {
    let config::Listener::SniProxy { routes, .. } = listener else {
        return Vec::new();
    };
    let names = routes.iter().zip(1..);
    let names = names.map(|(route, number)| match &route.bd_route {
        Some(name) => name.clone(),
        None => number.to_string(),
    });
    names.collect()
}

fn site_routes(
    options: config::SiteRoutes,
    listeners: &BTreeMap<String, config::Listener>,
    builder: &mut Builder,
) -> anyhow::Result<Arc<SiteRoutes>> {
    let is_proxy = |l: &config::Listener| matches!(l, config::Listener::SniProxy { .. });
    ensure!(
        listeners.values().any(is_proxy),
        "has no effect without an SNI proxy"
    );
    let interval = options.check_interval;
    ensure!(
        (1..=3600).contains(&interval),
        "check-interval must be 1 to 3600"
    );
    let resolver = builder.resolver(&options.resolver)?;
    ensure!(
        builder.bd_lists.is_some(),
        "there is no bd-domain-list with routes"
    );
    let routes = SiteRoutes::new(site_routes::Options {
        file: options.file,
        resolver,
        domains: builder.bd_domains.clone(),
        own_names: builder.own_names.clone(),
        interval: Duration::from_secs(interval),
    });
    Ok(Arc::new(routes))
}

fn sni_routes(
    routes: Vec<config::SniRoute>,
    builder: &mut Builder,
) -> anyhow::Result<Vec<sni_proxy::Route>> {
    ensure!(!routes.is_empty(), "routes is empty");
    let last = routes.len();
    let routes = routes.into_iter().zip(1..).map(|(route, number)| {
        let route = sni_route(route, builder).with_context(|| format!("route {number}"))?;
        ensure!(
            !matches!(route.names, Names::All) || number == last,
            "route {number} has no names, so those after it have no effect"
        );
        Ok(route)
    });
    routes.collect()
}

fn sni_route(route: config::SniRoute, builder: &mut Builder) -> anyhow::Result<sni_proxy::Route> {
    let log = route.log;
    let names = match (route.names, route.bd_route) {
        (Some(_), Some(_)) => bail!("either names or bd-route, not both"),
        (None, None) => Names::All,
        (Some(names), None) => {
            ensure!(!names.is_empty(), "names is empty");
            let names = names.iter().map(|name| NamePattern::parse(name));
            Names::These(names.collect::<anyhow::Result<_>>()?)
        }
        (None, Some(name)) => {
            let lists = builder.bd_lists.as_ref();
            let (_, lists) = lists.context("bd-route: there is no bd-domain-list with routes")?;
            Names::Bd {
                domains: builder.bd_domains.clone(),
                route: lists
                    .find_route(&name)
                    .with_context(|| format!("bd-route: {name:?}"))?,
                own_names: builder.own_names.clone(),
            }
        }
    };
    let has_names = !matches!(names, Names::All);
    let servers = route.servers.map(|servers| {
        let servers = servers.into_iter().zip(1..).map(|(server, number)| {
            let server = from_environment(server, |name| std::env::var(name).ok());
            server.with_context(|| format!("server {number}"))
        });
        servers.collect::<anyhow::Result<Vec<_>>>()
    });
    let servers = servers.transpose()?;
    let is_direct = servers.as_ref().is_none_or(|servers| {
        // Such as from an environment variable
        matches!(servers.as_slice(), [server] if server == DIRECT)
    });
    let servers = match (route.resolver, servers) {
        (Some(resolver), _) if is_direct => {
            // Clients choose where it connects to.
            ensure!(has_names, "names or bd-route are needed with a resolver");
            ensure!(
                route.balance.is_none() && !route.proxy_protocol,
                "balance and proxy-protocol only work with servers"
            );
            let target = sni_proxy::Target::Site(builder.resolver(&resolver)?);
            return Ok(sni_proxy::Route {
                names,
                target,
                log,
                check: None,
            });
        }
        (None, Some(_)) if is_direct => bail!("\"direct\" needs a resolver as well"),
        (_, Some(servers)) => servers,
        _ => bail!("a resolver or servers are needed"),
    };
    ensure!(!servers.is_empty(), "servers is empty");
    let servers = servers.into_iter().zip(1..).map(|(server, number)| {
        let server = sni_proxy::Server::parse(&server);
        server.with_context(|| format!("server {number}"))
    });
    let servers: Vec<_> = servers.collect::<anyhow::Result<_>>()?;
    if servers.iter().any(|server| server.is_proxy()) {
        ensure!(
            has_names,
            "names or bd-route are needed for an HTTP or SOCKS5 proxy"
        );
        ensure!(
            !route.proxy_protocol,
            "proxy-protocol doesn't work with an HTTP or SOCKS5 proxy"
        );
    }
    let balance = match route.balance {
        None | Some(config::Balance::FailBack) => sni_proxy::Balance::FailBack,
        Some(config::Balance::RoundRobin) => sni_proxy::Balance::RoundRobin,
    };
    let servers = sni_proxy::Servers::new(servers, balance, route.proxy_protocol);
    let target = sni_proxy::Target::Servers(servers);
    Ok(sni_proxy::Route {
        names,
        target,
        log,
        check: None,
    })
}

/// Reads a seed that is written in hexadecimal.
fn odoh_seed(text: String) -> anyhow::Result<Vec<u8>> {
    let text = from_environment(text, |name| std::env::var(name).ok())?;
    let seed = from_hex(&text)?;
    // As many as `openssl rand -hex 16`, which RouteDNS recommends.
    ensure!(seed.len() >= 16, "has less than 16 bytes");
    Ok(seed)
}

fn from_hex(text: &str) -> anyhow::Result<Vec<u8>> {
    let digits: Option<Vec<_>> = text.chars().map(|c| c.to_digit(16)).collect();
    let digits = digits.filter(|digits| digits.len().is_multiple_of(2));
    let digits = digits.context("isn't valid hexadecimal")?;
    let bytes = digits.chunks(2).map(|pair| (pair[0] << 4 | pair[1]) as u8);
    Ok(bytes.collect())
}

fn connection_limits(limits: config::ConnectionLimits) -> anyhow::Result<ConnectionLimits> {
    let limit = |name, limit: config::ConnectionLimit| {
        ensure!(
            limit.open > 0 && limit.new > 0 && limit.window > 0,
            "{name}: open, new and window must not be 0"
        );
        Ok(connections::Limit {
            open: limit.open,
            new: limit.new,
            window: Duration::from_secs(limit.window.into()),
        })
    };
    ensure!(limits.total > 0, "total must not be 0");
    let (address, tenant) = (
        limit("address", limits.address)?,
        limit("tenant", limits.tenant)?,
    );
    Ok(ConnectionLimits::new(limits.total, address, tenant))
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
    services: Vec<Arc<dyn Service>>,
    tenants: Option<Arc<Tenants>>,
    bans: Option<Arc<Bans>>,
    managed_lists: Option<Arc<ManagedLists>>,
    list_files: Vec<PathBuf>,
    /// With the ID of the group that has them.
    bd_lists: Option<(String, Arc<BdLists>)>,
    bd_domains: Arc<BdDomains>,
    /// Those of the managed lists. They count more than Bangladeshi names.
    own_names: Arc<OwnNames>,
    site_routes: Option<Arc<SiteRoutes>>,
    connections: Option<Arc<ConnectionLimits>>,
    device_lock: Option<Arc<DeviceLock>>,
    passes: Option<Arc<Passes>>,
    sessions: Arc<Sessions>,
    reset: Option<DeviceReset>,
    history: Option<Arc<History>>,
    machine: Option<Arc<Machine>>,
    panel: Option<Arc<Panel>>,
    /// For the API.
    upstreams: Vec<Endpoint>,
    /// The servers that are told who the client is.
    outgoing: Vec<links::Link>,
    links: Option<Arc<Links>>,
    incoming: Arc<Contacts>,
    /// Whether a listener finds tenants by the server name.
    serves_tenants: bool,
    metrics: Arc<Metrics>,
    /// Loading the certificates of the system takes a while, so only once.
    system_tls: Option<Arc<rustls::ClientConfig>>,
    proxy_log: Option<ProxyLog>,
    /// By their files, since listeners can share them.
    certificates: HashMap<(PathBuf, PathBuf), Arc<Certificate>>,
    alerts: Option<Arc<Alerts>>,
    /// Resolvers in groups that use another one if they fail.
    alternatives: HashSet<String>,
}

/// The resolvers of a group that chooses one of them for each query.
fn alternatives(group: &Group) -> &[String] {
    match group {
        Group::FailBack { resolvers, .. }
        | Group::Random { resolvers, .. }
        | Group::RoundRobin { resolvers }
        | Group::Fastest { resolvers } => resolvers,
        _ => &[],
    }
}

impl Builder {
    /// The resolver with this ID, after building it and all that it uses.
    fn tls_files(
        &mut self,
        certificate: PathBuf,
        key: PathBuf,
        mutual_tls: bool,
        ca: Option<PathBuf>,
    ) -> anyhow::Result<TlsFiles> {
        ensure!(
            mutual_tls == ca.is_some(),
            "mutual-tls and ca only work together"
        );
        let files = (certificate, key);
        let certificate = match self.certificates.get(&files) {
            Some(certificate) => certificate.clone(),
            None => {
                let (chain, key) = files.clone();
                let certificate = Arc::new(Certificate::new(chain, key, &self.metrics));
                self.services.push(certificate.clone());
                self.certificates.insert(files, certificate.clone());
                certificate
            }
        };
        Ok(TlsFiles {
            certificate,
            client_ca: ca,
        })
    }

    fn proxy(
        &self,
        id: String,
        address: std::net::SocketAddr,
        allowed_net: Vec<ipnet::IpNet>,
    ) -> ProxyListener {
        ProxyListener {
            address,
            additional_ports: Vec::new(),
            allowed_net,
            bans: self.bans.clone(),
            connections: self.connections.clone(),
            sessions: self.sessions.clone(),
            timeouts: Timeouts::default(),
            allow_private: false,
            any_site: false,
            metrics: ProxyMetrics::new(&id, &self.metrics),
            log: self.proxy_log.clone(),
            id,
        }
    }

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
        // Not those of which others take the place.
        let is_watched = match &node {
            Node::Upstream(_) => !self.alternatives.contains(id),
            Node::Group(group) => !alternatives(group).is_empty(),
            Node::Router(_) => false,
        };
        self.path.push(id.to_owned());
        let mut resolver = match node {
            Node::Upstream(upstream) => self.upstream(id, *upstream),
            Node::Group(group) => self.group(id, *group),
            Node::Router(router) => self.router(id, router),
        }
        .with_context(|| format!("{id:?}"))?;
        self.path.pop();
        if let Some(alerts) = self.alerts.as_ref().filter(|_| is_watched) {
            let watched = Arc::new(WatchedResolver::new(resolver));
            alerts.watch(watched.clone());
            resolver = watched;
        }
        self.built.insert(id.to_owned(), resolver.clone());
        Ok(resolver)
    }

    fn optional(&mut self, id: Option<String>) -> anyhow::Result<Option<Arc<dyn Resolver>>> {
        id.map(|id| self.resolver(&id)).transpose()
    }

    fn upstream(&mut self, id: &str, mut upstream: Upstream) -> anyhow::Result<Arc<dyn Resolver>> {
        use UpstreamProtocol::{Doh, Doq, Dot, Dtls, Odoh, Tcp, Udp};
        upstream.address = from_environment(upstream.address, |name| std::env::var(name).ok())?;
        let protocol = upstream.protocol;
        // Options that would be ignored are most likely mistakes.
        for (option, is_set, protocols) in [
            (
                "server-name",
                upstream.server_name.is_some(),
                &[Dot, Dtls, Doq][..],
            ),
            ("ca", upstream.ca.is_some(), &[Dot, Dtls, Doh, Odoh, Doq]),
            (
                "client-crt",
                upstream.client_crt.is_some(),
                &[Dot, Dtls, Doh, Odoh, Doq],
            ),
            (
                "client-key",
                upstream.client_key.is_some(),
                &[Dot, Dtls, Doh, Odoh, Doq],
            ),
            ("enable-0rtt", upstream.enable_0rtt, &[Doq]),
            ("proxy-protocol", upstream.proxy_protocol, &[Tcp, Dot]),
            ("shared-secret", upstream.shared_secret.is_some(), &[Tcp]),
            ("transport", upstream.transport.is_some(), &[Doh, Odoh]),
            ("doh", upstream.doh.is_some(), &[Doh, Odoh]),
            ("target", upstream.target.is_some(), &[Odoh]),
            ("target-config", upstream.target_config.is_some(), &[Odoh]),
            (
                "edns0-udp-size",
                upstream.edns0_udp_size.is_some(),
                &[Udp, Dtls],
            ),
        ] {
            ensure!(
                !is_set || protocols.contains(&protocol),
                "{option} has no effect with this protocol"
            );
        }
        ensure!(
            protocol == Odoh || !upstream.address.is_empty(),
            "address is missing"
        );
        self.upstreams.push(Endpoint {
            id: id.to_owned(),
            protocol: protocol.name(),
            address: match &upstream.target {
                Some(target) if upstream.address.is_empty() => target.clone(),
                _ => upstream.address.clone(),
            },
        });
        ensure!(
            upstream.shared_secret.is_none() || upstream.proxy_protocol,
            "shared-secret needs proxy-protocol"
        );
        let timeout = match upstream.query_timeout {
            Some(0) => bail!("query-timeout must not be 0"),
            Some(seconds) => Duration::from_secs(seconds),
            None => DEFAULT_QUERY_TIMEOUT,
        };
        let client = match (&upstream.client_crt, &upstream.client_key) {
            (Some(certificate), Some(key)) => Some((certificate.as_path(), key.as_path())),
            (None, None) => None,
            _ => bail!("client-crt and client-key only work together"),
        };
        let tls = if matches!(protocol, Udp | Tcp | Dtls) {
            None
        } else {
            Some(self.tls(upstream.ca.as_deref(), client)?)
        };
        let bootstrap = upstream.bootstrap_address;
        if matches!(protocol, Doh | Odoh) {
            let doh = upstream.doh.unwrap_or_default();
            ensure!(doh.idle_timeout != Some(0), "idle-timeout must not be 0");
            let mut options = HttpsOptions {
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
            if protocol == Doh {
                return Ok(Arc::new(HttpsClient::new(id, options, &self.metrics)?));
            }
            ensure!(
                options.method == HttpMethod::Post,
                "ODoH only works with POST"
            );
            let target = upstream.target.context("target is missing")?;
            let config = upstream.target_config.as_deref().map(from_hex);
            let proxied = !options.url.is_empty();
            if !proxied {
                warn!(
                    resolver = id,
                    "without a proxy as address, the target sees who asks"
                );
                options.url.clone_from(&target);
            }
            let options = OdohOptions {
                target,
                target_config: config.transpose().context("target-config")?,
                target_tls: self.tls(upstream.ca.as_deref(), None)?,
                proxied,
                http: options,
            };
            return Ok(Arc::new(OdohClient::new(id, options, &self.metrics)?));
        }

        let default_port = if matches!(protocol, Udp | Tcp) {
            53
        } else {
            853
        };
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
            let is_link = protocol == Tcp && upstream.proxy_protocol;
            let transport = if protocol == Dtls {
                let name = upstream.server_name.unwrap_or(name);
                let settings = dtls_settings(name, upstream.ca.as_deref(), client)?;
                let payload = upstream.edns0_udp_size.unwrap_or(MAX_MESSAGE);
                ensure!(
                    payload <= MAX_MESSAGE,
                    "edns0-udp-size must not be above {MAX_MESSAGE} with DTLS"
                );
                rdns_upstream::Transport::Dtls { settings, payload }
            } else {
                let link = link(id, upstream.shared_secret)?;
                link.map_or(
                    rdns_upstream::Transport::Tcp,
                    rdns_upstream::Transport::Link,
                )
            };
            let options = rdns_upstream::Options {
                host,
                port,
                timeout,
                transport,
                proxy_protocol: upstream.proxy_protocol,
            };
            let client = Arc::new(StreamClient::new(id, options, &self.metrics));
            if is_link {
                let link = links::Link::new(id.into(), upstream.address, client.clone());
                self.outgoing.push(link);
            }
            return Ok(client);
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
            transport: rdns_upstream::Transport::Tls(Tls {
                server_name,
                config,
            }),
            proxy_protocol: upstream.proxy_protocol,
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
            let resolver = self.resolver(&route.resolver)?;
            routes.push(Route {
                conditions: conditions(route)?,
                resolver,
            });
        }
        Ok(Arc::new(Router::new(id, routes, &self.metrics)))
    }

    fn group(&mut self, id: &str, group: Group) -> anyhow::Result<Arc<dyn Resolver>> {
        Ok(match group {
            Group::StaticResponder(answer) => {
                Arc::new(StaticResponder::new(id, static_options(answer)?)?)
            }
            Group::StaticTemplate(answer) => Arc::new(StaticResponder::from_templates(
                id,
                static_options(answer)?,
            )?),
            Group::Drop {} => Arc::new(DropAll::new(id)),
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
                allowlist_resolver,
                allowlist_refresh,
                allowlist_source,
                allowlist,
                allowlist_format,
                lists_file,
                edns0_ede,
            } => {
                let sources =
                    name_sources(id, blocklist, blocklist_format, blocklist_source, false)
                        .context("blocklist")?;
                let allowed = name_sources(
                    id,
                    allowlist,
                    allowlist_format.or(blocklist_format),
                    allowlist_source,
                    true,
                )
                .context("allowlist")?;
                let is_managed = lists_file.is_some();
                ensure!(is_managed || !sources.is_empty(), "there is no blocklist");
                let has_allowlist = is_managed || !allowed.is_empty();
                ensure!(
                    has_allowlist || allowlist_resolver.is_none() && allowlist_refresh == 0,
                    "there is no allowlist"
                );
                let blocklist = self.lists(id, sources, blocklist_refresh);
                let allowlist = has_allowlist.then(|| self.lists(id, allowed, allowlist_refresh));
                if let (Some(file), Some(allowlist)) = (lists_file, &allowlist) {
                    self.list_file(&file)?;
                    let refresh = match blocklist_refresh {
                        0 => LISTS_REFRESH,
                        refresh => refresh,
                    };
                    let refresh = Duration::from_secs(refresh);
                    let (block, allow) = (blocklist.clone(), allowlist.clone());
                    let own = self.own_names.clone();
                    let lists = ManagedLists::new(file, refresh, block, allow, own);
                    let lists = Arc::new(lists);
                    self.services.push(lists.clone());
                    ensure!(
                        self.managed_lists.replace(lists).is_none(),
                        "only one group can have a lists-file"
                    );
                }
                let options = BlocklistOptions {
                    on_match: self.optional(blocklist_resolver)?,
                    allowlist,
                    on_allowed: self.optional(allowlist_resolver)?,
                    error: extended_error(edns0_ede)?,
                    names: is_managed.then(|| self.own_names.clone()),
                    exempt: is_managed.then(|| self.bd_domains.clone()),
                };
                self.blocklist(id, &resolvers, blocklist, options)?
            }
            Group::BdDomainList {
                resolvers,
                routes,
                lists,
                list_refresh,
                names,
                fallback_names,
                lists_file,
                same_list_as,
            } => {
                let next = self.resolver(&resolvers.0)?;
                let mut targets = Vec::new();
                if let Some(other) = same_list_as {
                    ensure!(
                        routes.is_empty()
                            && lists.is_empty()
                            && names.is_empty()
                            && fallback_names.is_empty()
                            && lists_file.is_none(),
                        "with same-list-as, only resolvers can be set"
                    );
                    self.resolver(&other)?;
                    let owner = self.bd_lists.as_ref().map(|(id, _)| id);
                    ensure!(
                        owner == Some(&other),
                        "same-list-as: {other:?} isn't a bd-domain-list with routes"
                    );
                } else {
                    ensure!(!routes.is_empty(), "routes or same-list-as is missing");
                    ensure!(list_refresh > 0, "list-refresh must not be 0");
                    for route in &routes {
                        targets.push(self.resolver(route)?);
                    }
                    if let Some(file) = &lists_file {
                        self.list_file(file)?;
                    }
                    let names = bd_names(names).context("names")?;
                    let fallback = bd_names(fallback_names).context("fallback-names")?;
                    let lists = lists.into_iter().map(|list| bd_lists::Configured {
                        source: list.source,
                        name: list.name,
                        route: list.route,
                    });
                    let options = bd_lists::Options {
                        file: lists_file,
                        refresh: Duration::from_secs(list_refresh),
                        routes,
                        lists: lists.collect(),
                        names,
                        fallback,
                    };
                    let lists = Arc::new(BdLists::new(options, self.bd_domains.clone())?);
                    self.services.push(lists.clone());
                    ensure!(
                        self.bd_lists.replace((id.to_owned(), lists)).is_none(),
                        "only one bd-domain-list can have routes, others need same-list-as"
                    );
                }
                Arc::new(BdDomainList::new(
                    id,
                    next,
                    self.bd_domains.clone(),
                    targets,
                    self.own_names.clone(),
                    &self.metrics,
                ))
            }
            Group::OldBlocklist {
                resolvers,
                blocklist,
                source,
                format,
                refresh,
            } => {
                let format = format.unwrap_or_default();
                let source = source.map(|source| config::List {
                    name: Some(id.to_owned()),
                    format,
                    source,
                    allow_failure: false,
                    include_subdomains: false,
                    cache_dir: None,
                });
                let source = source.into_iter().collect();
                let sources = name_sources(id, blocklist, Some(format), source, false)?;
                let options = BlocklistOptions::default();
                ensure!(!sources.is_empty(), "there is no blocklist");
                let lists = self.lists(id, sources, refresh);
                self.blocklist(id, &resolvers, lists, options)?
            }
            Group::ResponseBlocklistIp {
                resolvers,
                blocklist_resolver,
                blocklist_refresh,
                blocklist_source,
                blocklist,
                blocklist_format,
                location_db,
                filter,
                inverted,
                edns0_ede,
            } => {
                let sources = network_sources(
                    id,
                    blocklist,
                    blocklist_format,
                    blocklist_source,
                    location_db,
                )?;
                ensure!(!sources.is_empty(), "there is no blocklist");
                let lists: Arc<NetworkLists> = self.lists(id, sources, blocklist_refresh);
                let options = ResponseBlocklistOptions {
                    on_match: self.optional(blocklist_resolver)?,
                    filter,
                    inverted,
                    error: extended_error(edns0_ede)?,
                };
                Arc::new(ResponseBlocklist::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    ResponseLists::Networks(lists),
                    options,
                ))
            }
            Group::ResponseBlocklistName {
                resolvers,
                blocklist_resolver,
                blocklist_refresh,
                blocklist_source,
                blocklist,
                blocklist_format,
                inverted,
                edns0_ede,
            } => {
                let sources =
                    name_sources(id, blocklist, blocklist_format, blocklist_source, false)?;
                ensure!(
                    sources.iter().all(|source| source.format != Format::Mac),
                    "answers have no hardware addresses to look for"
                );
                ensure!(!sources.is_empty(), "there is no blocklist");
                let lists: Arc<NameLists> = self.lists(id, sources, blocklist_refresh);
                let options = ResponseBlocklistOptions {
                    on_match: self.optional(blocklist_resolver)?,
                    filter: false,
                    inverted,
                    error: extended_error(edns0_ede)?,
                };
                Arc::new(ResponseBlocklist::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    ResponseLists::Names(lists),
                    options,
                ))
            }
            Group::ClientBlocklist {
                resolvers,
                blocklist_resolver,
                blocklist_refresh,
                blocklist_source,
                blocklist,
                blocklist_format,
                location_db,
                use_ecs,
            } => {
                let sources = network_sources(
                    id,
                    blocklist,
                    blocklist_format,
                    blocklist_source,
                    location_db,
                )?;
                ensure!(!sources.is_empty(), "there is no blocklist");
                Arc::new(ClientBlocklist::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    self.optional(blocklist_resolver)?,
                    self.lists(id, sources, blocklist_refresh),
                    use_ecs,
                    &self.metrics,
                ))
            }
            Group::Cache {
                resolvers,
                cache_negative_ttl,
                cache_rcode_max_ttl,
                cache_prefetch_trigger,
                cache_prefetch_eligible,
                cache_answer_shuffle,
                cache_harden_below_nxdomain,
                cache_flush_query,
                cache_size,
                backend,
            } => {
                ensure!(
                    cache_size.is_none() || backend.is_none(),
                    "cache-size has no effect with a backend"
                );
                let backend = backend.unwrap_or(CacheBackend::Memory {
                    size: cache_size.unwrap_or_default(),
                    filename: None,
                    save_interval: 0,
                });
                let flush_query = cache_flush_query.map(|name| {
                    let parsed = Name::from_ascii(&name);
                    let mut parsed = parsed.with_context(|| format!("invalid name {name:?}"))?;
                    parsed.set_fqdn(true);
                    anyhow::Ok(parsed)
                });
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
                    shuffle: cache_answer_shuffle.map(|shuffle| match shuffle {
                        config::Shuffle::Random => Shuffle::Random,
                        config::Shuffle::RoundRobin => Shuffle::RoundRobin,
                    }),
                    harden_below_nxdomain: cache_harden_below_nxdomain,
                    flush_query: flush_query.transpose()?,
                };
                let next = self.resolver(&resolvers.0)?;
                let cache = Arc::new(Cache::new(id, next, options, &self.metrics)?);
                self.services.push(cache.clone());
                cache
            }
            Group::Prefetch {
                resolvers,
                prefetch_window,
                prefetch_threshold,
                prefetch_cache_size,
                prefetch_max_items: max_items,
            } => {
                let window = prefetch_window
                    .parse::<SignedDuration>()
                    .ok()
                    .and_then(|window| Duration::try_from(window).ok())
                    .filter(|window| !window.is_zero());
                let counted = prefetch_cache_size.unwrap_or(3 * u64::from(max_items));
                let options = PrefetchOptions {
                    window: window
                        .with_context(|| format!("invalid prefetch-window {prefetch_window:?}"))?,
                    threshold: prefetch_threshold.max(1),
                    counted: (counted > 0).then_some(counted),
                    max_items: (max_items > 0).then_some(max_items as usize),
                };
                Arc::new(Prefetch::new(id, self.resolver(&resolvers.0)?, options))
            }
            Group::RequestDedup { resolvers } => {
                Arc::new(RequestDedup::new(id, self.resolver(&resolvers.0)?))
            }
            Group::TtlModifier {
                resolvers,
                ttl_select,
                ttl_min,
                ttl_max,
            } => {
                let max = if ttl_max == 0 { u32::MAX } else { ttl_max };
                ensure!(ttl_min <= max, "ttl-min is over ttl-max");
                Arc::new(TtlModifier::new(
                    id,
                    self.resolver(&resolvers.0)?,
                    ttl_select.map(|select| match select {
                        config::TtlSelect::Lowest => TtlSelect::Lowest,
                        config::TtlSelect::Highest => TtlSelect::Highest,
                        config::TtlSelect::Average => TtlSelect::Average,
                        config::TtlSelect::First => TtlSelect::First,
                        config::TtlSelect::Last => TtlSelect::Last,
                        config::TtlSelect::Random => TtlSelect::Random,
                    }),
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
                    ecs_address.is_none() || matches!(ecs_op, EcsOp::Add | EcsOp::AddIfMissing),
                    "ecs-address only has an effect with ecs-op \"add\""
                );
                let operation = match ecs_op {
                    EcsOp::Add | EcsOp::AddIfMissing => EcsOperation::Add {
                        address: ecs_address,
                        prefix4,
                        prefix6,
                        only_if_missing: matches!(ecs_op, EcsOp::AddIfMissing),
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
            Group::EdnsModifier {
                resolvers,
                edns0_op,
                edns0_code,
                edns0_data,
            } => {
                let is_add = edns0_op == EdnsOp::Add;
                ensure!(
                    is_add || edns0_data.is_empty(),
                    "edns0-data only has an effect with edns0-op \"add\""
                );
                let data = is_add.then_some(edns0_data);
                let next = self.resolver(&resolvers.0)?;
                Arc::new(EdnsModifier::new(id, next, edns0_code, data)?)
            }
            Group::Replace { resolvers, replace } => {
                let rules = replace.into_iter().map(|rule| (rule.from, rule.to));
                let next = self.resolver(&resolvers.0)?;
                Arc::new(Replace::new(id, next, rules.collect())?)
            }
            Group::ResponseMinimize { resolvers } => {
                Arc::new(ResponseMinimize::new(id, self.resolver(&resolvers.0)?))
            }
            Group::ResponseCollapse {
                resolvers,
                null_rcode,
            } => {
                let code = response_code(null_rcode)?;
                let next = self.resolver(&resolvers.0)?;
                Arc::new(ResponseCollapse::new(id, next, code))
            }
            Group::TruncateRetry {
                resolvers,
                retry_resolver,
            } => Arc::new(TruncateRetry::new(
                id,
                self.resolver(&resolvers.0)?,
                self.resolver(&retry_resolver)?,
            )),
            Group::FastestTcp {
                resolvers,
                port,
                wait_all,
                success_ttl_min,
            } => Arc::new(FastestTcp::new(
                id,
                self.resolver(&resolvers.0)?,
                port,
                wait_all,
                success_ttl_min,
            )),
            Group::RoundRobin { resolvers } => {
                let resolvers = self.several(&resolvers)?;
                Arc::new(RoundRobin::new(id, resolvers, &self.metrics))
            }
            Group::Fastest { resolvers } => Arc::new(Fastest::new(id, self.several(&resolvers)?)),
            Group::Random {
                resolvers,
                reset_after,
                servfail_error,
                empty_error,
            } => Arc::new(Random::new(
                id,
                self.several(&resolvers)?,
                Duration::from_secs(reset_after),
                Failures {
                    servfail: servfail_error,
                    empty: empty_error,
                },
                &self.metrics,
            )),
            Group::FailRotate {
                resolvers,
                servfail_error,
                empty_error,
            } => Arc::new(FailBack::new(
                id,
                self.several(&resolvers)?,
                None,
                Failures {
                    servfail: servfail_error,
                    empty: empty_error,
                },
                &self.metrics,
            )),
            Group::FailBack {
                resolvers,
                reset_after,
                servfail_error,
                empty_error,
            } => Arc::new(FailBack::new(
                id,
                self.several(&resolvers)?,
                Some(Duration::from_secs(reset_after)),
                Failures {
                    servfail: servfail_error,
                    empty: empty_error,
                },
                &self.metrics,
            )),
            Group::QueryLog {
                resolvers,
                output_format,
                output_file,
            } => {
                let next = self.resolver(&resolvers.0)?;
                let format = log_format(output_format);
                let writer = LogWriter::new(id, output_file.as_deref(), &self.metrics)
                    .context("can't open output-file")?;
                Arc::new(QueryLog::new(id, next, format, writer))
            }
            Group::Syslog {
                resolvers,
                network,
                address,
                priority,
                tag,
                log_request,
                log_response,
                verbose,
            } => {
                ensure!(
                    log_request || log_response,
                    "neither log-request nor log-response is set"
                );
                ensure!(
                    log_response || !verbose,
                    "verbose has no effect without log-response"
                );
                let server = match (network, address) {
                    (None, None) => SyslogServer::Local,
                    (Some(SyslogNetwork::Unix), Some(path)) => SyslogServer::Unix(path.into()),
                    (Some(SyslogNetwork::Udp), Some(address)) => {
                        let (host, port) = split_address(&address, 514)?;
                        SyslogServer::Udp(host, port)
                    }
                    (Some(SyslogNetwork::Tcp), Some(address)) => {
                        let (host, port) = split_address(&address, 514)?;
                        SyslogServer::Tcp(host, port)
                    }
                    _ => bail!("both network and address are needed, or neither"),
                };
                let options = SyslogOptions {
                    server,
                    severity: priority as u8,
                    tag,
                    log_request,
                    log_response,
                    verbose,
                };
                let next = self.resolver(&resolvers.0)?;
                Arc::new(Syslog::new(id, next, options, &self.metrics)?)
            }
            Group::Lua {
                resolvers,
                lua_script,
                lua_script_source,
                lua_concurrency,
                lua_no_sandbox,
            } => {
                let script = match (lua_script, lua_script_source) {
                    (Some(script), None) => script,
                    (None, Some(path)) => std::fs::read_to_string(&path)
                        .with_context(|| format!("reading {}", path.display()))?,
                    _ => bail!("either lua-script or lua-script-source is needed"),
                };
                let options = ScriptOptions {
                    script,
                    concurrency: lua_concurrency,
                    sandbox: !lua_no_sandbox,
                };
                let resolvers = resolvers.iter().map(|id| self.resolver(id));
                let resolvers = resolvers.collect::<anyhow::Result<_>>()?;
                Arc::new(Script::new(id, options, resolvers)?)
            }
        })
    }

    fn several(&mut self, ids: &[String]) -> anyhow::Result<Vec<Arc<dyn Resolver>>> {
        ensure!(!ids.is_empty(), "there are no resolvers");
        ids.iter().map(|id| self.resolver(id)).collect()
    }

    /// Lists for this group, which are loaded when the server starts.
    fn list_file(&mut self, file: &Path) -> anyhow::Result<()> {
        ensure!(
            self.list_files.iter().all(|other| other != file),
            "each group needs a lists-file of its own"
        );
        self.list_files.push(file.to_owned());
        Ok(())
    }

    fn lists<T: List>(
        &mut self,
        id: &str,
        sources: Vec<Source<T::Format>>,
        refresh: u64,
    ) -> Arc<Lists<T>> {
        let refresh = (refresh > 0).then(|| Duration::from_secs(refresh));
        let lists = Arc::new(Lists::new(id, sources, refresh));
        self.services.push(lists.clone());
        if let Some(alerts) = &self.alerts {
            alerts.watch(lists.clone());
        }
        lists
    }

    fn blocklist(
        &mut self,
        id: &str,
        next: &Next,
        lists: Arc<NameLists>,
        options: BlocklistOptions,
    ) -> anyhow::Result<Arc<dyn Resolver>> {
        let next = self.resolver(&next.0)?;
        Ok(Arc::new(Blocklist::new(
            id,
            next,
            lists,
            options,
            &self.metrics,
        )))
    }
}

fn conditions(route: config::Route) -> anyhow::Result<Conditions> {
    let types = route.record_type.into_iter().chain(route.types);
    let types = types.map(|name| {
        let parsed = name.to_uppercase().parse();
        parsed.with_context(|| format!("invalid record type {name:?}"))
    });
    let class = route.class.map(|name| {
        rdns_groups::parse_class(&name).with_context(|| format!("invalid class {name:?}"))
    });
    let regex = |expression: Option<String>| {
        let regex = expression.map(|e| Regex::new(&e)).transpose();
        regex.context("invalid regular expression")
    };
    let name_regex = |expression: Option<String>| {
        let regex = expression.map(|e| Conditions::name_regex(&e));
        regex.transpose()
    };
    let minute = |time: Option<String>| {
        let parse = |text: String| {
            let time = Time::strptime("%H:%M", &text);
            let time = time.with_context(|| format!("invalid time {text:?}"))?;
            anyhow::Ok(time.hour() as u16 * 60 + time.minute() as u16)
        };
        time.map(parse).transpose()
    };
    Ok(Conditions {
        types: types.collect::<anyhow::Result<_>>()?,
        class: class.transpose()?,
        name: name_regex(route.name)?,
        source: route.source,
        ecs_source: route.ecs_source,
        weekdays: route
            .weekdays
            .iter()
            .map(|day| weekday(day))
            .collect::<anyhow::Result<_>>()?,
        after: minute(route.after)?,
        before: minute(route.before)?,
        http_path: regex(route.doh_path)?,
        listener: regex(route.listener)?,
        server_name: name_regex(route.server_name)?,
        invert: route.invert,
    })
}

fn weekday(name: &str) -> anyhow::Result<Weekday> {
    Ok(match name {
        "mon" => Weekday::Monday,
        "tue" => Weekday::Tuesday,
        "wed" => Weekday::Wednesday,
        "thu" => Weekday::Thursday,
        "fri" => Weekday::Friday,
        "sat" => Weekday::Saturday,
        "sun" => Weekday::Sunday,
        _ => bail!("invalid weekday {name:?}"),
    })
}

fn static_options(answer: config::StaticAnswer) -> anyhow::Result<StaticOptions> {
    let records = answer.answer.iter();
    let records = records.map(|r| words_from_environment(r, |name| std::env::var(name).ok()));
    Ok(StaticOptions {
        code: response_code(answer.rcode)?,
        answer: records.collect::<Result<_, _>>()?,
        ns: answer.ns,
        extra: answer.extra,
        truncate: answer.truncate,
        error: extended_error(answer.edns0_ede)?,
    })
}

fn extended_error(error: Option<config::ExtendedError>) -> anyhow::Result<Option<ExtendedError>> {
    let build = |error: config::ExtendedError| {
        anyhow::Ok(ExtendedError {
            code: error.code,
            text: Template::parse(&error.text)
                .with_context(|| format!("invalid edns0-ede text {:?}", error.text))?,
        })
    };
    error.map(build).transpose()
}

fn location(source: &str, cache_dir: Option<PathBuf>) -> anyhow::Result<Location> {
    let is_url = ["http://", "https://"]
        .iter()
        .any(|scheme| source.starts_with(scheme));
    if is_url {
        let url = source.to_owned();
        return Ok(Location::Http { url, cache_dir });
    }
    ensure!(cache_dir.is_none(), "cache-dir only works with a URL");
    Ok(Location::File(source.into()))
}

/// Rules in the configuration are a source as well.
fn inline<F>(id: &str, rules: Vec<String>, format: F) -> Source<F> {
    Source {
        name: id.to_owned(),
        location: Location::Inline(rules),
        format,
        allow_failure: false,
    }
}

fn bd_names(names: Vec<String>) -> anyhow::Result<BdNames> {
    let (names, invalid) = BdNames::parse(&(), names.iter().map(String::as_str))?;
    ensure!(invalid == 0, "{invalid} of the names are invalid");
    Ok(names)
}

fn name_sources(
    id: &str,
    rules: Vec<String>,
    format: Option<ListFormat>,
    lists: Vec<config::List>,
    allow: bool,
) -> anyhow::Result<Vec<Source<Format>>> {
    let format_of = |format| match format {
        ListFormat::Regexp => Format::Regexp,
        ListFormat::Mac => Format::Mac,
        ListFormat::Domain => Format::Domain,
        ListFormat::Adblock if allow => Format::AdblockAllow,
        ListFormat::Adblock => Format::Adblock,
        ListFormat::Hosts => Format::Hosts,
    };
    let mut sources = Vec::new();
    if !rules.is_empty() {
        sources.push(inline(id, rules, format_of(format.unwrap_or_default())));
    }
    for list in lists {
        let format = match (list.format, list.include_subdomains) {
            (format, false) => format_of(format),
            (ListFormat::Domain, true) => Format::Subdomains,
            (_, true) => bail!("include-subdomains only works with the format \"domain\""),
        };
        sources.push(Source {
            location: location(&list.source, list.cache_dir)?,
            name: list.name.unwrap_or(list.source),
            format,
            allow_failure: list.allow_failure,
        });
    }
    Ok(sources)
}

fn network_sources(
    id: &str,
    rules: Vec<String>,
    format: config::NetworkFormat,
    lists: Vec<config::NetworkList>,
    database: Option<PathBuf>,
) -> anyhow::Result<Vec<Source<NetworkFormat>>> {
    let database_or = |default: &str| database.clone().unwrap_or_else(|| default.into());
    let format_of = |format| match format {
        config::NetworkFormat::Cidr => NetworkFormat::Cidr,
        config::NetworkFormat::Location => NetworkFormat::Location(database_or(LOCATION_DATABASE)),
        config::NetworkFormat::Asn => NetworkFormat::Asn(database_or(ASN_DATABASE)),
    };
    let mut sources = Vec::new();
    if !rules.is_empty() {
        sources.push(inline(id, rules, format_of(format)));
    }
    for list in lists {
        sources.push(Source {
            location: location(&list.source, list.cache_dir)?,
            name: list.name.unwrap_or(list.source),
            format: format_of(list.format),
            allow_failure: list.allow_failure,
        });
    }
    ensure!(
        database.is_none() || sources.iter().any(|s| s.format != NetworkFormat::Cidr),
        "location-db only works with the formats \"location\" and \"asn\""
    );
    Ok(sources)
}

fn cache_backend(backend: CacheBackend) -> anyhow::Result<Backend> {
    Ok(match backend {
        CacheBackend::Memory {
            size,
            filename,
            save_interval,
        } => {
            ensure!(
                filename.is_some() || save_interval == 0,
                "save-interval has no effect without filename"
            );
            Backend::Memory {
                capacity: (size > 0).then_some(size),
                file: filename.map(|path| CacheFile {
                    path,
                    save_interval: (save_interval > 0).then(|| Duration::from_secs(save_interval)),
                }),
            }
        }
        CacheBackend::Redis {
            redis_network,
            redis_address,
            redis_username,
            redis_password,
            redis_db,
            redis_key_prefix,
            redis_sync_set,
        } => {
            let server = match redis_network {
                RedisNetwork::Tcp => {
                    let (host, port) = split_address(&redis_address, 6379)?;
                    ValkeyServer::Tcp(host, port)
                }
                RedisNetwork::Unix => ValkeyServer::Unix(redis_address.into()),
            };
            let password =
                redis_password.map(|text| from_environment(text, |n| std::env::var(n).ok()));
            Backend::Valkey(ValkeyOptions {
                server,
                username: redis_username,
                password: password.transpose().context("redis-password")?,
                database: redis_db.into(),
                key_prefix: redis_key_prefix,
                sync_set: redis_sync_set,
            })
        }
    })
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
        // One of them is the certificate. Both groups share the Bangladeshi names.
        assert_eq!(pipeline.services.len(), 7);
    }

    #[test]
    fn listeners_example_is_valid() {
        let text = include_str!("../../../examples/listeners.toml");
        let pipeline = build(Config::parse(text).unwrap()).unwrap();
        assert_eq!(pipeline.listeners.len(), 8);
    }

    #[test]
    fn groups_example_is_valid() {
        let text = include_str!("../../../examples/groups.toml");
        let pipeline = build(Config::parse(text).unwrap()).unwrap();
        assert_eq!(pipeline.listeners.len(), 2);
        // Lists of clients, names, addresses, aliases, exceptions and two caches.
        assert_eq!(pipeline.services.len(), 7);
    }

    #[test]
    fn sni_example_is_valid() {
        let text = include_str!("../../../examples/sni.toml");
        let pipeline = build(Config::parse(text).unwrap()).unwrap();
        assert!(pipeline.listeners.iter().all(|l| l.tenants.is_some()));
        assert!(pipeline.listeners.iter().all(|l| l.bans.is_some()));
        assert!(pipeline.listeners.iter().all(|l| l.connections.is_some()));
        assert!(pipeline.listeners.iter().all(|l| l.device_lock.is_some()));
        // One of them is the certificate.
        assert_eq!(pipeline.services.len(), 4);
    }

    #[test]
    fn sni_proxy_example_is_valid() {
        let text = include_str!("../../../examples/sni-proxy.toml");
        let pipeline = build(Config::parse(text).unwrap()).unwrap();
        assert_eq!(pipeline.sni_proxies.len(), 1);
        assert_eq!(pipeline.sni_proxies[0].routes.len(), 4);
        assert_eq!(pipeline.sni_proxies[0].listener.additional_ports, [20002]);
    }

    #[test]
    fn listeners_share_certificates() {
        let listener = |name: &str, files: &str| {
            format!(
                "[listeners.{name}]\nprotocol = 'dot'\naddress = ':0'\nresolver = 'b'\n\
                 server-crt = '{files}.pem'\nserver-key = '{files}.key'\n"
            )
        };
        let listeners = [listener("a", "x"), listener("b", "x"), listener("c", "y")];
        let text = format!("{}[groups.b]\ntype = 'drop'", listeners.concat());
        let pipeline = build(Config::parse(&text).unwrap()).unwrap();
        assert_eq!((pipeline.listeners.len(), pipeline.services.len()), (3, 2));
        assert_eq!(pipeline.max_files, None);
        let error = error(&format!("{text}\n[proxy-log]"));
        assert!(error.contains("no effect without a proxy"), "{error}");
        let text = format!("{text}\n[connection-limits]\ntotal = 1000");
        let pipeline = build(Config::parse(&text).unwrap()).unwrap();
        assert_eq!(pipeline.max_files, Some(1500));
    }

    #[test]
    fn forward_proxies() {
        let config = |options: &str| {
            format!(
                "[groups.b]\ntype = 'drop'\n\
                 [listeners.p]\nprotocol = 'socks5'\naddress = ':0'\nresolver = 'b'\n{options}"
            )
        };
        for options in [
            "users = ['a:b']",
            "allowed-net = ['192.0.2.0/24']",
            "users = ['a:b', 'c:d']\nallowed-net = ['0.0.0.0/0']\nnames = ['.a.example']\nports = [443]",
        ] {
            let pipeline = build(Config::parse(&config(options)).unwrap()).unwrap();
            assert_eq!(pipeline.socks_proxies.len(), 1);
        }
        for (options, expected) in [
            ("", "users or an allowed-net are needed"),
            ("allowed-net = []", "users or an allowed-net are needed"),
            (
                "allowed-net = ['::/0']",
                "users or an allowed-net are needed",
            ),
            ("users = []", "users is empty"),
            ("users = ['a:b', 'secret']", "user 2: must be"),
            ("users = ['a:secret', 'a:b']", "there are two users \"a\""),
            ("users = ['${NOT_SET_HERE}']", "NOT_SET_HERE is not set"),
            ("users = ['a:b']\nnames = []", "names is empty"),
            ("users = ['a:b']\nnames = ['a b']", "invalid name"),
            ("users = ['a:b']\nports = []", "ports is empty"),
        ] {
            let error = error(&config(options));
            assert!(error.contains(expected), "{options}: {error}");
            assert!(!error.contains("secret"), "{options}: {error}");
        }
    }

    #[test]
    fn routes_of_sni_proxies() {
        let config = |routes: &str| {
            format!(
                "{LISTENER}\n[groups.b]\ntype = 'drop'\n\
                 [listeners.p]\naddress = ':0'\nprotocol = 'sni-proxy'\nroutes = [{routes}]"
            )
        };
        let plain = "servers = ['192.0.2.1:443']";
        let http = "servers = ['http://192.0.2.1:3128']";
        let socks = "servers = ['socks5://192.0.2.1:1080']";
        for (routes, expected) in [
            (String::new(), "routes is empty"),
            (format!("{{ names = [], {plain} }}"), "names is empty"),
            (format!("{{ names = ['a b'], {plain} }}"), "invalid name"),
            ("{ servers = [] }".into(), "servers is empty"),
            (
                "{ names = ['a.example'] }".into(),
                "a resolver or servers are needed",
            ),
            (
                "{ names = ['a.example'], servers = ['direct'] }".into(),
                "needs a resolver as well",
            ),
            (
                "{ servers = ['direct'], resolver = 'b' }".into(),
                "names or bd-route are needed with a resolver",
            ),
            (
                "{ names = ['a.example'], resolver = 'b', servers = ['direct', '192.0.2.1'] }"
                    .into(),
                "server 1: must be",
            ),
            (
                "{ resolver = 'b' }".into(),
                "names or bd-route are needed with a resolver",
            ),
            (
                "{ names = ['a.example'], resolver = 'x' }".into(),
                "doesn't exist",
            ),
            (
                "{ names = ['a.example'], resolver = 'b', proxy-protocol = true }".into(),
                "only work with servers",
            ),
            (
                "{ servers = ['a.example:443'] }".into(),
                "server 1: must be",
            ),
            (
                format!("{{ {plain} }}, {{ {plain} }}"),
                "route 1 has no names",
            ),
            (
                format!("{{ {http} }}"),
                "names or bd-route are needed for an HTTP or SOCKS5 proxy",
            ),
            (
                format!("{{ names = ['a.example'], proxy-protocol = true, {http} }}"),
                "proxy-protocol doesn't work",
            ),
            (format!("{{ {socks} }}"), "needed for an HTTP or SOCKS5"),
            (
                format!("{{ names = ['a.example'], proxy-protocol = true, {socks} }}"),
                "proxy-protocol doesn't work",
            ),
            (
                format!("{{ names = ['a.example'], bd-route = 'b', {plain} }}"),
                "not both",
            ),
            (
                format!("{{ bd-route = 'b', {plain} }}"),
                "there is no bd-domain-list",
            ),
        ] {
            let error = error(&config(&routes));
            assert!(error.contains(expected), "{routes}: {error}");
        }
        let bd = "[groups.bd]\ntype = 'bd-domain-list'\nresolvers = ['b']\nroutes = ['b', 'c']\n\
                  [groups.c]\ntype = 'drop'\n";
        let routes = |last: &str| {
            let route = "{ bd-route = 'b', resolver = 'b' }";
            format!("{bd}{}", config(&format!("{route}, {{ {last}, {socks} }}")))
        };
        assert!(build(Config::parse(&routes("bd-route = 'c'")).unwrap()).is_ok());
        for server in ["direct", "192.0.2.1"] {
            let route =
                format!("{{ names = ['a.example'], resolver = 'b', servers = ['{server}'] }}");
            assert!(build(Config::parse(&config(&route)).unwrap()).is_ok());
        }
        let error = error(&routes("bd-route = 'bd'"));
        assert!(error.contains("isn't one of the routes: b, c"), "{error}");
        let limits = "[connection-limits]\ntotal = 1\n";
        let text = format!("{}\n{limits}", config(&format!("{{ {plain} }}")));
        assert!(build(Config::parse(&text).unwrap()).is_ok());
    }

    #[test]
    fn rejects_subscribers_without_effect() {
        const TENANTS: &str = "[tenants]\nzone = 'dns.test'\nmap = 'm'\nsuspended-map = 's'\n\
            [listeners.dot]\naddress = ':0'\nprotocol = 'dot'\nresolver = 'b'\n\
            tenant-from-sni = true\ninactive-resolver = 'b'\n\
            server-crt = 'c'\nserver-key = 'k'\n[groups.b]\ntype = 'drop'\n";
        const MAP: &str = "[tenants]\nzone = 'dns.test'\nmap = 'm'\nsuspended-map = 's'\n";
        let front = |options: &str| {
            format!(
                "[listeners.dns]\naddress = ':0'\nprotocol = 'tcp'\nresolver = 'b'\n{options}\n\
                 [groups.b]\ntype = 'drop'\n"
            )
        };
        let proxy = |id: &str, options: &str| {
            format!("[listeners.{id}]\naddress = ':0'\nprotocol = 'sni-proxy'\n{options}\n")
        };
        let routes = "routes = [{ names = ['.a.example'], servers = ['192.0.2.1'] }]\n";
        let log = proxy("p", &format!("{routes}subscribers = 'log'"));
        let valid = format!("{TENANTS}{log}[passes]\nttl = 60\nfile = 'f'");
        assert!(build(Config::parse(&valid).unwrap()).is_ok());
        let trusted = front("proxy-protocol = true\ntrusted-proxy = ['192.0.2.1']");
        let valid = format!("{MAP}{log}{trusted}");
        assert!(build(Config::parse(&valid).unwrap()).is_ok());
        let everything = "routes = [{ servers = ['192.0.2.1'] }]\nsubscribers = 'log'";
        let enforce = proxy("q", &format!("{routes}subscribers = 'enforce'"));
        for (text, expected) in [
            (
                format!("{TENANTS}{}[passes]", proxy("p", routes)),
                "[passes] has no effect",
            ),
            (
                format!("{TENANTS}{log}[passes]\nttl = 0"),
                "ttl must not be 0",
            ),
            (
                format!("{TENANTS}{}", proxy("p", everything)),
                "without a route with names",
            ),
            (format!("{TENANTS}{log}{enforce}"), "must be the same"),
            (
                format!("{MAP}{log}[groups.b]\ntype = 'drop'"),
                "or nobody gets a pass",
            ),
            (
                format!("{MAP}{log}{}", front("proxy-protocol = true")),
                "or nobody gets a pass",
            ),
            (
                format!("{MAP}{log}{}", front("trusted-proxy = ['192.0.2.1']")),
                "without proxy-protocol",
            ),
            (
                format!(
                    "{MAP}{log}{}",
                    front("proxy-protocol = true\ntrusted-proxy = []")
                ),
                "trusted-proxy is empty",
            ),
            (
                format!("{LISTENER}\n[groups.b]\ntype = 'drop'\n{log}"),
                "needs [tenants]",
            ),
        ] {
            let error = error(&text);
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn formats_of_lists() {
        let config = |options: &str| {
            format!(
                "[listeners.a]\naddress = ':0'\nresolver = 'b'\nprotocol = 'udp'\n\
                 [groups.b]\ntype = 'blocklist-v2'\nresolvers = ['c']\n{options}\n\
                 [groups.c]\ntype = 'drop'"
            )
        };
        for options in [
            "blocklist-format = 'adblock'\nblocklist = ['||a.example^']",
            "blocklist-source = [{ format = 'adblock', source = 'f' }]\n\
             allowlist-source = [{ format = 'adblock', source = 'f' }]",
            "blocklist-source = [{ format = 'domain', source = 'f', include-subdomains = true }]",
            "blocklist = ['^ads']\nblocklist-source = [{ source = 'https://a', cache-dir = 'd' }]",
            "blocklist-format = 'mac'\nblocklist = ['01:23:45:ab:cd:ef']",
        ] {
            build(Config::parse(&config(options)).unwrap()).unwrap();
        }
        // As in RouteDNS
        let formats = |rules: Option<ListFormat>, list: &str| {
            let list = toml::from_str(list).unwrap();
            let sources = name_sources("b", vec!["a".into()], rules, vec![list], false).unwrap();
            sources
                .iter()
                .map(|source| source.format)
                .collect::<Vec<_>>()
        };
        assert_eq!(formats(None, "source = 'f'"), [Format::Regexp; 2]);
        let domain = formats(Some(ListFormat::Domain), "source = 'f'\nformat = 'hosts'");
        assert_eq!(domain, [Format::Domain, Format::Hosts]);
        let old = "[listeners.a]\naddress = ':0'\nresolver = 'b'\nprotocol = 'udp'\n\
                   [groups.b]\ntype = 'blocklist'\nresolvers = ['c']\nsource = 'f'\n\
                   [groups.c]\ntype = 'drop'";
        build(Config::parse(old).unwrap()).unwrap();
        for format in ["hosts", "adblock"] {
            let error = error(&config(&format!(
                "blocklist-source = [{{ format = '{format}', source = 'f', include-subdomains = true }}]"
            )));
            assert!(error.contains("include-subdomains only"), "{error}");
        }
        let error_of = |text: &str| error(&config(text));
        let error = error_of("blocklist-source = [{ source = 'f', cache-dir = 'd' }]");
        assert!(error.contains("cache-dir only"), "{error}");
    }

    #[test]
    fn formats_of_networks() {
        let config = |group: &str, options: &str| {
            format!(
                "[listeners.a]\naddress = ':0'\nresolver = 'b'\nprotocol = 'udp'\n\
                 [groups.b]\ntype = '{group}'\nresolvers = ['c']\n{options}\n\
                 [groups.c]\ntype = 'drop'"
            )
        };
        for group in ["client-blocklist", "response-blocklist-ip"] {
            for options in [
                "blocklist-format = 'location'\nblocklist = ['1210997']",
                "location-db = 'f'\nblocklist-source = [{ format = 'asn', source = 'f' }]",
            ] {
                build(Config::parse(&config(group, options)).unwrap()).unwrap();
            }
            let error = error(&config(group, "location-db = 'f'\nblocklist = ['::1']"));
            assert!(error.contains("location-db only"), "{error}");
        }
        let mac = "blocklist-format = 'mac'\nblocklist = ['01:23:45:ab:cd:ef']";
        let error = error(&config("response-blocklist-name", mac));
        assert!(error.contains("no hardware addresses"), "{error}");
    }

    #[test]
    fn rejects_inconsistent_bans_and_limits() {
        const TCP: &str = "protocol = 'tcp'";
        const PROXY: &str = "protocol = 'tcp'\nproxy-protocol = true";
        let config = |tables: &str, listener: &str| {
            format!(
                "{tables}\n[listeners.a]\naddress = ':0'\nresolver = 'b'\n{listener}\n\
                 [groups.b]\ntype = 'drop'"
            )
        };
        for (tables, listener, expected) in [
            ("[bans]\nfile = 'f'\nrefresh = 0", TCP, "refresh"),
            ("[connection-limits]", PROXY, "no effect"),
            ("[connection-limits]", "protocol = 'udp'", "no effect"),
            ("[connection-limits]\ntotal = 0", TCP, "total"),
            (
                "[connection-limits]\naddress = { open = 0, new = 1, window = 1 }",
                TCP,
                "address: open",
            ),
            (
                "[connection-limits]\ntenant = { open = 1, new = 1, window = 0 }",
                TCP,
                "tenant: open",
            ),
        ] {
            let error = error(&config(tables, listener));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        for (table, expected) in [
            ("devices = 0", "must not be 0"),
            ("ttl = 0", "must not be 0"),
            ("reset-token = ''", "empty"),
            ("reset-token = '${SURELY_NOT_SET}'", "SURELY_NOT_SET"),
            ("", "without a listener with tenant-from-sni"),
        ] {
            let error = error(&config(&format!("[device-lock]\n{table}"), TCP));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        let file = std::env::temp_dir().join(format!("rdns-panel-{}.db", std::process::id()));
        let file = format!("file = {:?}", file.to_str().unwrap());
        let origins = "origins = ['https://panel.example.com']";
        for (table, expected) in [
            (format!("{file}\norigins = []"), "origins: there are none"),
            (format!("{file}\norigins = ['*']"), "origins"),
            (format!("{file}\n{origins}\nqueries = 0"), "queries"),
            (
                format!("{origins}\nfile = '/missing/a.db'"),
                "/missing/a.db",
            ),
            (format!("{file}\n{origins}"), "panel = true"),
        ] {
            let error = error(&config(&format!("[panel]\n{table}"), TCP));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        let admin = "[listeners.c]\naddress = '127.0.0.1:0'\nprotocol = 'admin'\npanel = true";
        assert!(error(&config(admin, TCP)).contains("needs [panel]"));
        let example = include_str!("../../../examples/sni.toml");
        let text = example.replace("[device-lock]", "[device-lock]\nreset-token = 'x'");
        assert!(error(&text).contains("without an admin listener"));
        for (tables, listener) in [
            ("[connection-limits]", TCP),
            ("[bans]\nfile = 'f'", PROXY),
            ("[bans]\nfile = 'f'", "protocol = 'udp'"),
        ] {
            build(Config::parse(&config(tables, listener)).unwrap()).unwrap();
        }
    }

    #[test]
    fn site_routes_need_a_proxy_and_a_list() {
        const PROXY: &str = "[listeners.p]\naddress = ':0'\nprotocol = 'sni-proxy'\n\
             routes = [{ names = ['.a.example'], resolver = 'b' }]\n[groups.b]\ntype = 'drop'\n";
        const BD: &str =
            "[groups.bd]\ntype = 'bd-domain-list'\nresolvers = ['b']\nroutes = ['b']\n";
        const DNS: &str = "[listeners.d]\naddress = ':0'\nresolver = 'b'\nprotocol = 'udp'\n\
             [groups.b]\ntype = 'drop'\n";
        let with = |rest: &str, resolver: &str, interval: u64| {
            format!(
                "{rest}[site-routes]\nfile = 'f'\nresolver = '{resolver}'\ncheck-interval = {interval}"
            )
        };
        let valid = with(&format!("{PROXY}{BD}"), "b", 30);
        assert!(build(Config::parse(&valid).unwrap()).is_ok());
        for (text, expected) in [
            (with(PROXY, "b", 30), "there is no bd-domain-list"),
            (with(&format!("{DNS}{BD}"), "b", 30), "without an SNI proxy"),
            (
                with(&format!("{PROXY}{BD}"), "x", 30),
                "\"x\" doesn't exist",
            ),
            (
                with(&format!("{PROXY}{BD}"), "b", 0),
                "check-interval must be",
            ),
        ] {
            let error = error(&text);
            assert!(error.contains("site-routes"), "{error}");
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_inconsistent_bd_lists() {
        const BD: &str = "[groups.bd]\ntype = 'bd-domain-list'\nresolvers = ['b']\n";
        const OTHER: &str = "[groups.a]\ntype = 'bd-domain-list'\nresolvers = ['b']\n";
        let build = |groups: &str| {
            let listener = "[listeners.a]\naddress = ':0'\nresolver = 'b'\nprotocol = 'udp'\n";
            let group = "[groups.b]\ntype = 'drop'\n";
            Config::parse(&format!("{listener}{group}{groups}")).and_then(super::build)
        };
        let valid = format!("{BD}routes = ['b']\n{OTHER}same-list-as = 'bd'");
        assert!(build(&valid).is_ok());
        let web = "https://a.example/";
        for (groups, expected) in [
            (BD.to_owned(), "routes or same-list-as"),
            (format!("{BD}routes = ['x']"), "\"x\" doesn't exist"),
            (
                format!("{BD}routes = ['b']\nnames = ['bd']"),
                "1 of the names",
            ),
            (
                format!("{BD}routes = ['b']\nlist-refresh = 0"),
                "list-refresh",
            ),
            (
                format!("{BD}routes = ['b']\nlists = [{{ source = 'http://a.example' }}]"),
                "https://",
            ),
            (
                format!("{BD}routes = ['b']\nlists = [{{ source = '{web}', route = 'c' }}]"),
                "isn't in routes",
            ),
            (
                format!(
                    "{BD}routes = ['b']\nlists = [{{ source = '{web}' }}, {{ source = '{web}' }}]"
                ),
                "twice",
            ),
            (format!("{BD}same-list-as = 'b'"), "isn't a bd-domain-list"),
            (format!("{BD}same-list-as = 'bd'"), "loop"),
            (
                format!("{BD}same-list-as = 'a'\nnames = ['.bd']\n{OTHER}routes = ['b']"),
                "only resolvers",
            ),
            (
                format!("{BD}routes = ['b']\n{OTHER}routes = ['b']"),
                "only one",
            ),
            (
                format!(
                    "{BD}routes = ['b']\nlists-file = 'f'\n[groups.c]\ntype = 'blocklist-v2'\n\
                     resolvers = ['b']\nlists-file = 'f'"
                ),
                "of its own",
            ),
        ] {
            let error = format!("{:#}", build(&groups).err().unwrap());
            assert!(error.contains(expected), "{groups}: {error}");
        }
    }

    #[test]
    fn rejects_inconsistent_links() {
        let secret = "shared-secret = '0123456789abcdef0123456789abcdef'";
        let config = |listener: &str, resolver: &str| {
            format!(
                "[listeners.a]\naddress = ':0'\nprotocol = 'tcp'\nresolver = 'r'\n{listener}\n\
                 [resolvers.r]\naddress = '192.0.2.1'\n{resolver}\n"
            )
        };
        let (front, server) = (
            "proxy-protocol = true\ntrusted-proxy = ['192.0.2.2']",
            "protocol = 'tcp'\nproxy-protocol = true",
        );
        let links = "[links]\nfile = 'links.json'\n";
        let valid = format!(
            "{links}{}",
            config(
                &format!("{front}\n{secret}"),
                &format!("{server}\n{secret}")
            )
        );
        build(Config::parse(&valid).unwrap()).unwrap();
        for (text, expected) in [
            (config(secret, server), "shared-secret needs trusted-proxy"),
            (
                config(front, &format!("protocol = 'tcp'\n{secret}")),
                "shared-secret needs proxy-protocol",
            ),
            (
                config(
                    front,
                    &format!("protocol = 'dot'\nproxy-protocol = true\n{secret}"),
                ),
                "shared-secret has no effect with this protocol",
            ),
            (
                config(front, &format!("{server}\nshared-secret = 'short'")),
                "a shared secret needs at least 32 characters",
            ),
            (
                config(
                    front,
                    &format!("{server}\nshared-secret = '${{RDNS_NOT_SET}}'"),
                ),
                "RDNS_NOT_SET is not set",
            ),
            (
                format!("{links}{}", config(front, "protocol = 'tcp'")),
                "[links] has no effect",
            ),
            (
                format!("[links]\ninterval = 0\n{}", config(front, server)),
                "interval must be from 1 to 120",
            ),
        ] {
            let error = error(&text);
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_weak_keys_of_the_admin_api() {
        let build = |api: &str| {
            let listener = "[listeners.a]\naddress = ':0'\nresolver = 'b'\nprotocol = 'udp'\n";
            let group = "[groups.b]\ntype = 'drop'\n";
            let admin = "[listeners.c]\naddress = '127.0.0.1:0'\nprotocol = 'admin'\napi = ";
            Config::parse(&format!("{listener}{group}{admin}{{ {api} }}")).and_then(super::build)
        };
        let (first, second) = ("a".repeat(32), "b".repeat(32));
        assert!(build(&format!("key = '{first}', read-key = '{second}'")).is_ok());
        for (api, expected) in [
            ("key = ''".to_owned(), "at least 32"),
            (format!("key = '{}'", "a".repeat(31)), "at least 32"),
            (format!("key = '{first}', read-key = 'b'"), "read-key"),
            (
                format!("key = '{first}', read-key = '{first}'"),
                "different",
            ),
            ("key = '${RDNS_NOT_SET}'".to_owned(), "RDNS_NOT_SET"),
            (format!("read-key = '{first}'"), "key"),
        ] {
            let error = format!("{:#}", build(&api).err().unwrap());
            assert!(error.contains(expected), "{api}: {error}");
        }
    }

    #[test]
    fn rejects_inconsistent_tenants() {
        const TENANTS: &str = "[tenants]\nzone = 'z'\nmap = 'm'\nsuspended-map = 's'\n";
        const TLS: &str = "server-crt = 'c'\nserver-key = 'k'";
        const SNI: &str = "tenant-from-sni = true\ninactive-resolver = 'b'";
        for (tenants, listener, expected) in [
            ("", format!("protocol = 'doq'\n{TLS}\n{SNI}"), "[tenants]"),
            (TENANTS, format!("protocol = 'doq'\n{TLS}"), "no effect"),
            (
                TENANTS,
                format!("protocol = 'dot'\n{TLS}\ntenant-from-sni = true"),
                "needs an inactive-resolver",
            ),
            (
                TENANTS,
                format!("protocol = 'dot'\n{TLS}\ninactive-resolver = 'b'"),
                "without tenant-from-sni",
            ),
            (
                TENANTS,
                format!("protocol = 'doh'\nno-tls = true\n{SNI}"),
                "needs TLS",
            ),
        ] {
            let error = error(&format!(
                "{tenants}[listeners.a]\naddress = ':0'\nresolver = 'b'\n{listener}\n\
                 [groups.b]\ntype = 'drop'"
            ));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        for (key, value) in [("refresh", "0"), ("zone", "'.'")] {
            let text = TENANTS.replace("zone = 'z'\n", "");
            let zone = if key == "zone" { "" } else { "zone = 'z'\n" };
            let error = error(&format!("{text}{zone}{key} = {value}"));
            assert!(error.contains(key), "{key:?} not in {error:?}");
        }
        // They come over UDP or in the clear, without a server name.
        for protocol in ["udp", "tcp"] {
            let text = format!(
                "[listeners.a]\naddress = ':0'\nresolver = 'b'\nprotocol = '{protocol}'\n{SNI}"
            );
            assert!(Config::parse(&text).is_err(), "{protocol}");
        }
    }

    #[test]
    fn addresses_of_listeners() {
        let parse = |text: &str| config::ListenAddress::try_from(text.to_owned());
        for (text, expected) in [
            ("192.0.2.1:54", "192.0.2.1:54"),
            ("192.0.2.1", "192.0.2.1:53"),
            ("[2001:db8::1]:54", "[2001:db8::1]:54"),
            ("2001:db8::1", "[2001:db8::1]:53"),
        ] {
            let address = parse(text).unwrap().with_default(53);
            let expected: std::net::SocketAddr = expected.parse().unwrap();
            assert_eq!(address, expected, "{text}");
        }
        let every = parse(":54").unwrap().with_default(53);
        assert!(every.ip().is_unspecified());
        assert_eq!(every.port(), 54);
        for text in ["", ":", ":x", "localhost:53", "192.0.2.1:x"] {
            assert!(parse(text).is_err(), "{text}");
        }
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
            (format!("protocol = 'dtls'\nca = 'ca'\n{TLS}"), "mutual-tls"),
            (
                format!("protocol = 'odoh'\nkey-seed = 'xy'\n{TLS}"),
                "hexadecimal",
            ),
            (format!("protocol = 'odoh'\nkey-seed = '00'\n{TLS}"), "16"),
            (
                format!("protocol = 'odoh'\nodoh-mode = 'proxy'\nallow-doh = true\n{TLS}"),
                "without a target",
            ),
            (
                format!("protocol = 'odoh'\nodoh-targets = ['a.b']\n{TLS}"),
                "without a proxy",
            ),
            (
                format!("protocol = 'odoh'\nodoh-mode = 'dual'\nodoh-targets = []\n{TLS}"),
                "odoh-targets",
            ),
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
            ("protocol = 'dtls'\nca = '/missing'", "/missing"),
            ("protocol = 'dtls'\nedns0-udp-size = 9000", "8000"),
            ("protocol = 'dtls'\nenable-0rtt = true", "enable-0rtt"),
            ("protocol = 'doh'\nenable-0rtt = true", "enable-0rtt"),
            ("protocol = 'doh'", "invalid URL"),
            ("protocol = 'doh'\ntarget = 'a'", "target"),
            ("protocol = 'odoh'", "target is missing"),
            (
                "protocol = 'odoh'\ntarget = 'a'\ndoh = { method = 'GET' }",
                "POST",
            ),
        ] {
            let error = error(&format!(
                "{LISTENER}\n[resolvers.b]\naddress = 'dns.test'\n{resolver}"
            ));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
    }

    #[test]
    fn rejects_inconsistent_configuration() {
        assert!(error("").contains("no listeners"));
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
            ("type = 'random'\nresolvers = []", "no resolvers"),
            (
                "type = 'blocklist-v2'\nresolvers = ['c']\nblocklist = ['a']\n\
                 blocklist-format = 'domain'\nallowlist-resolver = 'c'",
                "no allowlist",
            ),
            (
                "type = 'client-blocklist'\nresolvers = ['c']",
                "no blocklist",
            ),
            (
                "type = 'cache'\nresolvers = ['c']\ncache-size = 1\nbackend = { type = 'memory' }",
                "cache-size",
            ),
            (
                "type = 'cache'\nresolvers = ['c']\nbackend = { type = 'memory', save-interval = 1 }",
                "save-interval",
            ),
            (
                "type = 'prefetch'\nresolvers = ['c']\nprefetch-window = '-1h'",
                "prefetch-window",
            ),
            (
                "type = 'edns0-modifier'\nresolvers = ['c']\nedns0-op = 'delete'\n\
                 edns0-code = 1\nedns0-data = [1]",
                "edns0-data",
            ),
            (
                "type = 'replace'\nresolvers = ['c']\nreplace = [{ from = '(', to = '' }]",
                "(",
            ),
            (
                "type = 'static-responder'\nanswer = ['IN A nonsense']",
                "nonsense",
            ),
            ("type = 'lua'\nresolvers = ['c']", "lua-script"),
            (
                "type = 'lua'\nlua-script = 'function test() end'",
                "function Resolve",
            ),
            ("type = 'lua'\nlua-script = 'x ='", "b:1:"),
            (
                "type = 'lua'\nlua-script-source = '/missing.lua'",
                "/missing.lua",
            ),
            (
                "type = 'lua'\nlua-script = 'function Resolve() end'\nlua-concurrency = 0",
                "lua-concurrency",
            ),
            (
                "type = 'static-template'\nanswer = ['{{ .Nonsense }}']",
                "Nonsense",
            ),
            (
                "type = 'syslog'\nresolvers = ['c']\nlog-request = true\naddress = 'a'",
                "network",
            ),
            ("type = 'syslog'\nresolvers = ['c']", "log-request"),
        ] {
            let text = format!(
                "{LISTENER}\n[groups.b]\n{group}\n[groups.c]\ntype = 'static-responder'\n\
                 [groups.d]\ntype = 'ttl-modifier'\nresolvers = ['b']"
            );
            let error = error(&text);
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
        let lists = "type = 'blocklist-v2'\nresolvers = ['c']\nlists-file = '/data/lists.json'";
        let other = lists.replace("lists.json", "other.json");
        let both = format!("[groups.b]\n{lists}\n[groups.d]\n{other}");
        let end = "[groups.c]\ntype = 'static-responder'";
        assert!(error(&format!("{LISTENER}\n{both}\n{end}")).contains("only one group"));
        let twice = "[groups.b]\ntype = 'static-responder'\n[routers.b]\nroutes = []";
        assert!(error(&format!("{LISTENER}\n{twice}")).contains("more than once"));
    }

    #[test]
    fn rejects_invalid_routes() {
        for (condition, expected) in [
            ("type = 'NOTHING'", "NOTHING"),
            ("class = 'XX'", "XX"),
            ("name = '('", "regular expression"),
            ("listener = '('", "regular expression"),
            ("weekdays = ['monday']", "monday"),
            ("after = '25:00'", "25:00"),
            ("before = 'noon'", "noon"),
        ] {
            let error = error(&format!(
                "{LISTENER}\n[routers.b]\nroutes = [{{ {condition}, resolver = 'c' }}]\n\
                 [groups.c]\ntype = 'drop'"
            ));
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
    }

    #[test]
    fn variables_that_may_be_empty() {
        let variable = |name: &str| match name {
            "SET" => Some("value".to_owned()),
            "EMPTY" => Some(String::new()),
            _ => None,
        };
        let get = |text: &str| optional_from_environment(text.into(), variable);
        assert_eq!(get("${SET}").unwrap().as_deref(), Some("value"));
        assert_eq!(get("plain").unwrap().as_deref(), Some("plain"));
        assert_eq!(get("${EMPTY}").unwrap(), None);
        assert!(get("${OTHER}").is_err());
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
