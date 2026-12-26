//! What all DNS listeners have in common: which queries they accept, and how
//! those are answered.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use hickory_proto::op::{Edns, Message, ResponseCode};
use ipnet::IpNet;
use rdns_core::metrics::{Counter, CounterMap, Metrics};
use rdns_core::{ClientInfo, Resolver, pad, rcode_name, reply, strip_padding};
use rdns_dtls::MAX_MESSAGE;
use rdns_upstream::Link;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

use crate::bans::Bans;
use crate::connections::{ConnectionLimits, Permit, Refusal};
use crate::device_lock::{DeviceLock, Held};
use crate::dtls::DtlsServer;
use crate::history::History;
use crate::http::Http;
use crate::links::Contacts;
use crate::passes::{self, Passes};
use crate::quic::QuicServer;
use crate::sessions::{Sessions, Tracked};
use crate::tenants::{Status, TenantAccess};
use crate::tls::{Fingerprint, TlsFiles};
use crate::udp::UdpServer;

const DNS_HEADER_LEN: usize = 12;
/// Responses over encrypted connections are padded to a multiple of this
/// (RFC 8467).
pub(crate) const PADDING_BLOCK: usize = 468;
/// Longer UDP packets may get lost on the way, whatever the client says.
const MAX_UDP_RESPONSE: u16 = 1232;
const MIN_UDP_RESPONSE: u16 = 512;

pub struct Listener {
    pub id: Arc<str>,
    pub address: SocketAddr,
    pub resolver: Arc<dyn Resolver>,
    /// Clients that may send queries. Empty means everyone.
    pub allowed_net: Vec<IpNet>,
    /// If set, only these servers may connect, for their clients.
    pub front: Option<Front>,
    /// If set, clients need a server name that belongs to a tenant.
    pub tenants: Option<TenantAccess>,
    /// Clients that don't get answers.
    pub bans: Option<Arc<Bans>>,
    /// Shared by the listeners that clients connect to directly.
    pub connections: Option<Arc<ConnectionLimits>>,
    /// Shared by the listeners that find tenants by the server name.
    pub device_lock: Option<Arc<DeviceLock>>,
    pub sessions: Arc<Sessions>,
    pub limits: Limits,
    pub metrics: ListenerMetrics,
    /// Where to keep the queries, if anyone wants to see them.
    pub history: Option<Arc<History>>,
    pub transport: Transport,
}

/// DNS servers that say with the PROXY protocol who their clients are.
pub struct Front {
    pub networks: Vec<IpNet>,
    /// Lets clients through the SNI proxy if their server names a tenant.
    pub passes: Option<Arc<Passes>>,
    /// They can encrypt their connections with it.
    pub link: Option<Link>,
    pub incoming: Arc<Contacts>,
}

pub enum Transport {
    Udp,
    /// DNS over TCP or TLS, or DNS over HTTPS with HTTP/1.1 and HTTP/2.
    Tcp {
        /// Require a PROXY protocol header on every connection.
        proxy_protocol: bool,
        tls: Option<TlsFiles>,
        http: Option<Http>,
    },
    /// DNS over QUIC, or DNS over HTTPS with HTTP/3.
    Quic {
        tls: TlsFiles,
        http: Option<Http>,
    },
    Dtls(TlsFiles),
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Time allowed for the complete PROXY header, and for the TLS handshake.
    pub handshake: Duration,
    /// Time allowed for the next complete query while none is being resolved.
    pub idle: Duration,
    /// The same for HTTP, QUIC and DTLS, where connections are costlier to open.
    pub session_idle: Duration,
    /// Time allowed for writing one response.
    pub write: Duration,
    /// Queries resolved at the same time per connection. Beyond that, the
    /// connection isn't read, so TCP slows the client down.
    pub concurrent_queries: usize,
    /// Queries over UDP that are resolved at the same time. More are ignored.
    pub concurrent_packets: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            idle: Duration::from_secs(8),
            session_idle: Duration::from_secs(60),
            write: Duration::from_secs(5),
            concurrent_queries: 64,
            concurrent_packets: 10_000,
        }
    }
}

#[derive(Clone)]
pub struct ListenerMetrics {
    pub(crate) queries: Counter,
    responses: CounterMap,
    pub(crate) dropped: Counter,
    pub(crate) errors: CounterMap,
    /// Only for DNS over QUIC, and zero for all others.
    pub(crate) sessions: Counter,
    pub(crate) streams: Counter,
}

impl ListenerMetrics {
    pub fn new(id: &str, metrics: &Metrics) -> Self {
        Self {
            queries: metrics.counter(&format!("listener.{id}.query")),
            responses: metrics.map(&format!("listener.{id}.response")),
            dropped: metrics.counter(&format!("listener.{id}.drop")),
            errors: metrics.map(&format!("listener.{id}.error")),
            sessions: metrics.counter(&format!("listener.{id}.session")),
            streams: metrics.counter(&format!("listener.{id}.stream")),
        }
    }
}

/// How a response travels, which decides about its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    Udp,
    Tcp,
    Encrypted,
    /// Encrypted, but limited by the size of a packet.
    Dtls,
}

/// A connection that counts for its tenant until this is dropped.
#[derive(Default)]
pub(crate) struct Counted(
    #[expect(dead_code, reason = "only dropped")] Option<Permit>,
    #[expect(dead_code, reason = "only dropped")] Option<Held>,
    #[expect(dead_code, reason = "only dropped")] Option<passes::Held>,
);

/// A listener that has its address and is ready to serve.
pub struct Bound {
    listener: Arc<Listener>,
    socket: Socket,
}

enum Socket {
    Udp(UdpServer),
    Tcp(TcpListener, Option<Arc<ServerConfig>>),
    Quic(QuicServer),
    Dtls(DtlsServer),
}

impl Listener {
    pub async fn bind(self) -> anyhow::Result<Bound> {
        let socket = match &self.transport {
            Transport::Udp => Socket::Udp(UdpServer::bind(self.address).await?),
            Transport::Tcp { tls, http, .. } => {
                let protocols: &[&[u8]] = match http {
                    Some(_) => &[b"h2", b"http/1.1"],
                    None => &[],
                };
                let config = tls.as_ref().map(|t| t.load(protocols)).transpose()?;
                Socket::Tcp(TcpListener::bind(self.address).await?, config.map(Arc::new))
            }
            Transport::Quic { tls, http } => {
                let server = QuicServer::bind(self.address, tls, http.is_some(), &self.limits);
                Socket::Quic(server.context("QUIC")?)
            }
            Transport::Dtls(tls) => {
                Socket::Dtls(DtlsServer::bind(self.address, tls.clone()).await?)
            }
        };
        Ok(Bound {
            listener: Arc::new(self),
            socket,
        })
    }

    pub(crate) fn client(&self, address: IpAddr) -> ClientInfo {
        ClientInfo {
            source_ip: address.to_canonical(),
            tenant: None,
            listener: self.id.clone(),
            server_name: None,
            http_path: None,
            trace: Default::default(),
        }
    }

    /// Decides whether a client may connect. The connection counts as long as
    /// the permit exists. See [`ConnectionLimits::address`] for `proven`.
    pub(crate) fn admit(&self, peer: IpAddr, proven: bool) -> Result<Option<Permit>, Refusal> {
        let peer = peer.to_canonical();
        // Many clients share the address of a proxy. It has its own limits.
        if self.transport.is_proxy(peer) {
            return Ok(None);
        }
        let result = if self.is_banned(peer) {
            Err(Refusal::Reason("banned"))
        } else {
            let connections = self.connections.as_ref();
            connections.map(|c| c.address(peer, proven)).transpose()
        };
        if let Err(Refusal::Reason(reason)) = result {
            self.metrics.errors.inc(reason);
        }
        result
    }

    fn is_banned(&self, address: IpAddr) -> bool {
        self.bans.as_ref().is_some_and(|b| b.contains(address))
    }

    /// Finds out which tenant a client belongs to, once it has said which
    /// server it wants to talk to. The error is the reason to turn it away.
    pub(crate) fn identify(
        &self,
        client: &mut ClientInfo,
        server_name: Option<Arc<str>>,
    ) -> Result<(), &'static str> {
        client.server_name = server_name;
        let Some(access) = &self.tenants else {
            return Ok(());
        };
        let name = client.server_name.as_deref();
        client.tenant = name.and_then(|name| access.tenants.by_name(name));
        let result = self.resolver_for(client).map(|_| ());
        if let (Err(_), Some(tenant)) = (result, &client.tenant) {
            (access.tenants).note(tenant, client.source_ip, &self.id, result);
        }
        result
    }

    /// Lists the connection of a client as long as the result exists. `close`
    /// closes it.
    pub(crate) fn track(&self, client: &ClientInfo, close: &CancellationToken) -> Tracked {
        // Those of others aren't in our list.
        let tenant = client.tenant.clone().filter(|_| self.tenants.is_some());
        if let (Some(access), Some(tenant)) = (&self.tenants, &tenant) {
            (access.tenants).note(tenant, client.source_ip, &self.id, Ok(()));
        }
        self.sessions
            .track(client.source_ip, tenant, self.id.clone(), close.clone())
    }

    /// Lets the client of another DNS server through the SNI proxy, as long as
    /// the result exists and a while after it.
    pub(crate) fn pass_from_proxy(&self, client: &ClientInfo) -> Option<passes::Held> {
        let passes = self.front.as_ref()?.passes.as_ref()?;
        Some(passes.hold(client.tenant.as_ref()?, client.source_ip))
    }

    /// Whether clients can use up something of their tenant by connecting.
    pub(crate) fn counts_for_tenant(&self) -> bool {
        let has_passes = |access: &TenantAccess| access.passes.is_some();
        let has_limits = self.connections.is_some() || self.device_lock.is_some();
        (self.tenants.as_ref()).is_some_and(|access| has_limits || has_passes(access))
    }

    /// Counts a connection for the tenant of the client, as long as the result
    /// exists. The address of the client has to be proven, or else anyone
    /// could use up what a tenant may have. `close` closes the connection.
    pub(crate) fn count_for_tenant(
        &self,
        client: &ClientInfo,
        fingerprint: Option<Fingerprint>,
        close: &CancellationToken,
    ) -> Result<Counted, &'static str> {
        let (Some(access), Some(tenant)) = (&self.tenants, &client.tenant) else {
            return Ok(Counted::default());
        };
        // Only for those that may connect, and before they get an answer.
        let pass = || {
            let passes = access.passes.as_ref();
            passes.map(|passes| passes.hold(tenant, client.source_ip))
        };
        let counted = || {
            let connections = self.connections.as_ref();
            let permit = connections.map(|c| c.tenant(tenant)).transpose()?;
            let Some(lock) = &self.device_lock else {
                return Ok(Counted(permit, None, pass()));
            };
            let fingerprint = fingerprint.ok_or("device-unknown")?;
            let device = lock.enter(tenant, client.source_ip, fingerprint, close.clone());
            if device.is_none() {
                let (tenant, ip) = (tenant.as_str(), client.source_ip);
                info!(listener = %self.id, tenant, %ip, "refused: too many devices");
                return Err("device-lock");
            }
            Ok(Counted(permit, device, pass()))
        };
        counted().inspect_err(|reason| {
            self.metrics.errors.inc(reason);
            (access.tenants).note(tenant, client.source_ip, &self.id, Err(reason));
        })
    }

    /// Who answers this client. Its tenant may have changed since it connected.
    fn resolver_for(&self, client: &ClientInfo) -> Result<&Arc<dyn Resolver>, &'static str> {
        let Some(access) = &self.tenants else {
            return Ok(&self.resolver);
        };
        let status = client.tenant.as_ref().map(|t| access.tenants.status(t));
        let reason = match status {
            Some(Some(Status::Active)) => return Ok(&self.resolver),
            Some(Some(Status::Inactive)) => return Ok(&access.inactive),
            Some(Some(Status::Suspended)) => "tenant-suspended",
            Some(None) => "tenant-unknown",
            None => "tenant-missing",
        };
        self.metrics.errors.inc(reason);
        Err(reason)
    }

    pub(crate) fn is_allowed(&self, ip: IpAddr) -> bool {
        self.allowed_net.is_empty() || self.allowed_net.iter().any(|net| net.contains(&ip))
    }

    /// Whether the client may no longer send anything, because it was banned
    /// after it connected.
    pub(crate) fn refuses(&self, client: &ClientInfo) -> bool {
        let is_banned = self.is_banned(client.source_ip);
        if is_banned {
            self.metrics.errors.inc("banned");
            self.metrics.dropped.inc();
        }
        is_banned
    }

    /// The response to send, or `None` to drop the client.
    pub(crate) async fn respond(
        &self,
        query: &Message,
        client: &ClientInfo,
        channel: Channel,
    ) -> Option<Vec<u8>> {
        let metrics = &self.metrics;
        metrics.queries.inc();
        if self.refuses(client) {
            return None;
        }
        let mut response = if self.is_allowed(client.source_ip) {
            let Ok(resolver) = self.resolver_for(client) else {
                metrics.dropped.inc();
                return None;
            };
            let client = &client.for_query();
            let started = Instant::now();
            let result = resolver.resolve(query, client).await;
            if let Some(history) = &self.history {
                history.record(query, client, &result, started.elapsed());
            }
            match result {
                Ok(answer) => {
                    let message = answer.into_message();
                    if message.is_none() {
                        metrics.dropped.inc();
                    }
                    message?
                }
                Err(error) => {
                    metrics.errors.inc("resolve");
                    warn!(resolver = resolver.id(), listener = %self.id, %error, "failed to resolve");
                    reply(query, ResponseCode::ServFail)
                }
            }
        } else {
            metrics.errors.inc("acl");
            reply(query, ResponseCode::Refused)
        };
        response.metadata.id = query.metadata.id;
        metrics
            .responses
            .inc(rcode_name(response.metadata.response_code));
        finish(&mut response, query, channel);
        encode(&response, query, channel)
            .or_else(|| encode(&reply(query, ResponseCode::ServFail), query, channel))
    }
}

/// Makes the EDNS part fit the query and the channel.
fn finish(response: &mut Message, query: &Message, channel: Channel) {
    strip_padding(response);
    let Some(asked) = &query.edns else {
        // The answer may come from a cache that another client filled.
        response.edns = None;
        return;
    };
    if matches!(channel, Channel::Encrypted | Channel::Dtls) {
        response.edns.get_or_insert_with(|| {
            let mut edns = Edns::new();
            edns.set_max_payload(MAX_UDP_RESPONSE);
            edns.set_dnssec_ok(asked.flags().dnssec_ok);
            edns
        });
        pad(response, PADDING_BLOCK);
        let limit = limit(query, channel);
        if response.to_vec().is_ok_and(|wire| wire.len() > limit) {
            pad(response, limit);
        }
    }
}

/// How long a response may be.
fn limit(query: &Message, channel: Channel) -> usize {
    let largest = match channel {
        Channel::Udp => MAX_UDP_RESPONSE,
        Channel::Dtls => MAX_MESSAGE,
        Channel::Tcp | Channel::Encrypted => return u16::MAX.into(),
    };
    let edns = query.edns.as_ref();
    let limit = edns.map_or(MIN_UDP_RESPONSE, |edns| {
        edns.max_payload().clamp(MIN_UDP_RESPONSE, largest)
    });
    limit.into()
}

fn encode(message: &Message, query: &Message, channel: Channel) -> Option<Vec<u8>> {
    let encode = |message: &Message| {
        let wire = message.to_vec();
        wire.inspect_err(|error| error!(%error, "can't encode response"))
            .ok()
    };
    let limit = limit(query, channel);
    let fits = |wire: &Vec<u8>| wire.len() <= limit;
    let wire = encode(message)?;
    if fits(&wire) || !matches!(channel, Channel::Udp | Channel::Dtls) {
        return Some(wire).filter(fits);
    }
    // The client has to ask again over TCP. Part of an answer is no use.
    let mut short = message.clone();
    short.answers.clear();
    short.authorities.clear();
    short.additionals.clear();
    short.metadata.truncation = true;
    if channel == Channel::Dtls {
        pad(&mut short, PADDING_BLOCK);
    }
    encode(&short).filter(fits)
}

impl Bound {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.socket {
            Socket::Udp(server) => server.local_addr(),
            Socket::Tcp(socket, _) => socket.local_addr(),
            Socket::Quic(server) => server.local_addr(),
            Socket::Dtls(server) => server.local_addr(),
        }
    }

    /// Serves clients until `shutdown`, then lets the queries in progress
    /// finish.
    pub async fn serve(self, shutdown: CancellationToken) {
        let listener = self.listener;
        let protocol = listener.transport.name();
        info!(listener = %listener.id, address = %listener.address, protocol, "listening");
        match self.socket {
            Socket::Udp(server) => server.serve(listener, shutdown).await,
            Socket::Tcp(socket, tls) => accept_streams(listener, socket, tls, shutdown).await,
            Socket::Quic(server) => server.serve(listener, shutdown).await,
            Socket::Dtls(server) => server.serve(listener, shutdown).await,
        }
    }
}

impl Transport {
    pub(crate) fn http(&self) -> Option<&Http> {
        match self {
            Self::Udp | Self::Dtls(_) => None,
            Self::Tcp { http, .. } | Self::Quic { http, .. } => http.as_ref(),
        }
    }

    /// Whether this address is that of a proxy, not of a client.
    fn is_proxy(&self, peer: IpAddr) -> bool {
        let proxy_protocol = matches!(
            self,
            Self::Tcp {
                proxy_protocol: true,
                ..
            }
        );
        proxy_protocol || self.http().is_some_and(|http| http.trusts(peer))
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp { http: Some(h), .. } if h.is_oblivious() => "odoh",
            Self::Tcp { http: Some(_), .. } => "doh",
            Self::Tcp { tls: Some(_), .. } => "dot",
            Self::Tcp { .. } => "tcp",
            Self::Quic { http: Some(_), .. } => "doh over quic",
            Self::Quic { .. } => "doq",
            Self::Dtls(_) => "dtls",
        }
    }
}

async fn accept_streams(
    listener: Arc<Listener>,
    socket: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    shutdown: CancellationToken,
) {
    let connections = TaskTracker::new();
    while let Some((stream, peer)) = accept_stream(&listener.id, &socket, &shutdown).await {
        let front = listener.front.as_ref();
        if front.is_some_and(|f| {
            !f.networks
                .iter()
                .any(|n| n.contains(&peer.ip().to_canonical()))
        }) {
            listener.metrics.errors.inc("acl");
            continue;
        }
        // The address is proven, since TCP needs an answer from it.
        let Ok(permit) = listener.admit(peer.ip(), true) else {
            continue;
        };
        let (listener, tls, shutdown) = (listener.clone(), tls.clone(), shutdown.clone());
        connections.spawn(async move {
            let _permit = permit;
            let result = crate::tcp::connection(&listener, stream, peer, tls, shutdown).await;
            if let Err(error) = result {
                debug!(listener = %listener.id, %peer, %error, "connection closed");
            }
        });
    }
    drop(socket);
    connections.close();
    connections.wait().await;
}

/// The next connection, or `None` on shutdown.
pub(crate) async fn accept_stream(
    id: &str,
    socket: &TcpListener,
    shutdown: &CancellationToken,
) -> Option<(TcpStream, SocketAddr)> {
    loop {
        let accepted = tokio::select! {
            () = shutdown.cancelled() => return None,
            accepted = socket.accept() => accepted,
        };
        match accepted {
            Ok(accepted) => return Some(accepted),
            Err(error) => {
                // Usually out of file descriptors: retrying at once would only
                // burn CPU until some connections close.
                error!(listener = id, %error, "accept failed");
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Parses a query. If it isn't a valid one, the error is what to answer.
/// The rules are those of the Go DNS library that RouteDNS uses.
pub(crate) fn accept(wire: &[u8]) -> Result<Message, Option<Vec<u8>>> {
    let Some(header) = wire.first_chunk::<DNS_HEADER_LEN>() else {
        return Err(None);
    };
    let is_response = header[2] & 0x80 != 0;
    if is_response {
        return Err(None);
    }
    let opcode = (header[2] >> 3) & 0x0f;
    if !matches!(opcode, 0 | 4) {
        return Err(reject(header, ResponseCode::NotImp));
    }
    let count = |index: usize| u16::from_be_bytes([header[index], header[index + 1]]);
    if count(4) != 1 || count(6) > 1 || count(8) > 1 || count(10) > 2 {
        return Err(reject(header, ResponseCode::FormErr));
    }
    Message::from_vec(wire).map_err(|_| reject(header, ResponseCode::FormErr))
}

/// A response that is only a header, for a query that can't be parsed.
fn reject(header: &[u8; DNS_HEADER_LEN], code: ResponseCode) -> Option<Vec<u8>> {
    let mut wire = [0; DNS_HEADER_LEN];
    wire[..2].copy_from_slice(&header[..2]);
    // Response flag, with the opcode and "recursion desired" of the query.
    wire[2] = 0x80 | (header[2] & 0x79);
    wire[3] = code.low();
    Some(wire.into())
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;

    fn query(payload: Option<u16>) -> Message {
        let mut query = Message::query();
        let name = Name::from_ascii("a.example.").unwrap();
        query.add_query(Query::query(name, RecordType::A));
        if let Some(payload) = payload {
            let mut edns = Edns::new();
            edns.set_max_payload(payload);
            query.set_edns(edns);
        }
        query
    }

    fn respond(query: &Message, records: usize, channel: Channel) -> (usize, Message) {
        let mut response = reply(query, ResponseCode::NoError);
        for _ in 0..records {
            let name = query.queries[0].name().clone();
            let data = RData::A(A::new(192, 0, 2, 1));
            response.add_answer(Record::from_rdata(name, 60, data));
        }
        finish(&mut response, query, channel);
        let wire = encode(&response, query, channel).unwrap();
        (wire.len(), Message::from_vec(&wire).unwrap())
    }

    #[test]
    fn udp_responses_are_limited() {
        // Each record takes 16 bytes.
        for (payload, records, truncated) in [
            (None, 30, false),
            (None, 31, true),
            (Some(100), 28, false),
            (Some(1000), 60, false),
            (Some(1000), 62, true),
            (Some(4096), 75, false),
            (Some(4096), 80, true),
        ] {
            let (len, message) = respond(&query(payload), records, Channel::Udp);
            assert_eq!(
                message.metadata.truncation, truncated,
                "{payload:?} {records}"
            );
            assert_eq!(message.answers.len(), if truncated { 0 } else { records });
            assert!(len <= usize::from(payload.unwrap_or(512).clamp(512, 1232)));
        }
        let (_, message) = respond(&query(None), 1000, Channel::Tcp);
        assert_eq!(message.answers.len(), 1000);
    }

    #[test]
    fn dtls_responses_are_limited_and_padded() {
        for (payload, records, expected) in [
            (None, 1, 43),
            (Some(512), 20, 468),
            (Some(512), 28, 512),
            (Some(1000), 40, 936),
            (Some(1000), 58, 1000),
            (Some(9000), 300, 6552),
            (Some(9000), 352, 7956),
        ] {
            let (len, message) = respond(&query(payload), records, Channel::Dtls);
            assert_eq!((len, message.answers.len()), (expected, records));
        }
        for (payload, records) in [(None, 31), (Some(1000), 62), (Some(9000), 500)] {
            let (len, message) = respond(&query(payload), records, Channel::Dtls);
            assert!(message.metadata.truncation && message.answers.is_empty());
            assert_eq!(len, if payload.is_some() { 468 } else { 27 });
        }
    }

    #[test]
    fn encrypted_responses_are_padded_with_edns() {
        assert_eq!(respond(&query(Some(1232)), 1, Channel::Encrypted).0, 468);
        assert_eq!(respond(&query(Some(1232)), 40, Channel::Encrypted).0, 936);
        assert!(respond(&query(None), 1, Channel::Encrypted).0 < 100);
        assert!(respond(&query(Some(1232)), 1, Channel::Tcp).0 < 100);
    }
}
