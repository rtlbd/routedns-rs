//! Answers kept in a Valkey or Redis server, which survive a restart.
//!
//! The server is only a help: when it is slow or gone, lookups quickly find
//! nothing and queries go upstream.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redis::aio::MultiplexedConnection;
use redis::{Client, Cmd, ConnectionAddr, FromRedisValue, IntoConnectionInfo, RedisConnectionInfo};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use tracing::{info, warn};

use crate::{Entry, Key};

/// A lookup that takes longer isn't worth waiting for.
const COMMAND_TIMEOUT: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// How long to do without the server after a failure.
const PAUSE: Duration = Duration::from_secs(1);
const WARNING_INTERVAL: Duration = Duration::from_secs(60);
/// Writes that nobody waits for.
const MAX_BACKGROUND_WRITES: usize = 256;

const VERSION: u8 = 1;
const PREFETCHABLE: u8 = 1;
/// Version, flags, time stored in milliseconds, lifetime in seconds.
const HEADER: usize = 1 + 1 + 8 + 4;

pub struct ValkeyOptions {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database: i64,
    pub key_prefix: String,
    /// Wait for answers to be written before returning them.
    pub sync_set: bool,
}

pub(crate) struct Valkey {
    client: Client,
    address: String,
    key_prefix: String,
    pub(crate) sync_set: bool,
    state: Mutex<State>,
    pub(crate) background_writes: Arc<Semaphore>,
}

#[derive(Default)]
struct State {
    connection: Option<MultiplexedConnection>,
    /// Don't try to connect before.
    paused_until: Option<Instant>,
    warned: Option<Instant>,
}

impl Valkey {
    /// Doesn't connect yet.
    pub(crate) fn new(options: ValkeyOptions) -> redis::RedisResult<Self> {
        let address = format!("{}:{}", options.host, options.port);
        let mut settings = RedisConnectionInfo::default().set_db(options.database);
        if let Some(username) = options.username {
            settings = settings.set_username(username);
        }
        if let Some(password) = options.password {
            settings = settings.set_password(password);
        }
        let server = ConnectionAddr::Tcp(options.host, options.port).into_connection_info()?;
        Ok(Self {
            client: Client::open(server.set_redis_settings(settings))?,
            address,
            key_prefix: options.key_prefix,
            sync_set: options.sync_set,
            state: Mutex::default(),
            background_writes: Arc::new(Semaphore::new(MAX_BACKGROUND_WRITES)),
        })
    }

    pub(crate) async fn get(self: &Arc<Self>, key: &Key) -> Option<Entry> {
        let value: Option<Vec<u8>> = self.run(Cmd::get(self.key(key))).await?;
        decode(&value?)
    }

    pub(crate) async fn set(self: &Arc<Self>, key: &Key, entry: &Entry) {
        let mut command = redis::cmd("SET");
        command
            .arg(self.key(key))
            .arg(encode(entry))
            .arg("EX")
            .arg(entry.lifetime.as_secs());
        self.run::<()>(command).await;
    }

    /// Number of keys in the database.
    pub(crate) async fn size(self: &Arc<Self>) -> Option<i64> {
        self.run(redis::cmd("DBSIZE")).await
    }

    /// The name comes last because it is the only part that can contain any
    /// character.
    fn key(&self, key: &Key) -> String {
        let subnet = match key.client_subnet {
            Some((address, prefix)) => format!("{address}/{prefix}"),
            None => "-".into(),
        };
        format!(
            "{}rs{VERSION}:{}:{}:{}{}:{subnet}:{}",
            self.key_prefix,
            u16::from(key.class),
            u16::from(key.record_type),
            u8::from(key.dnssec_ok),
            u8::from(key.checking_disabled),
            key.name,
        )
    }

    /// `None` if the command failed or there is no connection.
    async fn run<T: FromRedisValue>(self: &Arc<Self>, command: Cmd) -> Option<T> {
        let mut connection = self.connection().await?;
        match timeout(COMMAND_TIMEOUT, command.query_async(&mut connection)).await {
            Ok(Ok(value)) => Some(value),
            // The server answered, so the connection is fine.
            Ok(Err(error)) if error.code().is_some() => {
                self.warn(&mut self.state.lock().unwrap(), &error.to_string());
                None
            }
            Ok(Err(error)) => {
                self.disconnected(&error.to_string());
                None
            }
            Err(_) => {
                self.disconnected("no answer in time");
                None
            }
        }
    }

    async fn connection(self: &Arc<Self>) -> Option<MultiplexedConnection> {
        {
            let mut state = self.state.lock().unwrap();
            if state.connection.is_some() {
                return state.connection.clone();
            }
            let now = Instant::now();
            if state.paused_until.is_some_and(|until| now < until) {
                return None;
            }
            // Others don't connect, or wait, in the meantime.
            state.paused_until = Some(now + CONNECT_TIMEOUT + PAUSE);
        }
        let this = self.clone();
        let connecting = tokio::spawn(async move { this.connect().await });
        timeout(COMMAND_TIMEOUT, connecting).await.ok()?.ok()?;
        self.state.lock().unwrap().connection.clone()
    }

    async fn connect(&self) {
        let connecting = self.client.get_multiplexed_async_connection();
        match timeout(CONNECT_TIMEOUT, connecting).await {
            Ok(Ok(connection)) => {
                info!(address = self.address, "connected to the cache server");
                self.state.lock().unwrap().connection = Some(connection);
            }
            Ok(Err(error)) => self.disconnected(&error.to_string()),
            Err(_) => self.disconnected("connection timed out"),
        }
    }

    fn disconnected(&self, reason: &str) {
        let mut state = self.state.lock().unwrap();
        state.connection = None;
        state.paused_until = Some(Instant::now() + PAUSE);
        self.warn(&mut state, reason);
    }

    fn warn(&self, state: &mut State, reason: &str) {
        let now = Instant::now();
        if state.warned.is_none_or(|at| now - at >= WARNING_INTERVAL) {
            state.warned = Some(now);
            let address = &self.address;
            warn!(address, reason, "cache server failed, going on without it");
        }
    }
}

fn since_epoch() -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default()
}

fn encode(entry: &Entry) -> Vec<u8> {
    let stored = since_epoch().saturating_sub(entry.stored.elapsed());
    let mut value = Vec::with_capacity(HEADER + entry.wire.len());
    value.push(VERSION);
    value.push(if entry.prefetchable { PREFETCHABLE } else { 0 });
    value.extend((stored.as_millis() as u64).to_be_bytes());
    value.extend((entry.lifetime.as_secs() as u32).to_be_bytes());
    value.extend(&entry.wire);
    value
}

fn decode(value: &[u8]) -> Option<Entry> {
    let (header, wire) = value.split_first_chunk::<HEADER>()?;
    let [version, flags, rest @ ..] = header;
    if *version != VERSION {
        return None;
    }
    let (stored, lifetime) = rest.split_first_chunk::<8>()?;
    let stored = Duration::from_millis(u64::from_be_bytes(*stored));
    let lifetime = u32::from_be_bytes(lifetime.try_into().ok()?);
    // The clock may have been set back since.
    let age = since_epoch().saturating_sub(stored);
    Some(Entry {
        wire: wire.into(),
        stored: Instant::now().checked_sub(age)?,
        lifetime: Duration::from_secs(lifetime.into()),
        prefetchable: flags & PREFETCHABLE != 0,
    })
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{DNSClass, RecordType};
    use tokio::net::TcpListener;

    use super::*;

    fn valkey(port: u16) -> Arc<Valkey> {
        let options = ValkeyOptions {
            host: "127.0.0.1".into(),
            port,
            username: None,
            password: None,
            database: 0,
            key_prefix: "p-".into(),
            sync_set: true,
        };
        Arc::new(Valkey::new(options).unwrap())
    }

    fn key(client_subnet: Option<(std::net::IpAddr, u8)>) -> Key {
        Key {
            name: "a.example.".into(),
            record_type: RecordType::AAAA,
            class: DNSClass::IN,
            dnssec_ok: true,
            checking_disabled: false,
            client_subnet,
        }
    }

    #[test]
    fn keys_have_every_part() {
        let valkey = valkey(1);
        assert_eq!(valkey.key(&key(None)), "p-rs1:1:28:10:-:a.example.");
        let subnet = Some(("2001:db8::".parse().unwrap(), 48));
        let expected = "p-rs1:1:28:10:2001:db8::/48:a.example.";
        assert_eq!(valkey.key(&key(subnet)), expected);
    }

    #[test]
    fn values_keep_the_age() {
        let entry = Entry {
            wire: [1, 2, 3].into(),
            stored: Instant::now() - Duration::from_secs(50),
            lifetime: Duration::from_secs(300),
            prefetchable: true,
        };
        let value = encode(&entry);
        let decoded = decode(&value).unwrap();
        assert_eq!(decoded.wire, entry.wire);
        assert_eq!(decoded.lifetime, entry.lifetime);
        assert!(decoded.prefetchable);
        let age = decoded.stored.elapsed().as_secs_f64();
        assert!((49.9..51.0).contains(&age), "{age}");

        assert!(decode(&value[..HEADER - 1]).is_none());
        let mut other_version = value;
        other_version[0] = 9;
        assert!(decode(&other_version).is_none());
    }

    #[tokio::test]
    async fn a_silent_server_costs_little_time() {
        // Accepts connections, and never answers.
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let valkey = valkey(socket.local_addr().unwrap().port());
        let started = Instant::now();
        for _ in 0..100 {
            assert!(valkey.get(&key(None)).await.is_none());
        }
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(400), "{elapsed:?}");
    }
}
