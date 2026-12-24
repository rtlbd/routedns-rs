//! Answers kept in a Valkey or Redis server, which survive a restart.
//!
//! The server is only a help: when it is slow or gone, lookups quickly find
//! nothing and queries go upstream.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use redis::aio::MultiplexedConnection;
use redis::{Client, Cmd, ConnectionAddr, FromRedisValue, IntoConnectionInfo, RedisConnectionInfo};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use tracing::{info, warn};

use crate::entry::{Entry, VERSION};
use crate::key::Key;

/// A lookup that takes longer isn't worth waiting for.
const COMMAND_TIMEOUT: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// How long to do without the server after a failure.
const PAUSE: Duration = Duration::from_secs(1);
const WARNING_INTERVAL: Duration = Duration::from_secs(60);
/// Writes that nobody waits for.
const MAX_BACKGROUND_WRITES: usize = 256;

#[derive(Debug, Clone)]
pub enum ValkeyServer {
    /// Host and port.
    Tcp(String, u16),
    Unix(PathBuf),
}

pub struct ValkeyOptions {
    pub server: ValkeyServer,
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
        let (address, server) = match options.server {
            ValkeyServer::Tcp(host, port) => {
                (format!("{host}:{port}"), ConnectionAddr::Tcp(host, port))
            }
            ValkeyServer::Unix(path) => (path.display().to_string(), ConnectionAddr::Unix(path)),
        };
        let mut settings = RedisConnectionInfo::default().set_db(options.database);
        if let Some(username) = options.username {
            settings = settings.set_username(username);
        }
        if let Some(password) = options.password {
            settings = settings.set_password(password);
        }
        let server = server.into_connection_info()?;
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
        Entry::decode(&value?)
    }

    pub(crate) async fn set(self: &Arc<Self>, key: &Key, entry: &Entry) {
        let mut command = redis::cmd("SET");
        command
            .arg(self.key(key))
            .arg(entry.encode())
            .arg("EX")
            .arg(entry.lifetime.as_secs());
        self.run::<()>(command).await;
    }

    /// Number of keys in the database.
    pub(crate) async fn size(self: &Arc<Self>) -> Option<i64> {
        self.run(redis::cmd("DBSIZE")).await
    }

    /// Deletes all answers with our prefix.
    pub(crate) async fn flush(self: &Arc<Self>) {
        let mut pattern = String::new();
        for c in self.key_prefix.chars() {
            if matches!(c, '*' | '?' | '[' | ']' | '\\' | '^') {
                pattern.push('\\');
            }
            pattern.push(c);
        }
        pattern += &format!("rs{VERSION}:*");
        let mut cursor = 0;
        loop {
            let mut scan = redis::cmd("SCAN");
            scan.arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(1000);
            let Some((next, keys)) = self.run::<(u64, Vec<Vec<u8>>)>(scan).await else {
                return;
            };
            if !keys.is_empty() {
                self.run::<()>(redis::cmd("UNLINK").arg(keys).clone()).await;
            }
            if next == 0 {
                return;
            }
            cursor = next;
        }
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

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{DNSClass, RecordType};
    use tokio::net::TcpListener;

    use super::*;

    fn valkey(port: u16) -> Arc<Valkey> {
        let options = ValkeyOptions {
            server: ValkeyServer::Tcp("127.0.0.1".into(), port),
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
