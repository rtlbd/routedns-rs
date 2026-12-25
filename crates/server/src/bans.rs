//! Addresses that are banned, here or with the API of the firewall. Both keep
//! them in a file of the same format, from which HAProxy gets them as well.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};
use rdns_core::Service;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::reload::{self, Reload};
use crate::sessions::Sessions;

const VERSION: u32 = 1;

/// The banned addresses. There are none until this service is started.
pub struct Bans {
    file: PathBuf,
    refresh: Duration,
    /// `None` until the file was read.
    banned: RwLock<Option<HashMap<IpAddr, Banned>>>,
    /// Connections are closed when their client is banned.
    sessions: Arc<Sessions>,
    /// Held while the file is read, so that nothing older replaces a change.
    changing: tokio::sync::Mutex<()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Banned {
    pub reason: String,
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
}

impl Banned {
    fn is_over(&self, now: Timestamp) -> bool {
        self.until.is_some_and(|until| until <= now)
    }
}

#[derive(Deserialize)]
struct File {
    version: u32,
    /// Go writes an empty list as `null`.
    bans: Option<Vec<Ban>>,
}

#[derive(Deserialize)]
struct Ban {
    ip: String,
    #[serde(default)]
    reason: String,
    banned_at: Option<String>,
    expires_at: Option<String>,
}

impl Bans {
    pub fn new(file: PathBuf, refresh: Duration, sessions: Arc<Sessions>) -> Self {
        Self {
            file,
            refresh,
            banned: RwLock::default(),
            sessions,
            changing: tokio::sync::Mutex::default(),
        }
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        let banned = self.banned.read().unwrap();
        let ban = banned.as_ref().and_then(|b| b.get(&address));
        ban.is_some_and(|ban| !ban.is_over(Timestamp::now()))
    }

    /// The bans that aren't over, in the order of the addresses.
    pub(crate) fn list(&self) -> Vec<(IpAddr, Banned)> {
        let now = Timestamp::now();
        let banned = self.banned.read().unwrap();
        let bans = banned.iter().flatten().filter(|(_, ban)| !ban.is_over(now));
        let mut bans: Vec<_> = bans.map(|(ip, ban)| (*ip, ban.clone())).collect();
        bans.sort_by_key(|(ip, _)| *ip);
        bans
    }

    /// Bans an address, or changes its ban. Without a duration, it doesn't end.
    pub(crate) async fn ban(
        &self,
        address: IpAddr,
        reason: &str,
        duration: Option<SignedDuration>,
    ) -> anyhow::Result<()> {
        let now = Timestamp::now();
        let until = duration.map(|duration| now.checked_add(duration));
        let ban = json!({
            "ip": address.to_canonical(),
            "reason": reason,
            "source": "manual",
            "banned_at": now,
            "expires_at": until.transpose().context("the ban is too long")?,
            "status": "active",
        });
        self.change(address, Some(ban)).await
    }

    pub(crate) async fn unban(&self, address: IpAddr) -> anyhow::Result<()> {
        self.change(address, None).await
    }

    /// Changes the file, and applies it at once.
    async fn change(&self, address: IpAddr, ban: Option<Value>) -> anyhow::Result<()> {
        let _changing = self.changing.lock().await;
        let is_new = self.banned.read().unwrap().is_none();
        let mut file = match tokio::fs::read(&self.file).await {
            Err(error) if error.kind() == io::ErrorKind::NotFound && is_new => {
                json!({ "version": VERSION })
            }
            result => result
                .map_err(anyhow::Error::from)
                .and_then(|text| {
                    // Not to break what this version doesn't understand.
                    parse(&text)?;
                    Ok(serde_json::from_slice(&text)?)
                })
                .with_context(|| format!("reading {}", self.file.display()))?,
        };
        let bans = file["bans"].as_array_mut().map(std::mem::take);
        let is_other = |ban: &Value| {
            let ip = ban["ip"].as_str().and_then(|ip| ip.trim().parse().ok());
            ip.is_none_or(|ip: IpAddr| ip.to_canonical() != address.to_canonical())
        };
        let mut bans: Vec<_> = bans.into_iter().flatten().filter(is_other).collect();
        bans.extend(ban);
        file["bans"] = bans.into();
        file["updated_at"] = json!(Timestamp::now());
        reload::replace(&self.file, &format!("{file:#}\n"))
            .await
            .with_context(|| format!("writing {}", self.file.display()))?;
        self.read().await
    }

    /// Only while `changing` is held.
    async fn read(&self) -> anyhow::Result<()> {
        let known = self.banned.read().unwrap().is_some();
        let banned = match tokio::fs::read(&self.file).await {
            // It is only created with the first ban, and never deleted.
            Err(error) if error.kind() == io::ErrorKind::NotFound && !known => return Ok(()),
            result => result.map_err(Into::into).and_then(|text| parse(&text)),
        }
        .with_context(|| format!("reading {}", self.file.display()))?;
        let mut current = self.banned.write().unwrap();
        if current.as_ref() != Some(&banned) {
            info!(count = banned.len(), "bans loaded");
            *current = Some(banned);
            drop(current);
            self.sessions
                .close(|session| self.contains(session.address));
        }
        Ok(())
    }
}

#[async_trait]
impl Reload for Bans {
    const WHAT: &str = "bans";

    async fn load(&self) -> anyhow::Result<()> {
        let _changing = self.changing.lock().await;
        self.read().await
    }
}

fn parse(text: &[u8]) -> anyhow::Result<HashMap<IpAddr, Banned>> {
    let file: File = serde_json::from_slice(text)?;
    ensure!(
        file.version == VERSION,
        "unsupported version {}",
        file.version
    );
    let mut banned = HashMap::new();
    for ban in file.bans.unwrap_or_default() {
        let Ok(address) = ban.ip.trim().parse::<IpAddr>() else {
            warn!(ip = ban.ip, "ban ignored: the address is invalid");
            continue;
        };
        let end = ban.expires_at.map(|end| end.parse()).transpose();
        let until = end.unwrap_or_else(|error| {
            warn!(ip = ban.ip, %error, "ban without an end: the time is invalid");
            None
        });
        let banned_at = ban.banned_at.and_then(|time| time.parse().ok());
        let ban = Banned {
            reason: ban.reason,
            since: banned_at,
            until,
        };
        banned.insert(address.to_canonical(), ban);
    }
    Ok(banned)
}

#[async_trait]
impl Service for Bans {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        reload::start(&self, self.refresh).await;
        if self.banned.read().unwrap().is_none() {
            warn!(file = %self.file.display(), "no bans were loaded, so nobody is banned");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_the_file_of_the_api() {
        let directory = std::env::temp_dir().join(format!("rdns-bans-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("bans.json");
        let bans = Bans::new(file.clone(), Duration::MAX, Arc::default());
        let banned = |address: &str| bans.contains(address.parse().unwrap());
        // Nobody was banned yet.
        bans.load().await.unwrap();
        assert!(!banned("192.0.2.1"));

        let text = r#"{
          "version": 1,
          "updated_at": "2026-11-18T08:00:00Z",
          "bans": [
            {"ip": "192.0.2.1", "reason": "x", "source": "manual",
             "banned_at": "2026-11-18T07:30:00Z", "expires_at": null, "status": "active"},
            {"ip": "::ffff:192.0.2.2", "expires_at": "2999-01-01T00:00:00.123456789+06:00"},
            {"ip": "192.0.2.3", "expires_at": "2020-01-01T00:00:00Z"},
            {"ip": "2001:db8::1"},
            {"ip": "nonsense"}
          ]
        }"#;
        std::fs::write(&file, text).unwrap();
        bans.load().await.unwrap();
        for (address, expected) in [
            ("192.0.2.1", true),
            ("192.0.2.2", true),
            ("192.0.2.3", false),
            ("192.0.2.4", false),
            ("2001:db8::1", true),
            ("2001:db8::2", false),
        ] {
            assert_eq!(banned(address), expected, "{address}");
        }

        // Nobody may get back in because the file is broken or gone.
        for text in ["", "{}", r#"{"version": 2, "bans": []}"#] {
            std::fs::write(&file, text).unwrap();
            assert!(bans.load().await.is_err(), "{text}");
        }
        std::fs::remove_file(&file).unwrap();
        assert!(bans.load().await.is_err());
        assert!(banned("192.0.2.1"));

        std::fs::write(&file, r#"{"version": 1, "bans": null}"#).unwrap();
        bans.load().await.unwrap();
        assert!(!banned("192.0.2.1"));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn changes_only_one_ban() {
        let directory = std::env::temp_dir().join(format!("rdns-ban-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("bans.json");
        let sessions = Arc::<Sessions>::default();
        let bans = Bans::new(file.clone(), Duration::MAX, sessions.clone());
        let [first, second]: [IpAddr; 2] = ["192.0.2.1", "2001:db8::1"].map(|a| a.parse().unwrap());
        let close = tokio_util::sync::CancellationToken::new();
        let _session = sessions.track(first, None, "a".into(), close.clone());

        bans.ban(second, "", None).await.unwrap();
        assert!(bans.contains(second) && !close.is_cancelled());
        bans.ban(first, "attack", Some(SignedDuration::from_secs(60)))
            .await
            .unwrap();
        assert!(bans.contains(first) && close.is_cancelled());
        let list = bans.list();
        assert_eq!(list[0].1.reason, "attack");
        assert!(list[0].1.until > list[0].1.since && list[1].1.until.is_none());

        // What others have written stays.
        let text = r#"{"version": 1, "more": 5, "bans": [
            {"ip": "192.0.2.9", "note": "x"}, {"ip": "::ffff:192.0.2.1"}]}"#;
        std::fs::write(&file, text).unwrap();
        bans.unban(first).await.unwrap();
        let text: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(text["more"], 5);
        assert_eq!(text["bans"], json!([{"ip": "192.0.2.9", "note": "x"}]));
        assert!(!bans.contains(first));

        // Nobody may get back in because the file is broken.
        for text in ["", r#"{"version": 2, "bans": []}"#] {
            std::fs::write(&file, text).unwrap();
            assert!(bans.ban(first, "", None).await.is_err());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        }
        assert!(bans.contains("192.0.2.9".parse().unwrap()));
        let too_long = SignedDuration::from_secs(i64::MAX);
        assert!(bans.ban(first, "", Some(too_long)).await.is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
