//! Addresses that are banned with the API of the firewall. It keeps them in a
//! file, from which HAProxy gets them as well.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use jiff::Timestamp;
use rdns_core::Service;
use serde::Deserialize;
use tracing::{info, warn};

use crate::reload::{self, Reload};

const VERSION: u32 = 1;

/// The banned addresses. There are none until this service is started.
pub struct Bans {
    file: PathBuf,
    refresh: Duration,
    /// `None` until the file was read. The value is the end of the ban.
    banned: RwLock<Option<HashMap<IpAddr, Option<Timestamp>>>>,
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
    expires_at: Option<String>,
}

impl Bans {
    pub fn new(file: PathBuf, refresh: Duration) -> Self {
        Self {
            file,
            refresh,
            banned: RwLock::default(),
        }
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        let banned = self.banned.read().unwrap();
        let ban = banned.as_ref().and_then(|b| b.get(&address));
        ban.is_some_and(|end| end.is_none_or(|end| Timestamp::now() < end))
    }
}

#[async_trait]
impl Reload for Bans {
    const WHAT: &str = "bans";

    async fn load(&self) -> anyhow::Result<()> {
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
        }
        Ok(())
    }
}

fn parse(text: &[u8]) -> anyhow::Result<HashMap<IpAddr, Option<Timestamp>>> {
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
        let end = end.unwrap_or_else(|error| {
            warn!(ip = ban.ip, %error, "ban without an end: the time is invalid");
            None
        });
        banned.insert(address.to_canonical(), end);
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
        let bans = Bans::new(file.clone(), Duration::MAX);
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
}
