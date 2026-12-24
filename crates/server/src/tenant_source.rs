//! The list of tenants from the API of the customer database. It takes the
//! place of the tenant-updater of the HAProxy stack, and asks the same API.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use rdns_core::metrics::{Counter, Metrics};
use reqwest::header::{HeaderValue, USER_AGENT};
use reqwest::{Client, Url};
use serde::Deserialize;
use tracing::{info, warn};

use crate::tenants::{entries, is_code};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SIZE: usize = 64 << 20;
/// How soon to try again while there is no list at all.
const RETRY: Duration = Duration::from_secs(5);
/// How a line of the map starts that says until when a tenant is active.
const EXPIRES: &str = "# expires ";

pub struct Options {
    pub url: String,
    pub key: String,
    pub interval: Duration,
    /// How many percent of the tenants can disappear at once.
    pub max_shrink: u8,
    /// For times without one.
    pub time_zone: String,
}

pub struct Source {
    client: Client,
    url: Url,
    key: HeaderValue,
    interval: Duration,
    max_shrink: u8,
    time_zone: TimeZone,
    /// `None` until there is a list.
    tenants: Mutex<Option<BTreeMap<String, Known>>>,
    /// The map as it was written last, and whether that worked.
    written: tokio::sync::Mutex<(String, bool)>,
    /// What was wrong with the last list, to say it only once.
    problems: Mutex<Vec<String>>,
    has_failed: AtomicBool,
    /// When it worked last, as a Unix time.
    updated: Counter,
    failures: Counter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Known {
    is_active: bool,
    until: Option<Timestamp>,
}

#[derive(Deserialize)]
struct Response {
    #[serde(default)]
    success: bool,
    tenants: Option<Vec<Entry>>,
}

#[derive(Deserialize)]
struct Entry {
    code: Option<String>,
    expires_at: Option<String>,
    is_active: Option<i64>,
}

impl Source {
    pub fn new(options: Options, metrics: &Metrics) -> anyhow::Result<Self> {
        // The error would show the URL, which can contain a password.
        let Ok(mut url) = Url::parse(&options.url) else {
            bail!("invalid url");
        };
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "url must start with https:// or http://"
        );
        if url.query().is_none() {
            url.query_pairs_mut()
                .append_pair("action", "get_all_tenants");
        }
        let mut key = HeaderValue::from_str(&options.key)
            .ok()
            .filter(|key| !key.is_empty())
            .context("invalid key")?;
        key.set_sensitive(true);
        ensure!(!options.interval.is_zero(), "interval must not be 0");
        ensure!(options.max_shrink <= 100, "max-shrink is a percentage");
        let client = Client::builder()
            .timeout(TIMEOUT)
            // Another server must not get the key.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            client,
            url,
            key,
            interval: options.interval,
            max_shrink: options.max_shrink,
            time_zone: TimeZone::get(&options.time_zone).context("time-zone")?,
            tenants: Mutex::default(),
            written: tokio::sync::Mutex::new((String::new(), true)),
            problems: Mutex::default(),
            has_failed: AtomicBool::new(false),
            updated: metrics.counter("tenants.source.updated"),
            failures: metrics.counter("tenants.source.failure"),
        })
    }

    /// How long to wait before the next update.
    pub(crate) fn pause(&self) -> Duration {
        match *self.tenants.lock().unwrap() {
            Some(_) => self.interval,
            None => self.interval.min(RETRY),
        }
    }

    /// Gets the list. If that fails, the previous one stays.
    pub(crate) async fn update(&self) {
        let result = self.try_update().await;
        let failed_before = self.has_failed.swap(result.is_err(), Ordering::Relaxed);
        match result {
            Ok(()) if failed_before => info!("the list of tenants is up to date again"),
            Ok(()) => {}
            Err(error) => {
                self.failures.inc();
                // Not every minute. The metrics tell how long it takes.
                if !failed_before {
                    warn!("can't update the list of tenants, keeping the previous one: {error:#}");
                }
            }
        }
    }

    async fn try_update(&self) -> anyhow::Result<()> {
        let entries = self.fetch().await?;
        let (tenants, problems) = read(entries, &self.time_zone);
        let mut current = self.tenants.lock().unwrap();
        let before = current.as_ref().map_or(0, BTreeMap::len);
        self.check_size(before, tenants.len())?;
        *current = Some(tenants);
        drop(current);
        self.updated.set(Timestamp::now().as_second());

        let mut known = self.problems.lock().unwrap();
        if *known != problems {
            if let Some(first) = problems.first() {
                let count = problems.len();
                warn!(
                    count,
                    "problems in the list of tenants, the first is: {first}"
                );
            }
            *known = problems;
        }
        Ok(())
    }

    async fn fetch(&self) -> anyhow::Result<Vec<Entry>> {
        let request = self
            .client
            .get(self.url.clone())
            // The API can be set to only accept this one.
            .header(USER_AGENT, "HAProxy-TenantSync/1.0")
            .header("X-API-Key", self.key.clone());
        let mut response = request.send().await.map_err(reqwest::Error::without_url)?;
        let status = response.status();
        ensure!(
            !status.is_redirection(),
            "the API redirects ({status}), so url has to be the new address"
        );
        ensure!(status.is_success(), "the API answered with {status}");
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            body.extend_from_slice(&chunk);
            ensure!(body.len() <= MAX_SIZE, "the list is too large");
        }
        let response: Response = serde_json::from_slice(&body).context("not a list of tenants")?;
        ensure!(response.success, "the API reports a failure");
        response.tenants.context("no tenants in the answer")
    }

    /// A mistake of the API must not lock out all tenants at once.
    fn check_size(&self, before: usize, after: usize) -> anyhow::Result<()> {
        let lost = before.saturating_sub(after);
        let is_allowed = self.max_shrink == 100
            || before == 0
            || (after > 0 && lost * 100 <= before * usize::from(self.max_shrink));
        ensure!(
            is_allowed,
            "the new list has only {after} tenants instead of {before}. \
             If that is right, set max-shrink to 100 for a moment"
        );
        Ok(())
    }

    /// Starts with what an earlier run has written. Returns whether that has
    /// any tenants.
    pub(crate) fn restore(&self, map: &str) -> bool {
        let mut tenants = BTreeMap::new();
        for (code, value) in entries(map) {
            let known = Known {
                is_active: value == "1",
                until: None,
            };
            tenants.insert(code, known);
        }
        for line in map.lines().filter_map(|line| line.strip_prefix(EXPIRES)) {
            if let Some((code, time)) = line.split_once(' ')
                && let Some(known) = tenants.get_mut(code)
            {
                known.until = time.parse().ok();
            }
        }
        let has_any = !tenants.is_empty();
        if has_any {
            *self.tenants.lock().unwrap() = Some(tenants);
        }
        has_any
    }

    /// The current map, which is also written to the file `path`.
    pub(crate) async fn map(&self, path: &Path) -> anyhow::Result<String> {
        let mut written = self.written.lock().await;
        let text = {
            let tenants = self.tenants.lock().unwrap();
            let tenants = tenants.as_ref().context("there is no list yet")?;
            map(tenants, Timestamp::now())
        };
        if *written != (text.clone(), true) {
            let temporary = path.with_extension("tmp");
            let result = match tokio::fs::write(&temporary, &text).await {
                Ok(()) => tokio::fs::rename(&temporary, path).await,
                error => error,
            };
            // Tenants can still be served, but not after a restart without the
            // API.
            if let Err(error) = &result
                && written.1
            {
                warn!("can't write {}: {error}", path.display());
            }
            *written = (text.clone(), result.is_ok());
        }
        Ok(text)
    }
}

/// In the format of HAProxy, for which the lines with `#` are comments.
fn map(tenants: &BTreeMap<String, Known>, now: Timestamp) -> String {
    let mut text = String::new();
    for (code, known) in tenants {
        let is_active = known.is_active && known.until.is_none_or(|until| now <= until);
        if let Some(until) = known.until.filter(|_| is_active) {
            text += &format!("{EXPIRES}{code} {until}\n");
        }
        text += &format!("{code} {}\n", u8::from(is_active));
    }
    text
}

/// Tenants that aren't active stay in the list, or else their devices would be
/// offline. Also returns what is wrong with the list.
fn read(entries: Vec<Entry>, zone: &TimeZone) -> (BTreeMap<String, Known>, Vec<String>) {
    let mut tenants = BTreeMap::new();
    let mut problems = Vec::new();
    for entry in entries {
        let code = entry.code.unwrap_or_default().trim().to_ascii_lowercase();
        // Others can't be in a server name, and could add lines to the map.
        if !is_code(&code) {
            if !code.is_empty() {
                problems.push(format!("{code:?} can't be used as a code"));
            }
            continue;
        }
        let mut known = Known {
            is_active: entry.is_active == Some(1),
            until: None,
        };
        if known.is_active {
            let time = entry.expires_at.unwrap_or_default();
            known.until = expiry(&time, zone);
            known.is_active = known.until.is_some();
            if !known.is_active {
                problems.push(format!("{code} is not active: expires_at is {time:?}"));
            }
        }
        tenants.insert(code, known);
    }
    (tenants, problems)
}

fn expiry(time: &str, zone: &TimeZone) -> Option<Timestamp> {
    time.parse().ok().or_else(|| {
        let time = DateTime::strptime("%Y-%m-%d %H:%M:%S%.f", time).ok()?;
        zone.to_timestamp(time).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(url: &str, max_shrink: u8) -> anyhow::Result<Source> {
        let options = Options {
            url: url.into(),
            key: "k".into(),
            interval: Duration::from_secs(60),
            max_shrink,
            time_zone: "Asia/Dhaka".into(),
        };
        Source::new(options, &Metrics::default())
    }

    #[test]
    fn reads_the_answer_of_the_api() {
        let entries = r#"[
            {"code": " Acme ", "expires_at": "2026-12-31T00:00:00+06:00", "is_active": 1, "x": 0},
            {"code": "local", "expires_at": "2026-12-31 00:00:00", "is_active": 1},
            {"code": "off", "expires_at": "2099-12-31 00:00:00", "is_active": 0},
            {"code": "never", "expires_at": "0000-00-00 00:00:00", "is_active": 1},
            {"code": "null", "expires_at": null, "is_active": 1},
            {"code": "a 1\nb", "expires_at": "2099-12-31 00:00:00", "is_active": 1},
            {"code": "-a", "is_active": 1},
            {"code": null, "is_active": 1}
        ]"#;
        let zone = TimeZone::get("Asia/Dhaka").unwrap();
        let (tenants, problems) = read(serde_json::from_str(entries).unwrap(), &zone);
        assert_eq!(problems.len(), 4, "{problems:?}");
        let end: Timestamp = "2026-12-30T18:00:00Z".parse().unwrap();
        assert_eq!(
            map(&tenants, end),
            "# expires acme 2026-12-30T18:00:00Z\nacme 1\n\
             # expires local 2026-12-30T18:00:00Z\nlocal 1\nnever 0\nnull 0\noff 0\n"
        );
        let later = end + Duration::from_secs(1);
        let expired = "acme 0\nlocal 0\nnever 0\nnull 0\noff 0\n";
        assert_eq!(map(&tenants, later), expired);
    }

    #[test]
    fn continues_with_the_copy() {
        let copy = "# expires a 2026-12-30T18:00:00Z\na 1\nb 0\nc 1\n";
        let source = source("https://api.example/", 50).unwrap();
        assert!(!source.restore("# nothing\n"));
        assert_eq!(source.pause(), RETRY);
        assert!(source.restore(copy));
        assert_eq!(source.pause(), Duration::from_secs(60));
        let tenants = source.tenants.lock().unwrap().clone().unwrap();
        let end: Timestamp = "2026-12-30T18:00:00Z".parse().unwrap();
        assert_eq!(map(&tenants, end), copy);
        // Also those that expire while the API doesn't work.
        let later = map(&tenants, end + Duration::from_secs(1));
        assert_eq!(later, "a 0\nb 0\nc 1\n");
    }

    #[test]
    fn refuses_lists_that_are_too_short() {
        for (max_shrink, before, after, is_allowed) in [
            (50, 0, 0, true),
            (50, 10, 5, true),
            (50, 10, 4, false),
            (50, 10, 20, true),
            (99, 1, 0, false),
            (0, 10, 9, false),
            (100, 10, 0, true),
        ] {
            let source = source("https://api.example/", max_shrink).unwrap();
            let result = source.check_size(before, after);
            assert_eq!(result.is_ok(), is_allowed, "{max_shrink} {before} {after}");
        }
    }

    #[test]
    fn checks_the_options() {
        let url = |url| source(url, 50).map(|source| source.url.to_string());
        let full = "https://api.example/a.php?action=get_all_tenants";
        assert_eq!(url("https://api.example/a.php").unwrap(), full);
        assert_eq!(url("http://api:80/?all=1").unwrap(), "http://api/?all=1");
        for wrong in ["", "api.example", "ftp://api.example/"] {
            assert!(url(wrong).is_err(), "{wrong}");
        }
        assert!(source("https://api.example/", 101).is_err());
    }
}
