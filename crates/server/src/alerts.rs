//! Tells the owner of the server about trouble, before the customers do. What
//! can go wrong is up to the checks. This decides when it is worth a message.
//!
//! Nothing here may say who uses the server and for what: messages go to
//! Telegram, and the file and the admin API have the same texts.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use jiff::{SignedDuration, Timestamp};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, Service};
use rdns_groups::{List, Lists};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::bd_lists::BdLists;
use crate::certificate::{Certificate, WARNING_DAYS};
use crate::config::{self, from_environment};
use crate::connections::client_network;
use crate::managed_lists::{Kind, ManagedLists, web_address};
use crate::proxy::Failure;
use crate::reload;
use crate::tenants::Tenants;

/// How often to look for problems.
pub const INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const PER_MINUTE: u32 = 2;
/// For how many rounds a problem has to be gone.
const CALM: u32 = 5 * PER_MINUTE;
/// The same for one that comes back again and again.
const MAX_CALM: u32 = 60 * PER_MINUTE;
/// A problem that comes back within this time is the same one.
const COMES_BACK: SignedDuration = SignedDuration::from_hours(2);
const REMINDER: SignedDuration = SignedDuration::from_hours(24);
/// The longest pause after failures to send, in rounds, and the longest that
/// Telegram can ask for.
const MAX_PAUSE: u32 = 10 * PER_MINUTE;
const MAX_ASKED: u32 = 60 * PER_MINUTE;
/// From when on messages say that something wasn't just now.
const LONG: SignedDuration = SignedDuration::from_mins(10);
const MAX_PAST: usize = 100;
/// Telegram takes 4096. What doesn't fit is in the next message.
const MAX_MESSAGE: usize = 3500;
const MAX_TEXT: usize = 500;
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: usize = 64 << 10;
const VERSION: u32 = 1;

/// How long clients count that tried to reach something, and how many.
const WINDOW: Duration = Duration::from_secs(10 * 60);
const MAX_ATTEMPTS: usize = 1000;
/// With less, it could be one broken site with a few names, or one client.
const MIN_NAMES: usize = 5;
const MIN_CLIENTS: usize = 3;
/// How often in a row a server has to fail.
const MIN_FAILURES: u32 = 3;

/// Something that the owner should take care of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Stays the same as long as it is the same problem, such as
    /// `certificate:/certs/fullchain.pem`.
    pub id: String,
    /// A sentence for the owner. It must not say anything about customers.
    pub text: String,
}

/// Looks for one kind of problem.
pub trait Check: Send + Sync {
    /// All that there are at the moment. This is called in every round, so it
    /// must not wait for anything.
    fn problems(&self) -> Vec<Problem>;

    /// In how many rounds in a row a problem has to be there for an alert.
    /// There are two rounds in a minute.
    fn rounds(&self) -> u32 {
        2
    }

    /// Whether nobody knows if this problem is still there, such as without any
    /// traffic after a restart. Its alert isn't over until this changes.
    fn is_unsure(&self, _id: &str) -> bool {
        false
    }
}

/// Runs the checks, and remembers what they have found.
pub struct Alerts {
    /// Which server this is.
    name: String,
    file: Option<PathBuf>,
    telegram: Option<Telegram>,
    interval: Duration,
    checks: Mutex<Vec<Arc<dyn Check>>>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// By their ID, also those that aren't alerts yet.
    current: BTreeMap<String, Current>,
    /// The latest first.
    past: VecDeque<Past>,
    /// Whether the file is older.
    is_changed: bool,
    /// Whether the last write failed.
    is_unwritable: bool,
    delivery: Delivery,
}

struct Current {
    alert: Alert,
    /// The rounds in which it was there, until it is an alert.
    seen: u32,
    is_alert: bool,
    /// For how many rounds it hasn't been there, and since when.
    gone: Option<(u32, Timestamp)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Alert {
    id: String,
    text: String,
    since: Timestamp,
    /// When the last message about it was sent.
    told: Option<Timestamp>,
    /// For how many rounds it has to be gone.
    calm: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct Past {
    #[serde(flatten)]
    alert: Alert,
    until: Timestamp,
    /// Whether there is nothing left to send.
    is_told: bool,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    alerts: Vec<Alert>,
    past: Vec<Past>,
}

/// How sending has worked until now.
#[derive(Default)]
struct Delivery {
    last: Option<bool>,
    /// How many attempts in a row have failed.
    failures: u32,
    /// For how many more rounds not to try it.
    pause: u32,
}

/// A message, and the alerts that are in it.
struct Draft {
    text: String,
    /// With their beginning, since the same one can be in the past, too.
    alerts: Vec<(String, Timestamp)>,
}

impl Alerts {
    /// The checks come later, with [`Self::watch`].
    pub fn new(options: config::Alerts, interval: Duration) -> anyhow::Result<Self> {
        let name = options.name.unwrap_or_else(|| "routedns-rs".into());
        ensure!(!name.trim().is_empty(), "name is empty");
        let telegram = options.telegram.map(|telegram| {
            let variable = |name: &str| std::env::var(name).ok();
            Telegram::new(telegram, variable).context("telegram")
        });
        Ok(Self {
            name: shorten(&name, 100),
            file: options.file,
            telegram: telegram.transpose()?.flatten(),
            interval,
            checks: Mutex::default(),
            state: Mutex::default(),
        })
    }

    /// Also asks this one from now on.
    pub fn watch(&self, check: Arc<dyn Check>) {
        self.checks.lock().unwrap().push(check);
    }

    /// For the admin API.
    pub(crate) fn overview(&self) -> Value {
        let state = self.state.lock().unwrap();
        let mut current: Vec<_> = state.alerts().collect();
        current.sort_by_key(|alert| std::cmp::Reverse(alert.since));
        let current = current.into_iter().map(
            |Alert {
                 id, text, since, ..
             }| json!({ "id": id, "text": text, "since": since }),
        );
        let past = state.past.iter().map(|past| {
            let Alert {
                id, text, since, ..
            } = &past.alert;
            json!({ "id": id, "text": text, "since": since, "until": past.until })
        });
        let telegram = match (&self.telegram, state.delivery.last) {
            (None, _) => "off",
            (_, None) => "unused",
            (_, Some(true)) => "ok",
            (_, Some(false)) => "failing",
        };
        json!({
            "alerts": current.collect::<Vec<_>>(),
            "past": past.collect::<Vec<_>>(),
            "telegram": telegram,
        })
    }

    /// Sends a message now, or returns why that doesn't work. `None` if there
    /// is nowhere to send it to.
    pub(crate) async fn test(&self) -> Option<Result<(), String>> {
        let telegram = self.telegram.as_ref()?;
        let text = format!("{}: this is a test. Alerts look like this.", self.name);
        let result = telegram.send(&text).await;
        self.state.lock().unwrap().delivery.note(&result);
        Some(result.map_err(|refusal| refusal.reason))
    }

    /// Looks for problems.
    fn round(&self, now: Timestamp) {
        let checks = self.checks.lock().unwrap().clone();
        let mut found = BTreeMap::new();
        for check in &checks {
            for Problem { id, text } in check.problems() {
                found.entry(id).or_insert((text, check.rounds()));
            }
        }
        let state = &mut *self.state.lock().unwrap();
        let mut before = std::mem::take(&mut state.current);
        for (id, (text, rounds)) in found {
            let current = before.remove(&id);
            let mut current = current.unwrap_or_else(|| state.begin(&id, now));
            let text = shorten(&text, MAX_TEXT);
            state.is_changed |= current.is_alert && current.alert.text != text;
            current.alert.text = text;
            current.seen = current.seen.saturating_add(1);
            current.gone = None;
            if !current.is_alert && current.seen >= rounds {
                warn!(id, "alert: {}", current.alert.text);
                current.is_alert = true;
                state.is_changed = true;
            }
            state.current.insert(id, current);
        }
        for (id, mut current) in before {
            if !current.is_alert {
                continue;
            }
            if !checks.iter().any(|check| check.is_unsure(&id)) {
                let (rounds, _) = current.gone.get_or_insert((0, now));
                *rounds += 1;
            }
            match current.gone {
                Some((rounds, until)) if rounds >= current.alert.calm => {
                    info!(id, "alert is over: {}", current.alert.text);
                    state.end(current.alert, until, self.telegram.is_none());
                }
                _ => {
                    state.current.insert(id, current);
                }
            }
        }
    }

    /// Sends what there is to say, unless it failed a short time ago.
    async fn deliver(&self, now: Timestamp) {
        let Some(telegram) = &self.telegram else {
            return;
        };
        let draft = {
            let state = &mut *self.state.lock().unwrap();
            if state.delivery.pause > 0 {
                state.delivery.pause -= 1;
                return;
            }
            state.draft(&self.name, now)
        };
        let Some(draft) = draft else { return };
        let result = telegram.send(&draft.text).await;
        let mut state = self.state.lock().unwrap();
        state.delivery.note(&result);
        if result.is_ok() {
            state.told(&draft.alerts, now);
        }
    }

    async fn save(&self) {
        let Some(path) = &self.file else { return };
        let text = {
            let mut state = self.state.lock().unwrap();
            if !std::mem::take(&mut state.is_changed) {
                return;
            }
            let file = json!({
                "version": VERSION,
                "alerts": state.alerts().collect::<Vec<_>>(),
                "past": state.past,
            });
            format!("{file:#}\n")
        };
        let result = reload::replace(path, &text).await;
        let mut state = self.state.lock().unwrap();
        state.is_changed |= result.is_err();
        let failed_before = std::mem::replace(&mut state.is_unwritable, result.is_err());
        if let Err(error) = result
            && !failed_before
        {
            let path = path.display();
            warn!("can't write {path}, so a restart forgets the alerts: {error}");
        }
    }

    /// Goes on with the alerts of an earlier run.
    async fn restore(&self) -> anyhow::Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let text = match tokio::fs::read(path).await {
            // It is only created with the first alert.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        let file: File = serde_json::from_slice(&text)?;
        let version = file.version;
        ensure!(version == VERSION, "unsupported version {version}");
        let mut state = self.state.lock().unwrap();
        state.past = file.past.into();
        let current = file.alerts.into_iter().map(|alert| {
            let current = Current {
                seen: 0,
                is_alert: true,
                gone: None,
                alert,
            };
            (current.alert.id.clone(), current)
        });
        state.current = current.collect();
        Ok(())
    }
}

#[async_trait]
impl Service for Alerts {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        if let Err(error) = self.restore().await {
            let file = self.file.as_deref().unwrap_or("".as_ref()).display();
            warn!("starting without the alerts of before: reading {file}: {error:#}");
        }
        let interval = self.interval;
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(this) = this.upgrade() else { return };
                let now = Timestamp::now();
                this.round(now);
                this.deliver(now).await;
                this.save().await;
            }
        });
        Ok(())
    }
}

impl State {
    fn alerts(&self) -> impl Iterator<Item = &Alert> {
        let alerts = self.current.values().filter(|current| current.is_alert);
        alerts.map(|current| &current.alert)
    }

    fn begin(&self, id: &str, now: Timestamp) -> Current {
        let last = self.past.iter().find(|past| past.alert.id == id);
        // Or else each time would be worth two messages.
        let came_back = last.filter(|past| now.duration_since(past.until) < COMES_BACK);
        Current {
            alert: Alert {
                id: id.to_owned(),
                text: String::new(),
                since: now,
                told: None,
                calm: came_back.map_or(CALM, |past| (past.alert.calm * 2).min(MAX_CALM)),
            },
            seen: 0,
            is_alert: false,
            gone: None,
        }
    }

    fn end(&mut self, alert: Alert, until: Timestamp, is_told: bool) {
        self.past.push_front(Past {
            alert,
            until,
            is_told,
        });
        self.past.truncate(MAX_PAST);
        self.is_changed = true;
    }

    /// What the owner doesn't know yet, or has to be reminded of.
    fn draft(&self, name: &str, now: Timestamp) -> Option<Draft> {
        let ago = |time| now.duration_since(time);
        let is_old = |told| ago(told) >= REMINDER;
        let mut sections = [
            ("trouble", Vec::new()),
            ("still going on", Vec::new()),
            ("over", Vec::new()),
        ];
        let [(_, new), (_, old), (_, over)] = &mut sections;
        for alert in self.alerts() {
            let time = format!(" (for {})", span(ago(alert.since)));
            match alert.told {
                None if ago(alert.since) < LONG => new.push((alert, String::new())),
                None => new.push((alert, time)),
                Some(told) if is_old(told) => old.push((alert, time)),
                Some(_) => {}
            }
        }
        for Past { alert, until, .. } in self.past.iter().rev().filter(|past| !past.is_told) {
            let mut time = format!("it took {}", span(until.duration_since(alert.since)));
            if ago(*until) >= LONG {
                time += &format!(", until {} ago", span(ago(*until)));
            }
            over.push((alert, format!(" ({time})")));
        }
        let mut draft = Draft {
            text: String::new(),
            alerts: Vec::new(),
        };
        for (title, alerts) in sections {
            for (index, (alert, time)) in alerts.into_iter().enumerate() {
                let mut part = format!("- {}{time}\n", alert.text);
                if index == 0 {
                    let gap = if draft.text.is_empty() { "" } else { "\n" };
                    part = format!("{gap}{name}: {title}\n{part}");
                }
                let length = |text: &str| text.encode_utf16().count();
                if length(&draft.text) + length(&part) > MAX_MESSAGE {
                    return Some(draft);
                }
                draft.text += &part;
                draft.alerts.push((alert.id.clone(), alert.since));
            }
        }
        (!draft.alerts.is_empty()).then_some(draft)
    }

    fn told(&mut self, alerts: &[(String, Timestamp)], now: Timestamp) {
        self.is_changed = true;
        for (id, since) in alerts {
            let is_it = |alert: &Alert| alert.id == *id && alert.since == *since;
            if let Some(current) = self.current.get_mut(id)
                && is_it(&current.alert)
            {
                current.alert.told = Some(now);
            }
            for past in self.past.iter_mut().filter(|past| is_it(&past.alert)) {
                past.is_told = true;
            }
        }
    }
}

impl Delivery {
    fn note(&mut self, result: &Result<(), Refusal>) {
        let failed_before = self.last == Some(false);
        self.last = Some(result.is_ok());
        match result {
            Ok(()) => {
                if failed_before {
                    info!("alerts can be sent again");
                }
                (self.failures, self.pause) = (0, 0);
            }
            Err(Refusal {
                reason,
                retry_after,
            }) => {
                if !failed_before {
                    warn!("can't send alerts, trying it again later: {reason}");
                }
                let doubled = 1_u32.checked_shl(self.failures).unwrap_or(MAX_PAUSE);
                let asked = retry_after.div_ceil(INTERVAL.as_secs());
                let asked = u32::try_from(asked).unwrap_or(MAX_ASKED);
                self.pause = doubled.min(MAX_PAUSE).max(asked.min(MAX_ASKED));
                self.failures += 1;
            }
        }
    }
}

/// A bot of Telegram, and whom it writes to.
struct Telegram {
    client: Client,
    /// Contains the token, so it must not be shown.
    url: Url,
    token: String,
    chat: String,
}

/// Why a message wasn't sent, without the token.
#[derive(Debug)]
struct Refusal {
    reason: String,
    /// How many seconds to wait, if Telegram says it.
    retry_after: u64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Response {
    ok: bool,
    description: String,
    parameters: Parameters,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Parameters {
    retry_after: u64,
}

impl Telegram {
    /// `None` without a token and a chat, so that they can be left empty.
    fn new(
        options: config::Telegram,
        variable: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let url = web_address(&options.url).context("url")?;
        let token = maybe_empty(options.token, &variable).context("token")?;
        let chat = maybe_empty(options.chat, &variable).context("chat")?;
        match (token.is_empty(), chat.is_empty()) {
            (true, true) => return Ok(None),
            (true, false) => bail!("there is a chat, but the token is empty"),
            (false, true) => bail!("there is a token, but the chat is empty"),
            (false, false) => {}
        }
        // The errors don't repeat it.
        let is_valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-');
        ensure!(
            token.contains(':') && token.chars().all(is_valid),
            "invalid token: it looks like 123456:ABC-DEF"
        );
        let is_number = chat.parse::<i64>().is_ok();
        ensure!(
            is_number || chat.strip_prefix('@').is_some_and(|name| !name.is_empty()),
            "invalid chat: it is a number such as 123456789 or -1001234567890, or a @channel"
        );
        let mut url = Url::parse(&url)?;
        ensure!(url.query().is_none(), "url can't have a query");
        let bot = format!("bot{token}");
        url.path_segments_mut()
            .ok()
            .context("invalid url")?
            .pop_if_empty()
            .extend([bot.as_str(), "sendMessage"]);
        let client = Client::builder()
            .timeout(SEND_TIMEOUT)
            // Another server must not get the token.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Some(Self {
            client,
            url,
            token,
            chat,
        }))
    }

    async fn send(&self, text: &str) -> Result<(), Refusal> {
        let (reason, retry_after) = match self.ask(text).await {
            Ok(Response { ok: true, .. }) => return Ok(()),
            Ok(answer) => {
                let reason = format!("Telegram refuses it: {}", answer.description);
                (reason, answer.parameters.retry_after)
            }
            Err(error) => (format!("{error:#}"), 0),
        };
        let reason = reason.replace(&self.token, "...");
        Err(Refusal {
            reason: shorten(&reason, MAX_TEXT),
            retry_after,
        })
    }

    async fn ask(&self, text: &str) -> anyhow::Result<Response> {
        let body = json!({
            "chat_id": self.chat,
            "text": text,
            "link_preview_options": { "is_disabled": true },
        });
        let request = self.client.post(self.url.clone());
        let request = request.header(CONTENT_TYPE, "application/json");
        // The URL has the token.
        let clean = reqwest::Error::without_url;
        let mut response = request.body(body.to_string()).send().await.map_err(clean)?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(clean)? {
            body.extend_from_slice(&chunk);
            ensure!(body.len() <= MAX_ANSWER, "the answer is too large");
        }
        // Errors have a description, too.
        let answer = serde_json::from_slice(&body).ok();
        answer.with_context(|| format!("this isn't an answer of Telegram, with status {status}"))
    }
}

/// Like `from_environment`, but the variable can be empty. One that isn't there
/// is still an error, since it is most likely a typo.
fn maybe_empty(text: String, variable: impl Fn(&str) -> Option<String>) -> anyhow::Result<String> {
    let is_empty = Cell::new(false);
    let value = from_environment(text, |name| {
        let value = variable(name);
        is_empty.set(value.as_deref() == Some(""));
        value
    });
    if is_empty.get() {
        Ok(String::new())
    } else {
        value
    }
}

/// In one line.
fn shorten(text: &str, max: usize) -> String {
    let text = text.trim().chars();
    let text = text.map(|c| if c.is_control() { ' ' } else { c });
    text.take(max).collect()
}

/// Such as `12 minutes`.
fn span(duration: SignedDuration) -> String {
    let minutes = duration.as_mins().max(1);
    let (number, unit) = match minutes {
        ..120 => (minutes, "minute"),
        120..2880 => (minutes / 60, "hour"),
        2880.. => (minutes / (24 * 60), "day"),
    };
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {unit}{plural}")
}

// --- Checks ---

impl Check for Certificate {
    fn problems(&self) -> Vec<Problem> {
        let file = self.chain.display();
        let mut problems = Vec::new();
        let end = self.end().map(|end| end.duration_since(Timestamp::now()));
        if let Some(left) = end.filter(|left| left.as_hours() < WARNING_DAYS * 24) {
            let text = if left.is_negative() {
                format!("The certificate {file} has expired, so clients can't connect.")
            } else {
                format!("The certificate {file} expires in {}.", span(left))
            };
            let id = format!("certificate:{file}");
            problems.push(Problem { id, text });
        }
        if let Some(reason) = self.failure() {
            let id = format!("certificate-files:{file}");
            let text = format!(
                "The new files of the certificate {file} can't be used, so the previous one \
                 stays. This failed: {reason}. The log says why."
            );
            problems.push(Problem { id, text });
        }
        problems
    }
}

impl Check for Tenants {
    fn problems(&self) -> Vec<Problem> {
        let text = "The list of customers can't be updated, so new and renewed subscriptions \
                    don't count yet. The log says why.";
        let problem = Problem {
            id: "tenants".into(),
            text: text.into(),
        };
        // The error could have a part of the list in it.
        self.is_outdated().then_some(problem).into_iter().collect()
    }

    fn rounds(&self) -> u32 {
        10 * PER_MINUTE
    }
}

/// Lists change seldom, and most servers with them have a pause at times.
const LIST_ROUNDS: u32 = 60 * PER_MINUTE;

/// `what` is something like `blocklist "ads"`.
fn list_problem(id: String, what: &str, was_loaded: bool, error: &str) -> Problem {
    let result = if was_loaded {
        "it may be out of date"
    } else {
        "it is missing"
    };
    let text = format!("The {what} can't be loaded, so {result}: {error}");
    Problem { id, text }
}

/// The error without the address of the list, which can have a password.
fn without_source(error: &str, source: &str) -> String {
    error.replace(&format!("downloading {source}: "), "")
}

/// Lists without a name are called like their address.
fn list_name(name: &str) -> String {
    match Url::parse(name) {
        Ok(url) if url.has_host() => {
            let host = url.host_str().unwrap_or_default();
            format!("{host}{}", url.path())
        }
        _ => name.to_owned(),
    }
}

impl Check for ManagedLists {
    fn problems(&self) -> Vec<Problem> {
        let lists = match self.list() {
            Ok(lists) => lists,
            Err(error) => {
                let (id, text) = ("lists".into(), format!("There are no blocklists: {error}"));
                return vec![Problem { id, text }];
            }
        };
        let failed = lists.into_iter().filter(|list| list.enabled);
        let failed = failed.filter_map(|list| {
            let error = list.error?;
            let kind = match list.kind {
                Kind::Block => "blocklist",
                Kind::Allow => "allowlist",
            };
            Some(list_problem(
                format!("list:{}", list.id?),
                &format!("{kind} \"{}\"", list_name(&list.name)),
                list.rules.is_some(),
                &without_source(&error, &list.source?),
            ))
        });
        failed.collect()
    }

    fn rounds(&self) -> u32 {
        LIST_ROUNDS
    }
}

impl Check for BdLists {
    fn problems(&self) -> Vec<Problem> {
        let lists = match self.list() {
            Ok(lists) => lists,
            Err(error) => {
                let id = "bd-lists".into();
                let text = format!("Changes to the Bangladeshi names are missing: {error}");
                return vec![Problem { id, text }];
            }
        };
        let failed = lists.into_iter().filter(|list| list.enabled);
        let failed = failed.filter_map(|list| {
            Some(list_problem(
                format!("bd-list:{}", list.id),
                &format!("list of Bangladeshi names \"{}\"", list_name(&list.name)),
                list.names.is_some(),
                &without_source(&list.error?, &list.source),
            ))
        });
        failed.collect()
    }

    fn rounds(&self) -> u32 {
        LIST_ROUNDS
    }
}

/// Those of the configuration.
impl<T: List> Check for Lists<T> {
    fn problems(&self) -> Vec<Problem> {
        let failed = self.failures().into_iter().map(|failure| {
            list_problem(
                format!("list:{}:{}", self.group(), failure.name),
                &format!("list \"{}\" of {:?}", list_name(failure.name), self.group()),
                failure.was_loaded,
                &failure.error,
            )
        });
        failed.collect()
    }

    fn rounds(&self) -> u32 {
        LIST_ROUNDS
    }
}

/// Whether clients can reach what they ask for. It isn't enough that something
/// fails often, since clients repeat what fails, and sites can be broken. So
/// each name counts once, and there have to be several, from several clients.
#[derive(Default)]
struct Reach {
    seed: RandomState,
    recent: Mutex<VecDeque<Attempt>>,
}

struct Attempt {
    at: Instant,
    /// Only to tell them apart.
    client: u64,
    name: u64,
    is_ok: bool,
}

impl Reach {
    fn note(&self, client: impl Hash, name: impl Hash, is_ok: bool) {
        let attempt = Attempt {
            at: Instant::now(),
            client: self.seed.hash_one(client),
            name: self.seed.hash_one(name),
            is_ok,
        };
        let mut recent = self.recent.lock().unwrap();
        if recent.len() >= MAX_ATTEMPTS {
            recent.pop_front();
        }
        recent.push_back(attempt);
    }

    /// Whether most names couldn't be reached, and whether any could.
    fn summary(&self) -> (bool, bool) {
        let recent = self.recent.lock().unwrap();
        let mut names = HashMap::new();
        let mut clients = HashSet::new();
        let mut any = false;
        for attempt in recent.iter().filter(|a| a.at.elapsed() < WINDOW) {
            // The last time counts.
            names.insert(attempt.name, attempt.is_ok);
            any |= attempt.is_ok;
            if !attempt.is_ok {
                clients.insert(attempt.client);
            }
        }
        let failed = names.values().filter(|is_ok| !**is_ok).count();
        let is_failing =
            clients.len() >= MIN_CLIENTS && failed >= MIN_NAMES && failed * 2 > names.len();
        (is_failing, any)
    }
}

/// Longer than it takes to restart something.
pub(crate) const REACH_ROUNDS: u32 = 2 * PER_MINUTE;

/// Whether a route of the SNI proxy works.
pub struct RouteCheck {
    id: String,
    /// Such as `route "through-socks" of "https"`.
    what: String,
    reach: Reach,
    servers: Mutex<BTreeMap<String, Trouble>>,
}

/// The failures in a row of a server.
#[derive(Default)]
struct Trouble {
    count: u32,
    what: &'static str,
}

impl RouteCheck {
    pub fn new(listener: &str, route: &str) -> Self {
        Self {
            id: format!("route:{listener}:{route}"),
            what: format!("route {route:?} of {listener:?}"),
            reach: Reach::default(),
            servers: Mutex::default(),
        }
    }

    /// The server that a problem of this route is about.
    pub(crate) fn server_of<'a>(&self, id: &'a str) -> Option<&'a str> {
        id.strip_prefix(&self.id)?.strip_prefix(':')
    }

    /// Notes whether a client could reach a site.
    pub(crate) fn note(&self, client: IpAddr, site: Option<&str>, is_ok: bool) {
        let client = client_network(client.to_canonical());
        self.reach.note(client, site, is_ok);
    }

    /// Notes what a server of the route did, if that doesn't depend on the site.
    pub(crate) fn note_server(&self, server: &str, result: Result<(), &Failure>) {
        let what = match result {
            // It works, but not for this name.
            Ok(()) | Err(Failure::Refused(_) | Failure::Socks(_)) => None,
            Err(Failure::Unreachable(_)) => Some("can't be reached"),
            Err(Failure::Login) => Some("refuses the login"),
            // It may have waited for the site.
            Err(_) => return,
        };
        let mut servers = self.servers.lock().unwrap();
        let trouble = servers.entry(server.to_owned()).or_default();
        *trouble = Trouble {
            count: if what.is_some() { trouble.count + 1 } else { 0 },
            what: what.unwrap_or_default(),
        };
    }
}

impl Check for RouteCheck {
    fn problems(&self) -> Vec<Problem> {
        let Self { id, what, .. } = self;
        let servers = self.servers.lock().unwrap();
        let failing = servers.iter().filter(|(_, t)| t.count >= MIN_FAILURES);
        let failing = failing.map(|(server, trouble)| Problem {
            id: format!("{id}:{server}"),
            text: format!("The server {server} of the {what} {}.", trouble.what),
        });
        let mut problems: Vec<_> = failing.collect();
        if self.reach.summary().0 {
            let text = format!("Most sites can't be reached through the {what}.");
            problems.push(Problem {
                id: id.clone(),
                text,
            });
        }
        problems
    }

    fn rounds(&self) -> u32 {
        REACH_ROUNDS
    }

    fn is_unsure(&self, id: &str) -> bool {
        let Some(rest) = id.strip_prefix(&self.id) else {
            return false;
        };
        match rest.strip_prefix(':') {
            Some(server) => {
                let servers = self.servers.lock().unwrap();
                servers.get(server).is_none_or(|trouble| trouble.count > 0)
            }
            None => rest.is_empty() && !self.reach.summary().1,
        }
    }
}

/// An upstream server, or a group of them, and whether it answers.
pub struct WatchedResolver {
    next: Arc<dyn Resolver>,
    reach: Reach,
}

impl WatchedResolver {
    pub fn new(next: Arc<dyn Resolver>) -> Self {
        Self {
            next,
            reach: Reach::default(),
        }
    }

    fn problem_id(&self) -> String {
        format!("dns:{}", self.next.id())
    }
}

#[async_trait]
impl Resolver for WatchedResolver {
    fn id(&self) -> &str {
        self.next.id()
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let result = self.next.resolve(query, client).await;
        let code = result.as_ref().map(|answer| {
            let message = answer.message();
            message.map(|message| message.metadata.response_code)
        });
        let is_ok = match code {
            Ok(Some(code)) => !matches!(code, ResponseCode::ServFail | ResponseCode::Refused),
            // It was dropped on purpose.
            Ok(None) => return result,
            Err(_) => false,
        };
        let who = (
            client_network(client.source_ip.to_canonical()),
            &client.tenant,
        );
        let name = query.queries.first().map(|query| query.name());
        self.reach.note(who, name, is_ok);
        result
    }
}

impl Check for WatchedResolver {
    fn problems(&self) -> Vec<Problem> {
        if !self.reach.summary().0 {
            return Vec::new();
        }
        let text = format!(
            "Most questions to the DNS servers of {:?} fail.",
            self.next.id()
        );
        let id = self.problem_id();
        vec![Problem { id, text }]
    }

    fn rounds(&self) -> u32 {
        REACH_ROUNDS
    }

    fn is_unsure(&self, id: &str) -> bool {
        id == self.problem_id() && !self.reach.summary().1
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};
    use rcgen::{CertificateParams, KeyPair};
    use rdns_core::metrics::Metrics;

    use super::*;
    use crate::config::Config;
    use crate::pipeline::build;
    use crate::tenant_source::{self, Source};

    const TOKEN: &str = "123:secret";

    /// What is wrong, by its ID, and what nobody knows.
    #[derive(Default)]
    struct Fake {
        problems: Mutex<Vec<(String, String)>>,
        unsure: Mutex<bool>,
    }

    impl Fake {
        fn set(&self, ids: &[&str]) {
            let problems = ids
                .iter()
                .map(|id| (id.to_string(), format!("{id} broke.")));
            *self.problems.lock().unwrap() = problems.collect();
        }
    }

    impl Check for Fake {
        fn problems(&self) -> Vec<Problem> {
            let problems = self.problems.lock().unwrap().clone().into_iter();
            problems.map(|(id, text)| Problem { id, text }).collect()
        }

        fn is_unsure(&self, _: &str) -> bool {
            *self.unsure.lock().unwrap()
        }
    }

    fn telegram() -> config::Telegram {
        config::Telegram {
            token: TOKEN.into(),
            chat: "-1001".into(),
            url: "https://telegram.invalid".into(),
        }
    }

    struct Setup {
        alerts: Alerts,
        fake: Arc<Fake>,
        now: Timestamp,
    }

    impl Setup {
        fn new(file: Option<PathBuf>) -> Self {
            let options = config::Alerts {
                name: Some("Proxy".into()),
                file,
                telegram: Some(telegram()),
            };
            let alerts = Alerts::new(options, INTERVAL).unwrap();
            let fake = Arc::new(Fake::default());
            alerts.watch(fake.clone());
            Self {
                alerts,
                fake,
                now: "2026-12-25T00:00:00Z".parse().unwrap(),
            }
        }

        /// The messages of that many rounds, as if they could be sent.
        fn rounds(&mut self, count: u32) -> Vec<String> {
            let mut sent = Vec::new();
            for _ in 0..count {
                self.now += INTERVAL;
                self.alerts.round(self.now);
                let mut state = self.alerts.state.lock().unwrap();
                if let Some(draft) = state.draft("Proxy", self.now) {
                    state.told(&draft.alerts, self.now);
                    sent.push(draft.text);
                }
            }
            sent
        }

        fn hours(&mut self, hours: u32) -> Vec<String> {
            self.rounds(hours * 60 * PER_MINUTE)
        }
    }

    #[test]
    fn says_when_it_starts_goes_on_and_ends() {
        let mut s = Setup::new(None);
        s.fake.set(&["a", "b"]);
        assert!(s.rounds(1).is_empty());
        assert_eq!(s.rounds(1), ["Proxy: trouble\n- a broke.\n- b broke.\n"]);
        assert!(s.hours(23).is_empty());
        let reminder = "Proxy: still going on\n- a broke. (for 24 hours)\n\
                        - b broke. (for 24 hours)\n";
        assert_eq!(s.hours(2), [reminder]);

        s.fake.set(&["b", "c"]);
        assert_eq!(s.rounds(2), ["Proxy: trouble\n- c broke.\n"]);
        assert!(s.rounds(CALM - 3).is_empty());
        assert_eq!(
            s.rounds(1),
            ["Proxy: over\n- a broke. (it took 25 hours)\n"]
        );
        assert!(s.hours(20).is_empty());
        let overview = s.alerts.overview();
        assert_eq!(overview["alerts"].as_array().unwrap().len(), 2);
        assert_eq!(overview["alerts"][0]["id"], "c");
        assert_eq!(overview["past"][0]["id"], "a");
        assert_eq!(overview["past"][0]["until"], "2026-12-26T01:01:30Z");
    }

    #[test]
    fn doesnt_repeat_what_comes_and_goes() {
        let mut s = Setup::new(None);
        for _ in 0..100 {
            s.fake.set(&["a"]);
            assert!(s.rounds(1).is_empty());
            s.fake.set(&[]);
            assert!(s.rounds(1).is_empty());
        }
        s.fake.set(&["a"]);
        assert_eq!(s.rounds(2).len(), 1);
        for _ in 0..100 {
            s.fake.set(&[]);
            assert!(s.rounds(CALM - 1).is_empty());
            s.fake.set(&["a"]);
            assert!(s.rounds(1).is_empty());
        }
        // Long enough to be over each time, for a day.
        let mut sent = 0;
        for _ in 0..48 {
            s.fake.set(&[]);
            sent += s.rounds(15 * PER_MINUTE).len();
            s.fake.set(&["a"]);
            sent += s.rounds(15 * PER_MINUTE).len();
        }
        assert!((3..=6).contains(&sent), "{sent}");
    }

    /// As after Telegram couldn't be reached.
    #[test]
    fn says_when_it_was() {
        let mut s = Setup::new(None);
        for id in ["a", "b"] {
            s.fake.set(&[id]);
            for _ in 0..40 * PER_MINUTE {
                s.now += INTERVAL;
                s.alerts.round(s.now);
            }
        }
        let expected = "Proxy: trouble\n- b broke. (for 40 minutes)\n\n\
                        Proxy: over\n- a broke. (it took 40 minutes, until 40 minutes ago)\n";
        assert_eq!(s.rounds(1), [expected]);
        assert!(s.rounds(1).is_empty());
    }

    #[test]
    fn isnt_over_as_long_as_nobody_knows() {
        let mut s = Setup::new(None);
        s.fake.set(&["a"]);
        assert_eq!(s.rounds(2).len(), 1);
        s.fake.set(&[]);
        *s.fake.unsure.lock().unwrap() = true;
        assert!(s.hours(1).is_empty());
        *s.fake.unsure.lock().unwrap() = false;
        assert!(s.rounds(CALM)[0].contains("over"));
    }

    #[test]
    fn splits_long_messages() {
        let mut s = Setup::new(None);
        let ids: Vec<_> = (100..130)
            .map(|n| format!("{n}{}", "😀".repeat(1000)))
            .collect();
        s.fake
            .set(&ids.iter().map(String::as_str).collect::<Vec<_>>());
        let sent = s.rounds(40);
        assert!(sent.iter().all(|text| text.encode_utf16().count() <= 4096));
        for number in 100..130 {
            let part = format!("- {number}");
            assert_eq!(sent.iter().filter(|text| text.contains(&part)).count(), 1);
        }
    }

    #[tokio::test]
    async fn goes_on_after_a_restart() {
        let file = format!("rdns-alerts-{}.json", std::process::id());
        let file = std::env::temp_dir().join(file);
        let mut s = Setup::new(Some(file.clone()));
        s.fake.set(&["a", "b", "c"]);
        assert_eq!(s.rounds(2).len(), 1);
        s.fake.set(&["b", "c"]);
        assert_eq!(s.rounds(CALM).len(), 1);
        s.alerts.save().await;
        let before = s.alerts.overview();

        let mut other = Setup::new(Some(file.clone()));
        other.now = s.now;
        other.alerts.restore().await.unwrap();
        assert_eq!(other.alerts.overview(), before);
        // "c" ended while nobody looked.
        other.fake.set(&["b"]);
        let sent = other.rounds(CALM);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("over") && sent[0].contains("c broke."));

        std::fs::write(&file, "{").unwrap();
        assert!(other.alerts.restore().await.is_err());
        std::fs::remove_file(file).unwrap();
        // Nothing to go on with
        other.alerts.restore().await.unwrap();
    }

    #[test]
    fn waits_longer_after_each_failure() {
        let mut delivery = Delivery::default();
        let refusal = |retry_after| {
            Err(Refusal {
                reason: "no".into(),
                retry_after,
            })
        };
        let mut pauses = Vec::new();
        for retry_after in [0, 0, 0, 45, 300, 0, 100_000] {
            delivery.note(&refusal(retry_after));
            pauses.push(delivery.pause);
        }
        assert_eq!(pauses, [1, 2, 4, 8, 16, MAX_PAUSE, MAX_ASKED]);
        for _ in 0..100 {
            delivery.note(&refusal(0));
        }
        assert_eq!(delivery.pause, MAX_PAUSE);
        delivery.note(&Ok(()));
        assert_eq!((delivery.pause, delivery.last), (0, Some(true)));
    }

    #[test]
    fn checks_the_options_of_telegram() {
        let new = |token: &str, chat: &str, url: &str| {
            let options = config::Telegram {
                token: token.into(),
                chat: chat.into(),
                url: url.into(),
            };
            let result = Telegram::new(options, |name| match name {
                "TOKEN" => Some(TOKEN.into()),
                "EMPTY" => Some(String::new()),
                _ => None,
            });
            let result = result.map(|telegram| telegram.map(|telegram| telegram.url.to_string()));
            result.map_err(|error| format!("{error:#}"))
        };
        let url = "https://api.telegram.org";
        let full = "https://api.telegram.org/bot123:secret/sendMessage".to_owned();
        assert_eq!(new("${TOKEN}", "@channel", url), Ok(Some(full.clone())));
        assert_eq!(new(TOKEN, "-1001", &format!("{url}/")), Ok(Some(full)));
        assert_eq!(new("${EMPTY}", "${EMPTY}", url), Ok(None));
        let local = new(TOKEN, "1", "http://127.0.0.1:8081/x").unwrap();
        assert_eq!(
            local.unwrap(),
            "http://127.0.0.1:8081/x/bot123:secret/sendMessage"
        );
        for (token, chat, url, expected) in [
            ("${EMPTY}", "1", url, "the token is empty"),
            ("${TOKEN}", "${EMPTY}", url, "the chat is empty"),
            ("${UNSET}", "1", url, "UNSET is not set"),
            ("123:secret/", "1", url, "invalid token"),
            ("secret", "1", url, "invalid token"),
            (TOKEN, "me", url, "invalid chat"),
            (TOKEN, "1", "http://telegram.example", "https://"),
            (TOKEN, "1", "https://telegram.example/?a=1", "query"),
        ] {
            let error = new(token, chat, url).unwrap_err();
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
            assert!(!error.contains("secret"), "{error}");
        }
    }

    fn address(number: usize) -> IpAddr {
        IpAddr::from([192, 0, 2, number as u8])
    }

    #[test]
    fn one_site_or_client_is_not_enough() {
        let is_failing = |clients: usize, names: usize, working: usize| {
            let reach = Reach::default();
            for number in 0..100 {
                reach.note(address(number % clients), number % names, false);
            }
            for name in 0..working {
                reach.note(address(1), 1000 + name, true);
            }
            reach.summary().0
        };
        assert!(is_failing(3, 5, 0));
        assert!(is_failing(3, 5, 4));
        assert!(!is_failing(3, 5, 5));
        assert!(!is_failing(2, 50, 0));
        assert!(!is_failing(50, 4, 0));
    }

    #[test]
    fn watches_routes_and_their_servers() {
        let route = RouteCheck::new("https", "through-socks");
        let ids = || {
            let problems = route.problems().into_iter();
            problems.map(|problem| problem.id).collect::<Vec<_>>()
        };
        let (sites, server) = ("route:https:through-socks", "route:https:through-socks:a:1");
        assert!(route.is_unsure(sites) && route.is_unsure(server));
        assert!(!route.is_unsure("route:https:through-socks-too"));
        let down = || Failure::Unreachable(io::ErrorKind::ConnectionRefused.into());
        for error in [down(), Failure::Login] {
            route.note_server("a:1", Err(&error));
        }
        assert!(ids().is_empty());
        // Neither says that it works or that it doesn't.
        route.note_server(
            "a:1",
            Err(&Failure::Io(io::ErrorKind::UnexpectedEof.into())),
        );
        route.note_server("a:1", Err(&Failure::Login));
        assert_eq!(ids(), [server]);
        assert!(route.problems()[0].text.contains("refuses the login"));
        for number in 0..5 {
            let site = format!("{number}.customer-site.example");
            route.note(address(number), Some(&site), false);
        }
        assert_eq!(ids(), [server, sites]);
        for problem in route.problems() {
            assert!(!problem.text.contains("customer") && !problem.text.contains("192.0.2"));
        }
        route.note_server("a:1", Err(&Failure::Socks(5)));
        assert_eq!(ids(), [sites]);
        assert!(!route.is_unsure(server) && route.is_unsure(sites));
        for number in 0..5 {
            route.note(address(9), Some(&format!("{number}.example")), true);
        }
        assert!(ids().is_empty() && !route.is_unsure(sites));
    }

    #[test]
    fn watches_certificates() {
        let directory = std::env::temp_dir().join(format!("rdns-watch-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (chain, key) = (directory.join("chain.pem"), directory.join("key.pem"));
        let write = |days: i64| {
            let pair = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["a.example".into()]).unwrap();
            let end = std::time::SystemTime::now() + Duration::from_secs(3600);
            let (day, is_past) = (Duration::from_secs(24 * 3600), days < 0);
            let days = day * u32::try_from(days.abs()).unwrap();
            let end = if is_past { end - days } else { end + days };
            params.not_after = end.into();
            std::fs::write(&chain, params.self_signed(&pair).unwrap().pem()).unwrap();
            std::fs::write(&key, pair.serialize_pem()).unwrap();
        };
        let texts = |certificate: &Certificate| {
            let problems = certificate.problems().into_iter();
            problems.map(|p| p.text).collect::<Vec<_>>()
        };
        for (days, expected) in [
            (20, None),
            (13, Some("in 13 days")),
            (-3, Some("has expired")),
        ] {
            write(days);
            let certificate = Certificate::new(chain.clone(), key.clone(), &Metrics::default());
            certificate.read().unwrap();
            let texts = texts(&certificate);
            assert_eq!(texts.len(), usize::from(expected.is_some()), "{texts:?}");
            assert!(
                expected.is_none_or(|expected| texts[0].contains(expected)),
                "{texts:?}"
            );
        }

        write(20);
        let certificate = Certificate::new(chain.clone(), key.clone(), &Metrics::default());
        certificate.read().unwrap();
        // All in one line, which the error of the library repeats.
        std::fs::write(&key, "-----BEGIN PRIVATE KEY-----secret").unwrap();
        assert!(certificate.read().is_err());
        let texts = texts(&certificate);
        assert!(
            texts[0].contains("key.pem") && !texts[0].contains("section"),
            "{texts:?}"
        );
        write(20);
        certificate.read().unwrap();
        assert!(certificate.problems().is_empty());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn watches_the_list_of_tenants() {
        let options = tenant_source::Options {
            url: "http://127.0.0.1:1/".into(),
            key: "key".into(),
            interval: INTERVAL,
            max_shrink: 50,
            time_zone: "UTC".into(),
        };
        let metrics = Metrics::default();
        let source = Source::new(options, &metrics).unwrap();
        let (map, sessions) = (PathBuf::from("/missing"), Arc::default());
        let tenants = Tenants::new(
            "dns.test",
            map.clone(),
            map,
            INTERVAL,
            Some(source),
            &metrics,
            sessions,
        );
        assert!(tenants.problems().is_empty());
        assert!(tenants.refresh().await.is_err());
        assert_eq!(tenants.problems()[0].id, "tenants");
    }

    /// What the pipeline watches: DNS servers together, if one can take the place
    /// of the other, and the lists of the configuration.
    #[tokio::test]
    async fn watches_what_is_configured() {
        // Connections are refused, and nobody else can get this port.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let down = socket.local_addr().unwrap();
        let text = format!(
            "[alerts]\n\
             [listeners.dns]\nprotocol = 'tcp'\naddress = '127.0.0.1:0'\nresolver = 'lists'\n\
             [listeners.admin]\nprotocol = 'admin'\naddress = '127.0.0.1:0'\n\
             api = {{ key = '0123456789abcdef0123456789abcdef' }}\n\
             [groups.lists]\ntype = 'blocklist-v2'\nresolvers = ['upstream']\n\
             blocklist-source = [{{ name = 'ads', source = 'http://{down}/?key=secret', \
             allow-failure = true }}]\n\
             [groups.upstream]\ntype = 'fail-back'\nresolvers = ['one', 'two']\n\
             [resolvers.one]\nprotocol = 'tcp'\naddress = '{down}'\n\
             [resolvers.two]\nprotocol = 'tcp'\naddress = '{down}'\n\
             [resolvers.three]\nprotocol = 'tcp'\naddress = '{down}'\n"
        );
        let pipeline = build(Config::parse(&text).unwrap()).unwrap();
        for service in &pipeline.services {
            service.clone().start().await.unwrap();
        }
        let resolver = &pipeline.listeners[0].resolver;
        for number in 0..6 {
            let mut query = Message::query();
            let name = Name::from_ascii(format!("{number}.example.")).unwrap();
            query.add_query(Query::query(name, RecordType::A));
            let client = ClientInfo {
                source_ip: address(number),
                tenant: None,
                listener: "dns".into(),
                server_name: None,
                http_path: None,
                trace: Default::default(),
            };
            assert!(resolver.resolve(&query, &client).await.is_err());
        }
        let control = pipeline.admin[0].control.as_ref().unwrap();
        let checks = control.alerts.as_ref().unwrap().checks.lock().unwrap();
        let problems = checks.iter().flat_map(|check| check.problems());
        // The machine with the tests may be busy.
        let is_ours =
            |problem: &Problem| problem.id.contains(":") && !problem.id.starts_with("disk:");
        let problems: Vec<_> = problems.filter(is_ours).collect();
        let ids: Vec<_> = problems.iter().map(|problem| &*problem.id).collect();
        assert_eq!(ids.len(), 2, "{problems:?}");
        assert!(ids.contains(&"dns:upstream") && ids.contains(&"list:lists:ads"));
        assert!(problems.iter().any(|p| p.text.contains("it is missing")));
        assert!(
            problems.iter().all(|p| !p.text.contains("secret")),
            "{problems:?}"
        );
        assert!(checks.iter().any(|check| check.is_unsure("dns:three")));
        assert!(!checks.iter().any(|check| check.is_unsure("dns:one")));

        let nowhere = text.replace("api = ", "#");
        let error = build(Config::parse(&nowhere).unwrap()).err().unwrap();
        assert!(error.to_string().contains("[alerts] has no effect"));
        // The panel shows them, too, but isn't configured here.
        let panel = text.replace("api = ", "panel = true\n#");
        let error = build(Config::parse(&panel).unwrap()).err().unwrap();
        assert!(!format!("{error:#}").contains("[alerts]"), "{error:#}");
    }

    #[test]
    fn doesnt_show_the_address_of_a_list() {
        let source = "https://me:secret@lists.example/a.txt?key=secret";
        let error = format!("downloading {source}: HTTP status 404");
        let problem = list_problem(
            "list:1".into(),
            &format!("blocklist \"{}\"", list_name(source)),
            true,
            &without_source(&error, source),
        );
        assert_eq!(
            problem.text,
            "The blocklist \"lists.example/a.txt\" can't be loaded, so it may be out of date: \
             HTTP status 404"
        );
        assert_eq!(list_name("বিজ্ঞাপন: all"), "বিজ্ঞাপন: all");
    }

    #[test]
    fn says_how_long() {
        for (minutes, expected) in [
            (0, "1 minute"),
            (119, "119 minutes"),
            (120, "2 hours"),
            (47 * 60, "47 hours"),
            (49 * 60, "2 days"),
        ] {
            assert_eq!(span(SignedDuration::from_mins(minutes)), expected);
        }
    }
}
