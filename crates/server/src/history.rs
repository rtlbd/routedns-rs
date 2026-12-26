//! The last queries and statistics about them, for the admin API. They are kept
//! in a file. Answering queries never waits for it.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
// Its hashes take less time than those of std.
use hashbrown::HashMap;
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RData, RecordType};
use jiff::Timestamp;
use rdns_core::metrics::Counter;
use rdns_core::{Answer, ClientInfo, Notes, ResolveError, Service, Status, TenantId, rcode_name};
use rdns_groups::answer_data;
use rusqlite::{Connection, OptionalExtension, named_params, params};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tracing::warn;

use crate::database;

/// Queries are counted in memory for this long, and saved then.
const MINUTES: usize = 10;
const PERIOD: i64 = MINUTES as i64 * 60;
const HOUR: i64 = 3600;
pub const DAYS: usize = 30;
pub const MAX_HOURS: usize = DAYS * 24;
/// How long the periods are for which the most frequent values are saved. A few
/// long ones are read faster than many short ones.
const LENGTHS: [i64; 3] = [PERIOD, HOUR, 6 * HOUR];
/// How many values of each kind are kept for each period. While it fills up it
/// can have twice as many. Clients can ask for any number of names.
const MAX_ROWS: usize = 500;
const SAVE_INTERVAL: Duration = Duration::from_secs(1);
/// How often queries are counted, and shown to those who watch.
const COUNT_INTERVAL: Duration = Duration::from_millis(100);
/// With this many, whoever adds one counts them, so that they can't pile up.
const MAX_UNCOUNTED: usize = 20_000;
/// Queries are kept in pieces of this many. The memory of larger ones isn't
/// always given back, and making them larger would take a while.
const CHUNK: usize = 256;
/// With this many that aren't saved yet, new ones are only counted. Saving takes
/// longer than all the rest, and with so many per second the file only has the
/// last seconds anyway.
const MAX_UNSAVED: usize = 50_000;
/// How often queries can be counted while a slow reader of the live queries
/// doesn't take them.
const LIVE_QUEUE: usize = 16;
/// More answers of a query aren't kept.
const MAX_ANSWERS: usize = 20;

/// What an answered query leaves behind. Everything that takes longer, like
/// writing the texts, is done later by [`History::count`].
struct Answered {
    time: Timestamp,
    client: IpAddr,
    tenant: Option<TenantId>,
    listener: Arc<str>,
    question: Option<(Name, RecordType)>,
    rcode: &'static str,
    status: Status,
    elapsed: Duration,
    answers: Vec<RData>,
    notes: Notes,
}

pub struct Entry {
    id: u64,
    time: Timestamp,
    client: IpAddr,
    /// The same as a text, which is needed several times.
    client_text: String,
    tenant: Option<TenantId>,
    listener: Arc<str>,
    /// In lower case and without the dot at the end, except for the root.
    name: String,
    record_type: &'static str,
    /// Empty if there was no response.
    rcode: &'static str,
    status: Status,
    elapsed: Duration,
    answers: Vec<RData>,
    notes: Notes,
}

impl Entry {
    fn new(id: u64, query: Answered) -> Self {
        let (name, record_type) = query
            .question
            .map_or_else(Default::default, |(name, kind)| {
                let mut name = name.to_ascii();
                name.make_ascii_lowercase();
                if name.len() > 1 {
                    name.truncate(name.trim_end_matches('.').len());
                }
                (name, kind.into())
            });
        Self {
            id,
            time: query.time,
            client: query.client,
            client_text: query.client.to_string(),
            tenant: query.tenant,
            listener: query.listener,
            name,
            record_type,
            rcode: query.rcode,
            status: query.status,
            elapsed: query.elapsed,
            answers: query.answers,
            notes: query.notes,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// Empty if there is none.
    fn tenant(&self) -> &str {
        self.tenant.as_ref().map_or("", TenantId::as_str)
    }

    pub fn to_json(&self) -> Value {
        let mut query = json!(self.details());
        query["id"] = self.id.into();
        query["time"] = json!(format!("{:.3}", self.time));
        query["client"] = json!(self.client_text);
        query["tenant"] = json!(text(self.tenant()));
        query["listener"] = json!(*self.listener);
        query["name"] = json!(self.name);
        query["type"] = json!(self.record_type);
        query["rcode"] = json!(text(self.rcode));
        query["status"] = json!(self.status.as_str());
        query["elapsed_ms"] = milliseconds(self.elapsed).into();
        query
    }

    fn details(&self) -> Details<'_> {
        let notes = &self.notes;
        Details {
            answers: self.answers.iter().map(answer_data).collect(),
            cached: notes.cached,
            rule: notes.rule.as_ref().map(|rule| RuleDetails {
                group: &rule.group,
                list: text(&rule.list),
                rule: text(&rule.rule),
            }),
            upstream: notes.upstream.as_ref().map(|upstream| UpstreamDetails {
                id: &upstream.id,
                elapsed_ms: milliseconds(upstream.elapsed),
            }),
        }
    }
}

/// What nobody can filter by. It is one column in the file.
#[derive(Serialize)]
struct Details<'a> {
    answers: Vec<String>,
    cached: Option<bool>,
    rule: Option<RuleDetails<'a>>,
    upstream: Option<UpstreamDetails<'a>>,
}

#[derive(Serialize)]
struct RuleDetails<'a> {
    group: &'a str,
    list: Option<&'a str>,
    rule: Option<&'a str>,
}

#[derive(Serialize)]
struct UpstreamDetails<'a> {
    id: &'a str,
    elapsed_ms: f64,
}

/// The same as [`Entry::to_json`], for a query in the file.
fn row_to_json(row: &rusqlite::Row) -> rusqlite::Result<Value> {
    let details: String = row.get("details")?;
    let mut query: Value = serde_json::from_str(&details).unwrap_or_default();
    let time = Timestamp::from_microsecond(row.get("time")?).unwrap_or_default();
    let get = |column| row.get::<_, String>(column);
    query["id"] = row.get::<_, i64>("id")?.into();
    query["time"] = json!(format!("{time:.3}"));
    query["client"] = json!(get("client")?);
    query["tenant"] = json!(text(&get("tenant")?));
    query["listener"] = json!(get("listener")?);
    query["name"] = json!(get("name")?);
    query["type"] = json!(get("type")?);
    query["rcode"] = json!(text(&get("rcode")?));
    query["status"] = json!(get("status")?);
    query["elapsed_ms"] = milliseconds(from_microseconds(row.get("elapsed")?)).into();
    Ok(query)
}

/// `null` instead of an empty text.
fn text(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

fn milliseconds(duration: Duration) -> f64 {
    duration.as_micros() as f64 / 1000.0
}

fn microseconds(duration: Duration) -> i64 {
    duration.as_micros().try_into().unwrap_or(i64::MAX)
}

fn from_microseconds(number: i64) -> Duration {
    Duration::from_micros(number.try_into().unwrap_or_default())
}

/// Which queries to return. Empty fields don't matter.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Part of the name.
    pub name: Option<String>,
    pub client: Option<IpAddr>,
    pub tenant: Option<String>,
    pub record_type: Option<String>,
    pub status: Option<Status>,
}

impl Filter {
    pub fn matches(&self, entry: &Entry) -> bool {
        let is = |wanted: &Option<String>, value: &str| {
            wanted
                .as_ref()
                .is_none_or(|wanted| wanted.eq_ignore_ascii_case(value))
        };
        self.client.is_none_or(|client| client == entry.client)
            && self.status.is_none_or(|status| status == entry.status)
            && is(&self.tenant, entry.tenant())
            && is(&self.record_type, entry.record_type)
            && self
                .name
                .as_ref()
                .is_none_or(|name| entry.name.contains(&name.to_ascii_lowercase()))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Counts {
    queries: u64,
    blocked: u64,
    rate_limited: u64,
    errors: u64,
    cached: u64,
    elapsed: Duration,
}

impl Counts {
    fn add(&mut self, other: &Self) {
        self.queries += other.queries;
        self.blocked += other.blocked;
        self.rate_limited += other.rate_limited;
        self.errors += other.errors;
        self.cached += other.cached;
        self.elapsed += other.elapsed;
    }

    fn to_json(self) -> Map<String, Value> {
        let fields = [
            ("queries", json!(self.queries)),
            ("blocked", json!(self.blocked)),
            ("rate_limited", json!(self.rate_limited)),
            ("errors", json!(self.errors)),
            ("cached", json!(self.cached)),
            ("average_ms", json!(average(self.elapsed, self.queries))),
        ];
        Map::from_iter(fields.map(|(name, value)| (name.to_owned(), value)))
    }
}

fn average(total: Duration, count: u64) -> Option<f64> {
    let average = total.as_micros().checked_div(count.into())?;
    Some(average as f64 / 1000.0)
}

#[derive(Debug, Clone, Copy, Default)]
struct Row {
    count: u64,
    elapsed: Duration,
}

/// How often each value was seen.
#[derive(Clone, Default)]
struct Table(HashMap<String, Row>);

impl Table {
    fn count(&mut self, value: &str, elapsed: Duration) {
        if let Some(row) = self.0.get_mut(value) {
            row.count += 1;
            row.elapsed += elapsed;
            return;
        }
        if self.0.len() >= 2 * MAX_ROWS {
            // The rare ones go, so what is left may be counted too low.
            let mut counts: Vec<_> = self.0.values().map(|row| row.count).collect();
            let (_, limit, _) = counts.select_nth_unstable_by(MAX_ROWS, |a, b| b.cmp(a));
            let limit = *limit;
            self.0.retain(|_, row| row.count > limit);
        }
        self.0.insert(value.to_owned(), Row { count: 1, elapsed });
    }

    fn add(&mut self, value: &str, row: Row) {
        // Most values are in several periods, so this saves copies.
        if let Some(sum) = self.0.get_mut(value) {
            sum.count += row.count;
            sum.elapsed += row.elapsed;
        } else {
            self.0.insert(value.to_owned(), row);
        }
    }

    /// The most frequent values first.
    fn top(&self, limit: usize) -> Value {
        let mut rows: Vec<_> = self.0.iter().collect();
        rows.sort_unstable_by(|(a, x), (b, y)| y.count.cmp(&x.count).then(a.cmp(b)));
        let rows = rows.into_iter().take(limit).map(|(value, row)| {
            json!({
                "value": value,
                "count": row.count,
                "average_ms": average(row.elapsed, row.count),
            })
        });
        rows.collect()
    }
}

#[derive(Clone, Copy)]
enum Top {
    Names,
    BlockedNames,
    Clients,
    Tenants,
    Types,
    Rcodes,
    /// Those that blocked something.
    Lists,
    Upstreams,
    Listeners,
}

/// In the order of [`Top`].
const TABLES: [&str; 9] = [
    "names",
    "blocked_names",
    "clients",
    "tenants",
    "types",
    "rcodes",
    "lists",
    "upstreams",
    "listeners",
];

#[derive(Clone, Default)]
struct Period {
    /// In seconds since 1970, a multiple of [`PERIOD`].
    start: i64,
    minutes: [Counts; MINUTES],
    tables: [Table; TABLES.len()],
}

impl Period {
    fn by_minute(&self) -> impl Iterator<Item = (i64, &Counts)> {
        (self.start..).step_by(60).zip(&self.minutes)
    }

    /// Adds it to what is in the file, and removes what is too old there.
    fn save(&self, database: &Connection) -> rusqlite::Result<()> {
        let mut upsert = database.prepare_cached(
            "INSERT INTO minutes VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT DO UPDATE SET
                queries = queries + excluded.queries, blocked = blocked + excluded.blocked,
                rate_limited = rate_limited + excluded.rate_limited,
                errors = errors + excluded.errors, cached = cached + excluded.cached,
                elapsed = elapsed + excluded.elapsed",
        )?;
        for (start, counts) in self.by_minute().filter(|(_, counts)| counts.queries > 0) {
            upsert.execute(params![
                start,
                counts.queries as i64,
                counts.blocked as i64,
                counts.rate_limited as i64,
                counts.errors as i64,
                counts.cached as i64,
                microseconds(counts.elapsed),
            ])?;
        }
        let mut upsert = database.prepare_cached(
            "INSERT INTO top VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO UPDATE SET
                count = count + excluded.count, elapsed = elapsed + excluded.elapsed",
        )?;
        let mut trim = database.prepare_cached(
            "DELETE FROM top WHERE length = ?1 AND start = ?2 AND kind = ?3 AND value NOT IN (
                SELECT value FROM top WHERE length = ?1 AND start = ?2 AND kind = ?3
                ORDER BY count DESC LIMIT ?4)",
        )?;
        for length in LENGTHS {
            let start = self.start.div_euclid(length) * length;
            for (kind, table) in TABLES.iter().zip(&self.tables) {
                for (value, row) in &table.0 {
                    let (count, elapsed) = (row.count as i64, microseconds(row.elapsed));
                    upsert.execute(params![length, start, kind, value, count, elapsed])?;
                }
                trim.execute(params![length, start, kind, 2 * MAX_ROWS as i64])?;
            }
            // Statistics start with a whole period, so they need one more.
            let days = if length == PERIOD {
                1
            } else if length == HOUR {
                3
            } else {
                DAYS as i64
            };
            let oldest = start - days * 24 * HOUR - length;
            database.execute(
                "DELETE FROM top WHERE length = ?1 AND start < ?2",
                [length, oldest],
            )?;
        }
        let oldest = self.start - (DAYS as i64 * 24 + 6) * HOUR;
        database.execute("DELETE FROM minutes WHERE start < ?1", [oldest])?;
        Ok(())
    }

    fn count(&mut self, entry: &Entry) {
        let minute = (entry.time.as_second() - self.start) / 60;
        // If the clock was set back, the time can be before this period.
        let counts = &mut self.minutes[minute.clamp(0, MINUTES as i64 - 1) as usize];
        let (status, notes) = (entry.status, &entry.notes);
        counts.add(&Counts {
            queries: 1,
            blocked: (status == Status::Blocked).into(),
            rate_limited: (status == Status::RateLimited).into(),
            errors: (status == Status::Error).into(),
            cached: (notes.cached == Some(true)).into(),
            elapsed: entry.elapsed,
        });
        let mut count = |table: Top, value: &str, elapsed| {
            if !value.is_empty() {
                self.tables[table as usize].count(value, elapsed);
            }
        };
        count(Top::Names, &entry.name, entry.elapsed);
        count(Top::Clients, &entry.client_text, entry.elapsed);
        count(Top::Tenants, entry.tenant(), entry.elapsed);
        count(Top::Types, entry.record_type, entry.elapsed);
        count(Top::Rcodes, entry.rcode, entry.elapsed);
        count(Top::Listeners, &entry.listener, entry.elapsed);
        if status == Status::Blocked {
            count(Top::BlockedNames, &entry.name, entry.elapsed);
            if let Some(rule) = &notes.rule {
                count(Top::Lists, &rule.list, entry.elapsed);
            }
        }
        if let Some(upstream) = &notes.upstream {
            count(Top::Upstreams, &upstream.id, upstream.elapsed);
        }
    }
}

pub struct History {
    /// How many queries to keep.
    size: u64,
    /// The oldest first, without an ID, in chunks that aren't empty. Every
    /// answer waits for this lock, so nobody keeps it for long.
    answered: Mutex<Vec<Vec<Answered>>>,
    /// Whoever needs several locks them from the last one here to the first.
    state: Mutex<State>,
    database: Mutex<Connection>,
    live: broadcast::Sender<Arc<Batch>>,
    /// Queries that couldn't be saved.
    lost: Counter,
}

/// Queries that were counted together, in chunks. Neither is ever empty.
pub struct Batch(Vec<Vec<Entry>>);

impl Batch {
    /// The oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.0.iter().flatten()
    }

    fn len(&self) -> usize {
        self.0.iter().map(Vec::len).sum()
    }

    fn first(&self) -> &Entry {
        &self.0[0][0]
    }

    fn last(&self) -> &Entry {
        let last = self.0.last().and_then(|chunk| chunk.last());
        last.expect("it isn't empty")
    }
}

/// Queries from now on.
pub struct Live {
    batches: broadcast::Receiver<Arc<Batch>>,
    last_id: u64,
}

impl Live {
    /// The next queries, and how many were missed before them. `None` when
    /// there won't be any more.
    pub async fn next(&mut self) -> Option<(u64, Arc<Batch>)> {
        loop {
            match self.batches.recv().await {
                Ok(batch) => {
                    let missed = batch.first().id - self.last_id - 1;
                    self.last_id = batch.last().id;
                    return Some((missed, batch));
                }
                // The IDs of the next ones tell how many.
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

/// What was counted, but isn't in the file yet.
#[derive(Default)]
struct State {
    last_id: u64,
    /// The oldest first, like the periods.
    batches: Vec<Arc<Batch>>,
    periods: VecDeque<Period>,
}

impl History {
    pub fn open(file: &Path, size: u64, lost: Counter) -> anyhow::Result<Self> {
        let database = database::open(file)?;
        let last_id = database.query_row("SELECT max(id) FROM queries", [], |row| {
            row.get::<_, Option<i64>>(0)
        })?;
        let state = State {
            last_id: last_id.unwrap_or_default().try_into()?,
            ..State::default()
        };
        Ok(Self {
            size,
            answered: Mutex::default(),
            state: Mutex::new(state),
            database: Mutex::new(database),
            live: broadcast::Sender::new(LIVE_QUEUE),
            lost,
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn record(
        &self,
        query: &Message,
        client: &ClientInfo,
        result: &Result<Answer, ResolveError>,
        elapsed: Duration,
    ) {
        self.record_at(Timestamp::now(), query, client, result, elapsed);
    }

    fn record_at(
        &self,
        time: Timestamp,
        query: &Message,
        client: &ClientInfo,
        result: &Result<Answer, ResolveError>,
        elapsed: Duration,
    ) {
        let notes = client.trace.take();
        let message = result.as_ref().ok().and_then(Answer::message);
        let answers = message.map(|m| m.answers.iter()).unwrap_or_default();
        let answered = Answered {
            time,
            client: client.source_ip,
            tenant: client.tenant.clone(),
            listener: client.listener.clone(),
            question: query
                .queries
                .first()
                .map(|query| (query.name().clone(), query.query_type())),
            rcode: message.map_or("", |m| rcode_name(m.metadata.response_code)),
            status: Status::new(result, &notes),
            elapsed,
            answers: answers.take(MAX_ANSWERS).map(|r| r.data.clone()).collect(),
            notes,
        };
        let waiting = {
            let mut all = self.answered.lock().unwrap();
            match all.last_mut() {
                Some(chunk) if chunk.len() < CHUNK => chunk.push(answered),
                _ => {
                    let mut chunk = Vec::with_capacity(CHUNK);
                    chunk.push(answered);
                    all.push(chunk);
                }
            }
            all.len() * CHUNK
        };
        // Unless someone is doing it already
        if waiting >= MAX_UNCOUNTED
            && let Ok(mut state) = self.state.try_lock()
        {
            self.count(&mut state);
        }
    }

    /// Counts the queries that were answered since the last time.
    fn count(&self, state: &mut State) {
        let answered = std::mem::take(&mut *self.answered.lock().unwrap());
        if answered.is_empty() {
            return;
        }
        let mut new = |query| {
            state.last_id += 1;
            Entry::new(state.last_id, query)
        };
        // Each chunk stays in the same memory.
        let chunks = answered.into_iter();
        let batch = Batch(
            chunks
                .map(|c| c.into_iter().map(&mut new).collect())
                .collect(),
        );
        for entry in batch.iter() {
            let start = entry.time.as_second().div_euclid(PERIOD) * PERIOD;
            if state.periods.back().is_none_or(|last| last.start < start) {
                state.periods.push_back(Period {
                    start,
                    ..Period::default()
                });
            }
            let period = state.periods.back_mut().expect("there is one now");
            period.count(entry);
        }
        let batch = Arc::new(batch);
        if state.batches.iter().map(|b| b.len()).sum::<usize>() < MAX_UNSAVED {
            state.batches.push(batch.clone());
        } else {
            self.lost.add(batch.len() as u64);
        }
        // Fails without readers.
        let _ = self.live.send(batch);
    }

    /// What is known, including the last queries.
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap();
        self.count(&mut state);
        state
    }

    /// Saves queries, and the periods that started before a time.
    fn save(&self, before: i64) -> rusqlite::Result<()> {
        let mut database = self.database.lock().unwrap();
        self.save_queries(&mut database)?;
        let mut periods = Vec::new();
        {
            let mut state = self.state.lock().unwrap();
            while state.periods.front().is_some_and(|p| p.start < before) {
                periods.extend(state.periods.pop_front());
            }
        }
        for period in periods {
            let transaction = database.transaction()?;
            period.save(&transaction)?;
            transaction.commit()?;
        }
        Ok(())
    }

    fn save_queries(&self, database: &mut MutexGuard<Connection>) -> rusqlite::Result<()> {
        let batches = std::mem::take(&mut self.state().batches);
        let (Some(first), Some(last)) = (batches.first(), batches.last()) else {
            return Ok(());
        };
        let (first, last) = (first.first(), last.last());
        let mut save = || {
            let transaction = database.transaction()?;
            let mut insert = transaction.prepare_cached(
                "INSERT INTO queries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for entry in batches.iter().flat_map(|batch| batch.iter()) {
                let details = serde_json::to_string(&entry.details())
                    .expect("it only has what JSON can have");
                insert.execute(params![
                    entry.id as i64,
                    entry.time.as_microsecond(),
                    entry.client_text,
                    entry.tenant(),
                    &*entry.listener,
                    entry.name,
                    entry.record_type,
                    entry.rcode,
                    entry.status.as_str(),
                    microseconds(entry.elapsed),
                    details,
                ])?;
            }
            drop(insert);
            let last_unwanted = last.id.saturating_sub(self.size) as i64;
            transaction.execute("DELETE FROM queries WHERE id <= ?1", [last_unwanted])?;
            // Those with the lowest IDs, so this only reads what it deletes.
            let oldest = last.time.as_microsecond() - DAYS as i64 * 24 * HOUR * 1_000_000;
            transaction.execute(
                "DELETE FROM queries WHERE id < coalesce(
                    (SELECT id FROM queries WHERE time >= ?1 ORDER BY id LIMIT 1), 0)",
                [oldest],
            )?;
            transaction.commit()
        };
        save().inspect_err(|_| self.lost.add(last.id - first.id + 1))
    }

    pub fn live(&self) -> Live {
        // Locked, so that it starts right after the last one.
        let state = self.state();
        Live {
            batches: self.live.subscribe(),
            last_id: state.last_id,
        }
    }

    /// The latest queries first, those with an ID below `before`.
    pub fn queries(
        &self,
        filter: &Filter,
        before: Option<u64>,
        limit: usize,
    ) -> anyhow::Result<Vec<Value>> {
        let mut database = self.database.lock().unwrap();
        self.save_queries(&mut database)?;
        let before = before.and_then(|id| i64::try_from(id).ok());
        let mut select = database.prepare_cached(
            "SELECT * FROM queries
            WHERE id < :before
                AND (:client IS NULL OR client = :client)
                AND (:status IS NULL OR status = :status)
                AND (:tenant IS NULL OR tenant = :tenant COLLATE NOCASE)
                AND (:type IS NULL OR type = :type COLLATE NOCASE)
                AND (:name IS NULL OR instr(name, :name))
            ORDER BY id DESC LIMIT :limit",
        )?;
        let rows = select.query_map(
            named_params! {
                ":before": before.unwrap_or(i64::MAX),
                ":client": filter.client.map(|client| client.to_string()),
                ":status": filter.status.map(Status::as_str),
                ":tenant": filter.tenant,
                ":type": filter.record_type,
                ":name": filter.name.as_ref().map(|name| name.to_ascii_lowercase()),
                ":limit": limit as i64,
            },
            row_to_json,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Statistics for the last hours, with the `limit` most frequent values of
    /// each kind. They start with a whole period.
    pub fn statistics(&self, hours: usize, limit: usize) -> anyhow::Result<Value> {
        self.statistics_at(Timestamp::now(), hours, limit)
    }

    fn statistics_at(&self, now: Timestamp, hours: usize, limit: usize) -> anyhow::Result<Value> {
        let now = now.as_second();
        let (step, length) = lengths(hours);
        let (from, _) = periods(now, hours);
        let mut series = vec![Counts::default(); ((now - from) / step + 1) as usize];
        let mut tables: [Table; TABLES.len()] = Default::default();

        // While it is locked, nothing gets from the memory into the file.
        let database = self.database.lock().unwrap();
        let mut add = |start: i64, counts: &Counts| {
            // Later than now if the clock was set back.
            let index = ((start - from) / step).clamp(0, series.len() as i64 - 1);
            series[index as usize].add(counts);
        };
        let mut select = database.prepare_cached("SELECT * FROM minutes WHERE start >= ?1")?;
        let mut rows = select.query([from])?;
        while let Some(row) = rows.next()? {
            let number = |column| row.get::<_, i64>(column).map(|n| n.unsigned_abs());
            let counts = Counts {
                queries: number("queries")?,
                blocked: number("blocked")?,
                rate_limited: number("rate_limited")?,
                errors: number("errors")?,
                cached: number("cached")?,
                elapsed: from_microseconds(row.get("elapsed")?),
            };
            add(row.get("start")?, &counts);
        }
        let mut select = database.prepare_cached(
            "SELECT kind, value, count, elapsed FROM top WHERE length = ?1 AND start >= ?2",
        )?;
        let mut rows = select.query([length, from])?;
        while let Some(row) = rows.next()? {
            let kind = row.get_ref(0)?.as_str()?;
            let Some(table) = TABLES.iter().position(|name| *name == kind) else {
                continue;
            };
            let sum = Row {
                count: row.get::<_, i64>(2)?.unsigned_abs(),
                elapsed: from_microseconds(row.get(3)?),
            };
            tables[table].add(row.get_ref(1)?.as_str()?, sum);
        }
        for period in &self.state().periods {
            if period.start < from {
                continue;
            }
            for (start, counts) in period.by_minute() {
                add(start, counts);
            }
            for (sum, table) in tables.iter_mut().zip(&period.tables) {
                for (value, row) in &table.0 {
                    sum.add(value, *row);
                }
            }
        }
        let first = database
            .query_row(
                "SELECT start FROM minutes ORDER BY start LIMIT 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        let unsaved = || self.state.lock().unwrap().periods.front().map(|p| p.start);
        let first = first.or_else(unsaved);

        let mut total = Counts::default();
        for counts in &series {
            total.add(counts);
        }
        let series = (from..).step_by(step as usize).zip(series);
        let top = TABLES.iter().zip(&tables);
        let top = top.map(|(name, table)| ((*name).to_owned(), table.top(limit)));
        Ok(json!({
            "from": time(from),
            "to": time(now),
            // Nothing is known about the time before it.
            "first": first.map(time),
            "step_seconds": step,
            "total": total.to_json(),
            "series": series.map(|(start, counts)| point(start, counts)).collect::<Vec<_>>(),
            "top": Map::from_iter(top),
        }))
    }
}

#[async_trait]
impl Service for History {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(COUNT_INTERVAL).await;
                let Some(this) = this.upgrade() else {
                    return;
                };
                if !this.answered.lock().unwrap().is_empty() {
                    let _ = tokio::task::spawn_blocking(move || drop(this.state())).await;
                }
            }
        });
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            let mut failed = false;
            loop {
                tokio::time::sleep(SAVE_INTERVAL).await;
                let Some(this) = this.upgrade() else {
                    return;
                };
                let current = Timestamp::now().as_second().div_euclid(PERIOD) * PERIOD;
                let result = tokio::task::spawn_blocking(move || this.save(current)).await;
                let result = result.map_err(anyhow::Error::from);
                let result = result.and_then(|result| Ok(result?));
                // Not every second.
                if let Err(error) = &result
                    && !failed
                {
                    warn!("can't save queries and statistics: {error:#}");
                }
                failed = result.is_err();
            }
        });
        Ok(())
    }

    async fn stop(&self) {
        // Nothing else is left to do, so this may block.
        if let Err(error) = self.save(i64::MAX) {
            warn!("can't save the last queries and statistics: {error}");
        }
    }
}

/// How long the periods of a chart are, and of the most frequent values.
fn lengths(hours: usize) -> (i64, i64) {
    match hours {
        0..=2 => (60, PERIOD),
        3..=6 => (PERIOD, PERIOD),
        7..=24 => (PERIOD, HOUR),
        25..=72 => (HOUR, HOUR),
        73..=168 => (3 * HOUR, 6 * HOUR),
        _ => (6 * HOUR, 6 * HOUR),
    }
}

/// When a chart of the last hours starts, and how long its periods are.
pub(crate) fn periods(now: i64, hours: usize) -> (i64, i64) {
    let (step, length) = lengths(hours);
    let from = (now - hours as i64 * HOUR).div_euclid(length) * length;
    (from, step)
}

fn point(start: i64, counts: Counts) -> Value {
    let mut point = counts.to_json();
    point.insert("time".into(), time(start));
    Value::Object(point)
}

pub(crate) fn time(second: i64) -> Value {
    Timestamp::from_second(second)
        .map(|time| time.to_string())
        .ok()
        .into()
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use rdns_core::{TenantId, Trace, UpstreamAnswer, reply};

    use super::*;

    const START: i64 = 1_800_000_000;

    /// A file that is removed at the end.
    struct Kept(std::path::PathBuf);

    impl Kept {
        fn new(name: &str) -> Self {
            let name = format!("rdns-history-{name}-{}.db", std::process::id());
            Self(std::env::temp_dir().join(name))
        }

        fn open(&self, size: u64) -> History {
            History::open(&self.0, size, Counter::default()).unwrap()
        }
    }

    impl Drop for Kept {
        fn drop(&mut self) {
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{end}", self.0.display()));
            }
        }
    }

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(START + second).unwrap()
    }

    fn query(name: &str) -> Message {
        let mut message = Message::query();
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        message
    }

    fn client(ip: &str) -> ClientInfo {
        ClientInfo {
            source_ip: ip.parse().unwrap(),
            tenant: TenantId::new("acme"),
            listener: "l".into(),
            server_name: None,
            http_path: None,
            trace: Trace::default(),
        }
    }

    fn allow(history: &History, second: i64, name: &str) {
        let query = query(name);
        let message = reply(&query, ResponseCode::NoError);
        let client = client("192.0.2.1");
        client.trace.cached(false);
        client.trace.upstream("up", Duration::from_millis(20));
        let answer = Ok(Answer::Upstream(UpstreamAnswer::new(message)));
        history.record_at(
            at(second),
            &query,
            &client,
            &answer,
            Duration::from_millis(30),
        );
    }

    fn block(history: &History, second: i64, name: &str) {
        let query = query(name);
        let answer = Ok(Answer::Policy(reply(&query, ResponseCode::NXDomain)));
        let client = client("192.0.2.2");
        client.trace.rule("ads", "list", "||x^");
        history.record_at(
            at(second),
            &query,
            &client,
            &answer,
            Duration::from_millis(10),
        );
    }

    #[tokio::test]
    async fn finds_queries() {
        let kept = Kept::new("queries");
        let history = kept.open(3);
        let mut live = history.live();
        allow(&history, 0, "gone.example.");
        allow(&history, 1, "WWW.example.");
        block(&history, 2, "ads.example.");
        allow(&history, 3, ".");
        let ids = |filter: Filter, before, limit| -> Vec<u64> {
            let found = history.queries(&filter, before, limit).unwrap();
            found
                .iter()
                .map(|query| query["id"].as_u64().unwrap())
                .collect()
        };
        assert_eq!(ids(Filter::default(), None, 10), [4, 3, 2]);
        assert_eq!(ids(Filter::default(), None, 1), [4]);
        assert_eq!(ids(Filter::default(), Some(4), 10), [3, 2]);
        let name = |name: &str| Filter {
            name: Some(name.into()),
            ..Filter::default()
        };
        assert_eq!(ids(name("Example"), None, 10), [3, 2]);
        assert_eq!(ids(name("www.example"), None, 10), [2]);
        let blocked = Filter {
            status: Some(Status::Blocked),
            client: Some("192.0.2.2".parse().unwrap()),
            tenant: Some("ACME".into()),
            record_type: Some("a".into()),
            ..Filter::default()
        };
        assert_eq!(ids(blocked, None, 10), [3]);

        let (missed, batch) = live.next().await.unwrap();
        assert_eq!(missed, 0);
        let live_ids: Vec<_> = batch.iter().map(|entry| entry.id()).collect();
        assert_eq!(live_ids, [1, 2, 3, 4]);
        // It looks the same from the file.
        let entry = history.queries(&name("ads"), None, 1).unwrap().remove(0);
        assert_eq!(entry, batch.iter().nth(2).unwrap().to_json());
        assert_eq!(
            entry,
            json!({
                "id": 3,
                "time": "2027-01-15T08:00:02.000Z",
                "client": "192.0.2.2",
                "tenant": "acme",
                "listener": "l",
                "name": "ads.example",
                "type": "A",
                "rcode": "NXDOMAIN",
                "status": "blocked",
                "elapsed_ms": 10.0,
                "answers": [],
                "cached": null,
                "rule": { "group": "ads", "list": "list", "rule": "||x^" },
                "upstream": null,
            })
        );
    }

    #[tokio::test]
    async fn slow_readers_miss_some() {
        let kept = Kept::new("live");
        let history = kept.open(10);
        allow(&history, 0, "before.");
        let mut live = history.live();
        // Only what is after it, although the first wasn't counted yet
        allow(&history, 0, "first.");
        drop(history.state());
        let (missed, batch) = live.next().await.unwrap();
        assert_eq!((missed, batch.len(), batch.first().id()), (0, 1, 2));
        for _ in 0..LIVE_QUEUE + 3 {
            allow(&history, 0, "a.");
            allow(&history, 0, "b.");
            drop(history.state());
        }
        let (missed, batch) = live.next().await.unwrap();
        assert_eq!((missed, batch.len(), batch.first().id()), (6, 2, 9));
        let (missed, _) = live.next().await.unwrap();
        assert_eq!(missed, 0);
        drop(history);
        while let Some((missed, _)) = live.next().await {
            assert_eq!(missed, 0);
        }
    }

    #[tokio::test]
    async fn live_events_are_limited() {
        let kept = Kept::new("events");
        let history = kept.open(10);
        let mut live = history.live();
        for number in 0..3 * CHUNK {
            allow(&history, 0, &format!("{number}."));
            block(&history, 0, "ads.");
        }
        drop(history.state());
        let (_, batch) = live.next().await.unwrap();
        let events = |missed, name: &str| {
            let name = Some(name.into());
            let filter = Filter {
                name,
                ..Filter::default()
            };
            crate::reports::live_events(missed, &batch, &filter)
        };
        let ads = events(5, "ads");
        let lost = 3 * CHUNK - 100 + 5;
        assert!(ads.starts_with(&format!("event: lost\ndata: {lost}\n\nid: ")));
        assert_eq!(ads.matches("\ndata: {").count(), 100);
        // The latest ones, in order
        let last = 2 * 3 * CHUNK;
        assert!(ads.contains(&format!("id: {}\n", last - 198)));
        assert!(!ads.contains(&format!("id: {}\n", last - 200)));
        let end = &ads[ads.rfind("id: ").unwrap()..];
        assert!(end.starts_with(&format!("id: {last}\ndata: {{")));
        assert!(events(0, "767").starts_with("id: 1535\n"));
        assert_eq!(events(0, "nothing"), "");
    }

    #[test]
    fn many_at_once_are_counted() {
        let kept = Kept::new("many");
        let history = kept.open(10);
        const THREADS: usize = 4;
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..MAX_UNSAVED / 2 {
                        allow(&history, 0, "a.");
                    }
                });
            }
        });
        // Without anyone who does it every now and then
        assert!(history.answered.lock().unwrap().len() < 2 * MAX_UNCOUNTED / CHUNK);
        let all = THREADS * MAX_UNSAVED / 2;
        let statistics = history.statistics_at(at(1), 1, 1).unwrap();
        assert_eq!(statistics["total"]["queries"], all);
        assert_eq!(statistics["top"]["names"][0]["count"], all);
        let unsaved: usize = history.state().batches.iter().map(|b| b.len()).sum();
        assert!((MAX_UNSAVED..2 * MAX_UNSAVED).contains(&unsaved));
        assert_eq!(history.lost.get(), (all - unsaved) as i64);
        let last = history.queries(&Filter::default(), None, 1).unwrap();
        assert_eq!(last[0]["id"], unsaved);
    }

    #[test]
    fn counts_by_time() {
        let kept = Kept::new("time");
        let history = kept.open(10);
        allow(&history, 0, "old.example.");
        allow(&history, 3600, "a.example.");
        history.save(i64::MAX).unwrap();
        allow(&history, 3601, "A.example.");
        history.save(START).unwrap();
        block(&history, 3660, "b.example.");
        // The clock was set back.
        block(&history, 3000, "b.example.");

        // Whether something is saved makes no difference.
        for _ in 0..2 {
            let statistics = |second, hours, limit| {
                let statistics = history.statistics_at(at(second), hours, limit);
                statistics.unwrap()
            };
            let hour = statistics(3700, 1, 10);
            assert_eq!(hour["from"], "2027-01-15T08:00:00Z");
            assert_eq!(hour["first"], "2027-01-15T08:00:00Z");
            assert_eq!(hour["total"]["queries"], 5);
            let hour = statistics(4300, 1, 1);
            assert_eq!(hour["from"], "2027-01-15T08:10:00Z");
            assert_eq!(hour["step_seconds"], 60);
            let total = &hour["total"];
            assert_eq!(
                (&total["queries"], &total["blocked"]),
                (&json!(4), &json!(2))
            );
            assert_eq!(total["average_ms"], 20.0);
            let series = hour["series"].as_array().unwrap();
            assert_eq!(series.len(), 62);
            assert_eq!(series[50]["time"], "2027-01-15T09:00:00Z");
            assert_eq!(series[50]["queries"], 3);
            assert_eq!(series[51]["blocked"], 1);
            let top = &hour["top"];
            let row = |value, count, average_ms: f64| json!([{ "value": value, "count": count, "average_ms": average_ms }]);
            assert_eq!(top["names"], row("a.example", 2, 30.0));
            assert_eq!(top["blocked_names"], row("b.example", 2, 10.0));
            assert_eq!(top["lists"], row("list", 2, 10.0));
            assert_eq!(top["upstreams"], row("up", 2, 20.0));
            assert_eq!(top["listeners"], row("l", 4, 20.0));

            for (hours, step, points) in [
                (6, 600, 37),
                (12, 600, 73),
                (24, 600, 145),
                (72, 3600, 73),
                (168, 3 * 3600, 58),
                (360, 6 * 3600, 61),
                (720, 6 * 3600, 121),
            ] {
                let long = statistics(3700, hours, 10);
                assert_eq!(long["step_seconds"], step, "{hours}");
                assert_eq!(long["series"].as_array().unwrap().len(), points, "{hours}");
                assert_eq!(long["total"]["queries"], 5, "{hours}");
                assert_eq!(long["top"]["names"][0]["count"], 2, "{hours}");
                assert_eq!(long["top"]["clients"][0]["count"], 3, "{hours}");
            }
            // Later there is nothing left.
            let empty = statistics(200_000, 24, 10);
            assert_eq!(empty["total"]["queries"], 0);
            assert_eq!(empty["total"]["average_ms"], Value::Null);
            history.save(i64::MAX).unwrap();
        }
    }

    #[test]
    fn survives_a_restart() {
        use std::os::unix::fs::PermissionsExt;

        let kept = Kept::new("restart");
        let history = kept.open(10);
        allow(&history, 0, "a.example.");
        history.save(i64::MAX).unwrap();
        drop(history);
        let mode = std::fs::metadata(&kept.0).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let history = kept.open(10);
        allow(&history, 1, "a.example.");
        let queries = history.queries(&Filter::default(), None, 10).unwrap();
        assert_eq!(
            (&queries[0]["id"], &queries[1]["id"]),
            (&json!(2), &json!(1))
        );
        let statistics = history.statistics_at(at(2), 1, 10).unwrap();
        assert_eq!(statistics["total"]["queries"], 2);
        assert_eq!(statistics["top"]["names"][0]["count"], 2);
    }

    #[test]
    fn size_is_limited() {
        let mut table = Table::default();
        for number in 0..10_000 {
            table.count("often", Duration::ZERO);
            table.count(&number.to_string(), Duration::ZERO);
            assert!(table.0.len() <= 2 * MAX_ROWS);
        }
        assert_eq!(table.top(1)[0]["count"], 10_000);

        let kept = Kept::new("size");
        let history = kept.open(1000);
        let count = |what: &str| -> i64 {
            let database = history.database.lock().unwrap();
            let select = format!("SELECT count(*) FROM {what}");
            database.query_row(&select, [], |row| row.get(0)).unwrap()
        };
        // Different names in each period of an hour
        for period in 0..6 {
            allow(&history, period * PERIOD, "often.");
            allow(&history, period * PERIOD, "often.");
            for number in 0..900 {
                allow(&history, period * PERIOD, &format!("{period}-{number}."));
            }
            history.save(i64::MAX).unwrap();
        }
        assert_eq!(count("queries"), 1000);
        assert_eq!(count("top WHERE kind = 'names' AND length = 3600"), 1000);
        let statistics = history.statistics_at(at(3600), 72, 1).unwrap();
        assert_eq!(statistics["top"]["names"][0]["count"], 12);

        for day in 1..50 {
            allow(&history, day * 24 * HOUR, "a.");
            history.save(i64::MAX).unwrap();
        }
        assert_eq!(count("minutes"), 31);
        assert_eq!(count("queries"), 31);
        assert_eq!(count("top WHERE kind = 'names' AND length = 600"), 2);
        assert_eq!(count("top WHERE kind = 'names' AND length = 3600"), 4);
        assert_eq!(count("top WHERE kind = 'names' AND length = 21600"), 31);
    }
}
