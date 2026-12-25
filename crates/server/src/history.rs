//! The last queries and statistics about them, for the API. Everything is in
//! memory, limited in size, and gone after a restart.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::Message;
use jiff::Timestamp;
use rdns_core::{Answer, ClientInfo, Notes, ResolveError, Status, rcode_name};
use rdns_groups::answer_texts;
use serde_json::{Map, Value, json};
use tokio::sync::broadcast;

/// The length of the periods that the statistics consist of.
const MINUTES: usize = 10;
const PERIOD: i64 = MINUTES as i64 * 60;
pub const MAX_HOURS: usize = 24;
/// The current period is only a part of one.
const MAX_PERIODS: usize = MAX_HOURS * 60 / MINUTES + 1;
/// How many entries each table keeps for each period. While it fills up it can
/// have twice as many. Clients can ask for any number of names.
const MAX_ROWS: usize = 500;
/// Queries that a slow reader of the live queries can be behind.
const LIVE_QUEUE: usize = 1024;
/// More answers of a query aren't kept.
const MAX_ANSWERS: usize = 20;

pub struct Entry {
    id: u64,
    time: Timestamp,
    client: IpAddr,
    tenant: String,
    listener: Arc<str>,
    /// In lower case and without the dot at the end, except for the root.
    name: String,
    record_type: String,
    /// Empty if there was no response.
    rcode: &'static str,
    status: Status,
    elapsed: Duration,
    answers: Vec<String>,
    notes: Notes,
}

impl Entry {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn to_json(&self) -> Value {
        let notes = &self.notes;
        json!({
            "id": self.id,
            "time": format!("{:.3}", self.time),
            "client": self.client,
            "tenant": text(&self.tenant),
            "listener": *self.listener,
            "name": self.name,
            "type": self.record_type,
            "rcode": text(self.rcode),
            "status": self.status.as_str(),
            "elapsed_ms": milliseconds(self.elapsed),
            "answers": self.answers,
            "cached": notes.cached,
            "rule": notes.rule.as_ref().map(|rule| json!({
                "group": rule.group,
                "list": text(&rule.list),
                "rule": text(&rule.rule),
            })),
            "upstream": notes.upstream.as_ref().map(|upstream| json!({
                "id": upstream.id,
                "elapsed_ms": milliseconds(upstream.elapsed),
            })),
        })
    }
}

/// `null` instead of an empty text.
fn text(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

fn milliseconds(duration: Duration) -> f64 {
    duration.as_micros() as f64 / 1000.0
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
            && is(&self.tenant, &entry.tenant)
            && is(&self.record_type, &entry.record_type)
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

    fn add(&mut self, other: &Self) {
        for (value, row) in &other.0 {
            // Most values are in several periods, so this saves copies.
            if let Some(sum) = self.0.get_mut(value) {
                sum.count += row.count;
                sum.elapsed += row.elapsed;
            } else {
                self.0.insert(value.clone(), *row);
            }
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
        count(Top::Clients, &entry.client.to_string(), entry.elapsed);
        count(Top::Tenants, &entry.tenant, entry.elapsed);
        count(Top::Types, &entry.record_type, entry.elapsed);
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
    size: usize,
    state: Mutex<State>,
    live: broadcast::Sender<Arc<Entry>>,
}

#[derive(Default)]
struct State {
    last_id: u64,
    /// The oldest first, like the periods.
    entries: VecDeque<Arc<Entry>>,
    /// Shared, so that queries needn't wait while they are evaluated.
    periods: VecDeque<Arc<Period>>,
}

impl History {
    pub fn new(size: usize) -> Self {
        Self {
            size,
            state: Mutex::default(),
            live: broadcast::Sender::new(LIVE_QUEUE),
        }
    }

    pub fn size(&self) -> usize {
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
        let notes = client.trace.notes();
        let message = result.as_ref().ok().and_then(Answer::message);
        let (name, record_type) = query.queries.first().map_or_else(Default::default, |q| {
            let mut name = q.name().to_ascii().to_ascii_lowercase();
            if name.len() > 1 {
                name.truncate(name.trim_end_matches('.').len());
            }
            (name, q.query_type().to_string())
        });
        let mut answers = message.map(answer_texts).unwrap_or_default();
        answers.truncate(MAX_ANSWERS);
        let mut entry = Entry {
            id: 0,
            time,
            client: client.source_ip,
            tenant: client
                .tenant
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            listener: client.listener.clone(),
            name,
            record_type,
            rcode: message.map_or("", |m| rcode_name(m.metadata.response_code)),
            status: Status::new(result, &notes),
            elapsed,
            answers,
            notes,
        };

        let mut state = self.state.lock().unwrap();
        state.last_id += 1;
        entry.id = state.last_id;
        let start = time.as_second().div_euclid(PERIOD) * PERIOD;
        if state.periods.back().is_none_or(|last| last.start < start) {
            state.periods.push_back(Arc::new(Period {
                start,
                ..Period::default()
            }));
            if state.periods.len() > MAX_PERIODS {
                state.periods.pop_front();
            }
        }
        let period = state.periods.back_mut().expect("there is one now");
        Arc::make_mut(period).count(&entry);
        let entry = Arc::new(entry);
        if state.entries.len() >= self.size {
            state.entries.pop_front();
        }
        state.entries.push_back(entry.clone());
        // Inside the lock, so that they are in order. Fails without readers.
        let _ = self.live.send(entry);
    }

    /// Queries from now on.
    pub fn live(&self) -> broadcast::Receiver<Arc<Entry>> {
        self.live.subscribe()
    }

    /// The latest queries first, those with an ID below `before`.
    pub fn queries(&self, filter: &Filter, before: Option<u64>, limit: usize) -> Vec<Arc<Entry>> {
        // Looking at all of them takes too long to let queries wait.
        let entries = self.state.lock().unwrap().entries.clone();
        let entries = entries.into_iter().rev();
        entries
            .filter(|entry| before.is_none_or(|id| entry.id < id) && filter.matches(entry))
            .take(limit)
            .collect()
    }

    /// Statistics for the last hours, with the `limit` most frequent values of
    /// each kind. They start with a whole period of ten minutes.
    pub fn statistics(&self, hours: usize, limit: usize) -> Value {
        self.statistics_at(Timestamp::now(), hours, limit)
    }

    fn statistics_at(&self, now: Timestamp, hours: usize, limit: usize) -> Value {
        let now = now.as_second();
        let from = (now - hours as i64 * 3600).div_euclid(PERIOD) * PERIOD;
        let periods = self.state.lock().unwrap().periods.clone();
        let mut by_start: HashMap<_, _> = periods.iter().map(|p| (p.start, p)).collect();
        // A point for each minute is only useful for a short time.
        let is_fine = hours <= 2;
        let mut total = Counts::default();
        let mut tables: [Table; TABLES.len()] = Default::default();
        let mut series = Vec::new();
        for start in (from..=now).step_by(PERIOD as usize) {
            let mut minutes = [Counts::default(); MINUTES];
            if let Some(period) = by_start.remove(&start) {
                minutes = period.minutes;
                for (sum, table) in tables.iter_mut().zip(&period.tables) {
                    sum.add(table);
                }
            }
            let mut sum = Counts::default();
            for (at, counts) in (start..).step_by(60).zip(&minutes) {
                sum.add(counts);
                if is_fine && at <= now {
                    series.push(point(at, *counts));
                }
            }
            if !is_fine {
                series.push(point(start, sum));
            }
            total.add(&sum);
        }
        let top = TABLES.iter().zip(&tables);
        let top = top.map(|(name, table)| ((*name).to_owned(), table.top(limit)));
        json!({
            "from": time(from),
            "to": time(now),
            "step_seconds": if is_fine { 60 } else { PERIOD },
            "total": total.to_json(),
            "series": series,
            "top": Map::from_iter(top),
        })
    }
}

fn point(start: i64, counts: Counts) -> Value {
    let mut point = counts.to_json();
    point.insert("time".into(), time(start));
    Value::Object(point)
}

fn time(second: i64) -> Value {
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

    #[test]
    fn finds_queries() {
        let history = History::new(3);
        let mut live = history.live();
        allow(&history, 0, "gone.example.");
        allow(&history, 1, "WWW.example.");
        block(&history, 2, "ads.example.");
        allow(&history, 3, ".");
        let ids = |filter: Filter, before, limit| -> Vec<u64> {
            let found = history.queries(&filter, before, limit);
            found.iter().map(|entry| entry.id()).collect()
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

        assert_eq!(live.try_recv().unwrap().id(), 1);
        assert_eq!(live.len(), 3);
        let entry = history.queries(&name("ads"), None, 1)[0].to_json();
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

    #[test]
    fn counts_by_time() {
        let history = History::new(1);
        allow(&history, 0, "old.example.");
        allow(&history, 3600, "a.example.");
        allow(&history, 3601, "A.example.");
        block(&history, 3660, "b.example.");
        // The clock was set back.
        block(&history, 3000, "b.example.");

        let statistics = history.statistics_at(at(3700), 1, 10);
        assert_eq!(statistics["from"], "2027-01-15T08:00:00Z");
        assert_eq!(statistics["total"]["queries"], 5);
        let statistics = history.statistics_at(at(4300), 1, 1);
        assert_eq!(statistics["from"], "2027-01-15T08:10:00Z");
        assert_eq!(statistics["step_seconds"], 60);
        let total = &statistics["total"];
        assert_eq!(
            (&total["queries"], &total["blocked"]),
            (&json!(4), &json!(2))
        );
        assert_eq!(total["average_ms"], 20.0);
        let series = statistics["series"].as_array().unwrap();
        assert_eq!(series.len(), 62);
        assert_eq!(series[50]["time"], "2027-01-15T09:00:00Z");
        assert_eq!(series[50]["queries"], 3);
        assert_eq!(series[51]["blocked"], 1);
        let top = &statistics["top"];
        let row = |value, count, average_ms: f64| json!([{ "value": value, "count": count, "average_ms": average_ms }]);
        assert_eq!(top["names"], row("a.example", 2, 30.0));
        assert_eq!(top["blocked_names"], row("b.example", 2, 10.0));
        assert_eq!(top["lists"], row("list", 2, 10.0));
        assert_eq!(top["upstreams"], row("up", 2, 20.0));
        assert_eq!(top["listeners"], row("l", 4, 20.0));

        let statistics = history.statistics_at(at(3700), 24, 10);
        assert_eq!(statistics["step_seconds"], 600);
        assert_eq!(statistics["series"].as_array().unwrap().len(), 145);
        assert_eq!(statistics["total"]["queries"], 5);
        // Later there is nothing left.
        let statistics = history.statistics_at(at(200_000), 24, 10);
        assert_eq!(statistics["total"]["queries"], 0);
        assert_eq!(statistics["total"]["average_ms"], Value::Null);
    }

    #[test]
    fn memory_is_limited() {
        let mut table = Table::default();
        for number in 0..10_000 {
            table.count("often", Duration::ZERO);
            table.count(&number.to_string(), Duration::ZERO);
            assert!(table.0.len() <= 2 * MAX_ROWS);
        }
        assert_eq!(table.top(1)[0]["count"], 10_000);

        let history = History::new(2);
        for hour in 0..100 {
            allow(&history, hour * 3600, "a.");
        }
        let state = history.state.lock().unwrap();
        assert_eq!((state.entries.len(), state.periods.len()), (2, 100));
        drop(state);
        for period in 0..200 {
            allow(&history, 360_000 + period * PERIOD, "a.");
        }
        assert_eq!(history.state.lock().unwrap().periods.len(), MAX_PERIODS);
    }
}
