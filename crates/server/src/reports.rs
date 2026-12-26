//! What the admin API says about queries, listeners and upstream servers.

use std::convert::Infallible;
use std::fmt::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use http_body_util::BodyExt;
use http_body_util::channel::{Channel, Sender};
use hyper::Response;
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use rdns_core::Status;
use rdns_core::metrics::Metrics;
use serde_json::{Value, json};

use crate::admin::Body;
use crate::history::{Batch, DAYS, Filter, History, Live, MAX_HOURS};
use crate::machine::Machine;
use crate::panel::Session;

const MAX_QUERIES: usize = 1000;
const MAX_TOP: usize = 100;
/// Proxies close a connection when nothing comes for a while.
const HEARTBEAT: Duration = Duration::from_secs(15);
/// How many live queries are sent at once, about ten times a second. Nobody can
/// read more, and showing them would keep a browser busy.
const MAX_LIVE: usize = 100;

/// Where this server takes queries, or sends them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub id: String,
    pub protocol: &'static str,
    pub address: String,
}

/// What the API can tell, besides what is in [`crate::control`].
#[derive(Clone, Default)]
pub struct Reports {
    pub history: Option<Arc<History>>,
    pub machine: Option<Arc<Machine>>,
    pub listeners: Arc<[Endpoint]>,
    pub upstreams: Arc<[Endpoint]>,
}

impl Reports {
    pub(crate) fn listeners(&self) -> Value {
        self.listeners.iter().map(Endpoint::to_json).collect()
    }

    pub(crate) fn limits(&self) -> Option<Value> {
        let history = self.history.as_ref()?;
        Some(json!({ "queries": history.size(), "days": DAYS }))
    }

    pub(crate) fn upstreams(&self, metrics: &Metrics) -> Value {
        let metrics = metrics.to_json();
        let upstreams = self.upstreams.iter().map(|upstream| {
            let metric = |name| metrics[format!("routedns.client.{}.{name}", upstream.id)].clone();
            let mut upstream = upstream.to_json();
            upstream["queries"] = metric("query");
            upstream["responses"] = metric("response");
            upstream["errors"] = metric("error");
            upstream
        });
        json!({ "upstreams": upstreams.collect::<Vec<_>>() })
    }
}

pub(crate) fn queries(history: &History, parameters: &Parameters) -> anyhow::Result<Value> {
    let Parameters {
        filter,
        before,
        limit,
        ..
    } = parameters;
    let mut found = history.queries(filter, *before, limit + 1)?;
    let has_more = found.len() > *limit;
    found.truncate(*limit);
    // For the parameter `before`
    let next = found
        .last()
        .filter(|_| has_more)
        .map(|query| query["id"].clone());
    Ok(json!({ "queries": found, "next": next }))
}

/// Sends queries as they are answered, as server-sent events. Without a
/// session, the client has a key.
pub(crate) fn live(history: &History, filter: Filter, session: Option<Session>) -> Response<Body> {
    let (sender, body) = Channel::new(16);
    let entries = history.live();
    // Ends when the client leaves, or with the server.
    tokio::spawn(send_live(sender, entries, filter, session));
    let mut response = Response::new(body.boxed());
    let content_type = HeaderValue::from_static("text/event-stream");
    response.headers_mut().insert(CONTENT_TYPE, content_type);
    response
}

async fn send_live(
    mut sender: Sender<Bytes, Infallible>,
    mut entries: Live,
    filter: Filter,
    session: Option<Session>,
) {
    // At once, so that the client knows that it is connected.
    let mut event = ": connected\n\n".to_owned();
    let mut checked = Instant::now();
    loop {
        // Someone may have signed out in the meantime.
        if let Some(session) = &session
            && checked.elapsed() >= HEARTBEAT
        {
            if !session.is_valid().await {
                return;
            }
            checked = Instant::now();
        }
        if sender.send_data(event.into()).await.is_err() {
            return;
        }
        // Not only between events, or else a filter could keep it quiet.
        let next = async {
            loop {
                let (missed, batch) = entries.next().await?;
                let events = live_events(missed, &batch, &filter);
                if !events.is_empty() {
                    return Some(events);
                }
            }
        };
        event = match tokio::time::timeout(HEARTBEAT, next).await {
            Ok(Some(event)) => event,
            Ok(None) => return,
            Err(_) => ": nothing new\n\n".to_owned(),
        };
    }
}

/// The latest of the queries that match, and how many others there were.
pub(crate) fn live_events(missed: u64, batch: &Batch, filter: &Filter) -> String {
    let found: Vec<_> = batch.iter().filter(|entry| filter.matches(entry)).collect();
    let (skipped, shown) = found.split_at(found.len().saturating_sub(MAX_LIVE));
    let lost = missed + skipped.len() as u64;
    let mut events = String::new();
    if lost > 0 {
        events = format!("event: lost\ndata: {lost}\n\n");
    }
    for entry in shown {
        let (id, data) = (entry.id(), entry.to_json());
        let _ = write!(events, "id: {id}\ndata: {data}\n\n");
    }
    events
}

impl Endpoint {
    fn to_json(&self) -> Value {
        json!({ "id": self.id, "protocol": self.protocol, "address": self.address })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parameters {
    pub(crate) filter: Filter,
    before: Option<u64>,
    limit: usize,
    pub(crate) hours: usize,
    pub(crate) top: usize,
}

impl Parameters {
    /// Parameters that would be ignored are errors.
    pub(crate) fn parse(path: &str, query: &str) -> anyhow::Result<Self> {
        let mut parameters = Self {
            filter: Filter::default(),
            before: None,
            limit: 100,
            hours: 24,
            top: 10,
        };
        let filter = &mut parameters.filter;
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            let context = || format!("invalid {name}: {value:?}");
            let number = |max| {
                let number = value.parse().with_context(context)?;
                ensure!((1..=max).contains(&number), "{name} must be 1 to {max}");
                anyhow::Ok(number)
            };
            match (path, &*name) {
                ("stats" | "system", "hours") => parameters.hours = number(MAX_HOURS)?,
                ("stats", "top") => parameters.top = number(MAX_TOP)?,
                ("queries", "limit") => parameters.limit = number(MAX_QUERIES)?,
                ("queries", "before") => {
                    parameters.before = Some(value.parse().with_context(context)?);
                }
                ("queries" | "queries/live", "name") => filter.name = Some(value.into()),
                ("queries" | "queries/live", "tenant") => filter.tenant = Some(value.into()),
                ("queries" | "queries/live", "type") => filter.record_type = Some(value.into()),
                ("queries" | "queries/live", "client") => {
                    filter.client = Some(value.parse().with_context(context)?);
                }
                ("queries" | "queries/live", "status") => {
                    use Status::{Allowed, Blocked, Error, RateLimited};
                    let all = [Allowed, Blocked, RateLimited, Error];
                    let status = all.into_iter().find(|status| status.as_str() == value);
                    filter.status = Some(status.with_context(context)?);
                }
                _ => bail!("unknown parameter {name:?}"),
            }
        }
        Ok(parameters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_parameters() {
        let parse = |path, query| Parameters::parse(path, query);
        let all = "name=a%2Eb&client=2001:db8::1&tenant=t&type=AAAA&status=rate_limited";
        let query = format!("{all}&limit=5&before=7");
        let parameters = parse("queries", &query).unwrap();
        assert_eq!((parameters.limit, parameters.before), (5, Some(7)));
        let filter = Filter {
            name: Some("a.b".into()),
            client: Some("2001:db8::1".parse().unwrap()),
            tenant: Some("t".into()),
            record_type: Some("AAAA".into()),
            status: Some(Status::RateLimited),
        };
        assert_eq!(parameters.filter, filter);
        assert_eq!(parse("queries/live", all).unwrap().filter, filter);
        let parameters = parse("stats", "hours=1&top=100").unwrap();
        assert_eq!((parameters.hours, parameters.top), (1, 100));
        for (path, query) in [
            ("queries", "limit=0"),
            ("queries", "limit=1001"),
            ("queries", "client=a"),
            ("queries", "status=ok"),
            ("queries", "hours=1"),
            ("system", "top=1"),
            ("queries/live", "limit=1"),
            ("stats", "hours=721"),
            ("stats", "hours=-1"),
            ("stats", "a=b"),
        ] {
            assert!(parse(path, query).is_err(), "{path}?{query}");
        }
    }
}
