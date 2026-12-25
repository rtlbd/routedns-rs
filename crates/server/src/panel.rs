//! The API for a dashboard. It only reads.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use http_body_util::channel::{Channel, Sender};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_MAX_AGE,
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, ORIGIN, VARY,
};
use hyper::{HeaderMap, Method, Response, StatusCode, Uri};
use jiff::Timestamp;
use rdns_core::Status;
use rdns_core::metrics::Metrics;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use crate::VERSION;
use crate::admin::{is_same, json as json_response};
use crate::history::{Entry, Filter, History, MAX_HOURS};

const PREFIX: &str = "/api/v1/";
const MAX_QUERIES: usize = 1000;
const MAX_TOP: usize = 100;
/// Proxies close a connection when nothing comes for a while.
const HEARTBEAT: Duration = Duration::from_secs(15);

pub(crate) type Body = BoxBody<Bytes, Infallible>;

pub struct Panel {
    token: String,
    origins: Vec<HeaderValue>,
    pub(crate) history: Arc<History>,
    metrics: Arc<Metrics>,
    listeners: Vec<Endpoint>,
    upstreams: Vec<Endpoint>,
    started: (Timestamp, Instant),
}

/// Where this server takes queries, or sends them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub id: String,
    pub protocol: &'static str,
    pub address: String,
}

impl Panel {
    pub fn new(
        token: String,
        origins: Vec<HeaderValue>,
        history: Arc<History>,
        metrics: Arc<Metrics>,
        listeners: Vec<Endpoint>,
        upstreams: Vec<Endpoint>,
    ) -> Self {
        Self {
            token,
            origins,
            history,
            metrics,
            listeners,
            upstreams,
            started: (Timestamp::now(), Instant::now()),
        }
    }

    /// `None` if this path isn't one of the API.
    pub(crate) async fn respond(
        self: &Arc<Self>,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Option<Response<Body>> {
        let path = uri.path().strip_prefix(PREFIX)?;
        let origin = headers.get(ORIGIN);
        let origin = origin.filter(|origin| self.origins.contains(origin));
        // Browsers ask without the token whether they may send it.
        let is_preflight = method == Method::OPTIONS && origin.is_some();
        let mut response = if is_preflight {
            let mut response = Response::new(full(String::new()));
            *response.status_mut() = StatusCode::NO_CONTENT;
            let headers = response.headers_mut();
            let allowed = HeaderValue::from_static("authorization");
            headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, allowed);
            headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("7200"));
            response
        } else {
            self.authorized(method, path, uri, headers).await
        };
        if !self.origins.is_empty() {
            let headers = response.headers_mut();
            headers.insert(VARY, HeaderValue::from_static("origin"));
            if let Some(origin) = origin {
                headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
            }
        }
        Some(response)
    }

    async fn authorized(
        self: &Arc<Self>,
        method: &Method,
        path: &str,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Response<Body> {
        let error = |status, text: &str| json_response(status, &json!({ "error": text }));
        let token = headers.get(AUTHORIZATION).map(HeaderValue::as_bytes);
        let token = token.and_then(|value| value.strip_prefix(b"Bearer "));
        if !token.is_some_and(|token| is_same(token, self.token.as_bytes())) {
            error(StatusCode::UNAUTHORIZED, "wrong or missing token")
        } else if !matches!(
            path,
            "status" | "stats" | "queries" | "queries/live" | "upstreams"
        ) {
            error(StatusCode::NOT_FOUND, "not found")
        } else if method != Method::GET {
            error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        } else {
            match self.answer(path, uri.query().unwrap_or_default()).await {
                Ok(response) => response,
                Err(problem) => error(StatusCode::BAD_REQUEST, &format!("{problem:#}")),
            }
        }
    }

    async fn answer(self: &Arc<Self>, path: &str, query: &str) -> anyhow::Result<Response<Body>> {
        let parameters = Parameters::parse(path, query)?;
        if path == "queries/live" {
            return Ok(self.live(parameters.filter));
        }
        let (api, path) = (self.clone(), path.to_owned());
        // Looking through everything can take a while.
        let work = move || match path.as_str() {
            "status" => api.status(),
            "stats" => api.history.statistics(parameters.hours, parameters.top),
            "upstreams" => api.upstreams(),
            _ => api.queries(&parameters),
        };
        let body = tokio::task::spawn_blocking(work).await?;
        Ok(json_response(StatusCode::OK, &body))
    }

    fn status(&self) -> Value {
        let (since, started) = self.started;
        let listeners = self.listeners.iter().map(Endpoint::to_json);
        json!({
            "version": VERSION,
            "started": format!("{since:.0}"),
            "uptime_seconds": started.elapsed().as_secs(),
            "history": self.history.size(),
            "listeners": listeners.collect::<Vec<_>>(),
        })
    }

    fn queries(&self, parameters: &Parameters) -> Value {
        let Parameters {
            filter,
            before,
            limit,
            ..
        } = parameters;
        let mut found = self.history.queries(filter, *before, limit + 1);
        let has_more = found.len() > *limit;
        found.truncate(*limit);
        json!({
            "queries": found.iter().map(|entry| entry.to_json()).collect::<Vec<_>>(),
            // For the parameter `before`
            "next": found.last().filter(|_| has_more).map(|entry| entry.id()),
        })
    }

    fn upstreams(&self) -> Value {
        let metrics = self.metrics.to_json();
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

    /// Sends queries as they are answered, as server-sent events.
    fn live(&self, filter: Filter) -> Response<Body> {
        let (sender, body) = Channel::new(16);
        let entries = self.history.live();
        // Ends when the client leaves, or with the server.
        tokio::spawn(send_live(sender, entries, filter));
        let mut response = Response::new(body.boxed());
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

async fn send_live(
    mut sender: Sender<Bytes, Infallible>,
    mut entries: tokio::sync::broadcast::Receiver<Arc<Entry>>,
    filter: Filter,
) {
    // At once, so that the client knows that it is connected.
    let mut event = ": connected\n\n".to_owned();
    loop {
        if sender.send_data(event.into()).await.is_err() {
            return;
        }
        // Not only between events, or else a filter could keep it quiet.
        let next = async {
            loop {
                match entries.recv().await {
                    Ok(entry) if filter.matches(&entry) => {
                        let (id, data) = (entry.id(), entry.to_json());
                        return Some(format!("id: {id}\ndata: {data}\n\n"));
                    }
                    Ok(_) => {}
                    Err(RecvError::Lagged(count)) => {
                        return Some(format!("event: lost\ndata: {count}\n\n"));
                    }
                    Err(RecvError::Closed) => return None,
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

impl Endpoint {
    fn to_json(&self) -> Value {
        json!({ "id": self.id, "protocol": self.protocol, "address": self.address })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Parameters {
    filter: Filter,
    before: Option<u64>,
    limit: usize,
    hours: usize,
    top: usize,
}

impl Parameters {
    /// Parameters that would be ignored are errors.
    fn parse(path: &str, query: &str) -> anyhow::Result<Self> {
        let mut parameters = Self {
            filter: Filter::default(),
            before: None,
            limit: 100,
            hours: MAX_HOURS,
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
                ("stats", "hours") => parameters.hours = number(MAX_HOURS)?,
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

/// What browsers send as `Origin` for the pages of a website.
pub(crate) fn parse_origin(text: &str) -> anyhow::Result<HeaderValue> {
    let is_exact = |uri: &Uri| {
        let (scheme, authority) = (uri.scheme_str(), uri.authority());
        matches!(scheme, Some("http" | "https"))
            && authority.is_some_and(|authority| !authority.as_str().contains('@'))
            && uri.path() == "/"
            && !text.ends_with('/')
            && !text.contains(['?', '#'])
            && !text.contains(|c: char| c.is_ascii_uppercase())
    };
    ensure!(
        text.parse().as_ref().is_ok_and(is_exact),
        "{text:?} is not like \"https://panel.example.com\""
    );
    Ok(HeaderValue::from_str(text)?)
}

pub(crate) fn full(body: String) -> Body {
    Full::new(Bytes::from(body)).boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_origins() {
        for good in ["https://panel.example.com", "http://localhost:5173"] {
            assert_eq!(parse_origin(good).unwrap(), good);
        }
        for bad in [
            "",
            "*",
            "null",
            "panel.example.com",
            "https://panel.example.com/",
            "https://panel.example.com/a",
            "https://panel.example.com?a",
            "https://Panel.example.com",
            "https://a@panel.example.com",
            "ftp://panel.example.com",
        ] {
            assert!(parse_origin(bad).is_err(), "{bad}");
        }
    }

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
            ("queries/live", "limit=1"),
            ("stats", "hours=25"),
            ("stats", "hours=-1"),
            ("status", "a=b"),
        ] {
            assert!(parse(path, query).is_err(), "{path}?{query}");
        }
    }
}
