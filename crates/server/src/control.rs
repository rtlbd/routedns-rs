//! The API of the admin panel, for listeners with `protocol = "admin"`.

use std::net::IpAddr;
use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, HeaderMap};
use hyper::http::request::Parts;
use hyper::{Method, Request, Response, StatusCode, Uri};
use jiff::{SignedDuration, Timestamp};
use rdns_core::TenantId;
use rdns_core::metrics::{Counter, Metrics};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::time::timeout;
use tracing::{info, warn};

use crate::admin::{Body, is_same};
use crate::alerts::Alerts;
use crate::bans::Bans;
use crate::bd_lists::BdLists;
use crate::device_lock::DeviceLock;
use crate::history::History;
use crate::links::{Contacts, LinkError, Links};
use crate::machine::Machine;
use crate::managed_lists::{Checked, ListError, ManagedLists};
use crate::panel::{Panel, Session};
use crate::passes::{Mode, Passes};
use crate::reports::{self, Parameters, Reports};
use crate::sessions::Sessions;
use crate::site_routes::SiteRoutes;
use crate::tenants::{Status, Tenants};

/// How the paths start.
pub(crate) const PREFIX: &str = "/api/v1/";
const MAX_BODY: usize = 16 << 10;
const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_REASON: usize = 200;
/// How long a pass is valid that someone gives to an address, in seconds.
const GUEST: u32 = 60 * 60;
const MAX_GUEST: u32 = 30 * 24 * 60 * 60;
/// Nobody can guess longer ones.
pub const MIN_KEY: usize = 32;

/// What the API can show and change.
pub struct Control {
    /// Allows everything, like a session of the panel.
    pub key: Option<String>,
    /// Doesn't allow changes.
    pub read_key: Option<String>,
    pub panel: Option<Arc<Panel>>,
    pub reports: Reports,
    pub tenants: Option<Arc<Tenants>>,
    pub bans: Option<Arc<Bans>>,
    pub lists: Option<Arc<ManagedLists>>,
    pub bd: Option<Arc<BdLists>>,
    pub device_lock: Option<Arc<DeviceLock>>,
    pub passes: Option<Arc<Passes>>,
    pub site_routes: Option<Arc<SiteRoutes>>,
    pub links: Option<Arc<Links>>,
    pub incoming: Arc<Contacts>,
    pub alerts: Option<Arc<Alerts>>,
    pub sessions: Arc<Sessions>,
    /// Whether customers use DNS here, and not only the proxy.
    pub serves_tenants: bool,
    pub metrics: Arc<Metrics>,
    pub started: Timestamp,
    /// Requests without a valid key.
    pub denied: Counter,
}

type Answer = Result<Value, (StatusCode, String)>;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewBan {
    #[serde(default)]
    reason: String,
    /// Without it, the ban doesn't end.
    seconds: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewGuest {
    #[serde(default)]
    note: String,
    seconds: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewLink {
    encrypted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewMode {
    mode: Mode,
}

pub(crate) fn error(status: StatusCode, text: &str) -> (StatusCode, String) {
    (status, text.to_owned())
}

fn failure(error: &anyhow::Error) -> (StatusCode, String) {
    warn!("the admin API can't make a change: {error:#}");
    (StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
}

fn parameters(path: &str, head: &Parts) -> Result<Parameters, (StatusCode, String)> {
    let parameters = Parameters::parse(path, head.uri.query().unwrap_or_default());
    parameters.map_err(|problem| (StatusCode::BAD_REQUEST, format!("{problem:#}")))
}

/// For what takes a while, since it reads a file.
async fn look_up(work: impl FnOnce() -> anyhow::Result<Value> + Send + 'static) -> Answer {
    let result = tokio::task::spawn_blocking(work).await;
    let result = result.map_err(anyhow::Error::from).flatten();
    result.map_err(|cause| {
        warn!("the admin API can't read the history: {cause:#}");
        error(StatusCode::INTERNAL_SERVER_ERROR, "can't read the history")
    })
}

fn link_failure(failure: LinkError) -> (StatusCode, String) {
    match failure {
        LinkError::Missing => error(StatusCode::NOT_FOUND, "no such link"),
        LinkError::NoSecret => {
            let text = "both servers need the same shared-secret first";
            error(StatusCode::CONFLICT, text)
        }
        LinkError::NoFile => {
            let text = "[links] needs a file, or else a restart undoes this";
            error(StatusCode::CONFLICT, text)
        }
        LinkError::Unavailable(reason) => {
            let text = format!("nothing was changed, since that doesn't work: {reason}");
            (StatusCode::BAD_GATEWAY, text)
        }
        LinkError::Failed(error) => self::failure(&error),
    }
}

/// Finishes what concerns the lists also if the client doesn't wait for it.
async fn finish<T: Send + 'static>(
    change: impl Future<Output = Result<T, ListError>> + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    let result = tokio::spawn(change).await;
    let result = result.unwrap_or_else(|error| Err(ListError::Failed(error.into())));
    result.map_err(|error| {
        let status = match &error {
            ListError::Missing => StatusCode::NOT_FOUND,
            ListError::Exists | ListError::Configured => StatusCode::CONFLICT,
            ListError::Invalid(_) => StatusCode::BAD_REQUEST,
            ListError::Unavailable(_) => StatusCode::BAD_GATEWAY,
            ListError::Failed(error) => return failure(error),
        };
        (status, error.to_string())
    })
}

impl Control {
    pub(crate) async fn respond(&self, request: Request<Incoming>, peer: IpAddr) -> Response<Body> {
        let (head, body) = request.into_parts();
        let panel = self.panel.as_ref();
        let preflight = panel.and_then(|panel| panel.preflight(&head.method, &head.headers));
        let mut response = if let Some(response) = preflight {
            response
        } else {
            let result = self.route(&head, body, peer).await;
            result.unwrap_or_else(|(status, text)| {
                crate::admin::json(status, &json!({ "error": text }))
            })
        };
        if let Some(panel) = panel {
            panel.allow(&head.headers, &mut response);
        }
        response
    }

    async fn route(
        &self,
        head: &Parts,
        body: Incoming,
        peer: IpAddr,
    ) -> Result<Response<Body>, (StatusCode, String)> {
        let path = head.uri.path().strip_prefix(PREFIX).unwrap_or_default();
        let ok = |body: &Value| crate::admin::json(StatusCode::OK, body);
        let method = head.method.as_str();
        let parts: Vec<_> = path.split('/').collect();
        if let (["login", rest @ ..], Some(panel)) = (parts.as_slice(), &self.panel) {
            let answer = panel.login(method, rest, body, peer).await?;
            return Ok(ok(&answer));
        }
        let session = self.authorize(&head.method, &head.headers).await?;
        if let (["account", rest @ ..], Some(panel)) = (parts.as_slice(), &self.panel) {
            let Some(session) = &session else {
                return Err(error(StatusCode::FORBIDDEN, "a key has no account"));
            };
            let answer = panel.account(method, rest, body, peer, session).await?;
            return Ok(ok(&answer));
        }
        if let ("GET", "queries/live") = (method, path) {
            let parameters = parameters(path, head)?;
            return Ok(reports::live(self.history()?, parameters.filter, session));
        }
        Ok(ok(&self.answer(head, body, peer).await?))
    }

    async fn answer(&self, head: &Parts, body: Incoming, peer: IpAddr) -> Answer {
        let path = head.uri.path().strip_prefix(PREFIX).unwrap_or_default();
        // Clients may encode the address in a path.
        let path = path.replace("%3A", ":").replace("%3a", ":");
        let path = path.replace("%2A", "*").replace("%2a", "*");
        let path: Vec<_> = path.split('/').collect();
        let change = |what: &str| info!(%peer, "admin API: {what}");
        let method = head.method.as_str();
        match (method, path.as_slice()) {
            ("GET", ["status"]) => Ok(self.status()),
            ("GET", ["stats"]) => {
                let (history, wanted) = (self.history()?.clone(), parameters("stats", head)?);
                look_up(move || history.statistics(wanted.hours, wanted.top)).await
            }
            ("GET", ["queries"]) => {
                let (history, wanted) = (self.history()?.clone(), parameters("queries", head)?);
                look_up(move || reports::queries(&history, &wanted)).await
            }
            ("GET", ["system"]) => {
                let machine = self.machine()?.clone();
                let hours = parameters("system", head)?.hours;
                let connections = self.sessions.count();
                let report = look_up(move || Ok(json!(machine.report(hours, connections)?)));
                let report = report.await?;
                if report.is_null() {
                    let text = "nothing is measured yet";
                    return Err(error(StatusCode::SERVICE_UNAVAILABLE, text));
                }
                Ok(report)
            }
            ("GET", ["upstreams"]) => Ok(self.reports.upstreams(&self.metrics)),
            ("GET", ["metrics"]) => Ok(self.metrics.to_json()),
            ("GET", ["tenants"]) => self.list_tenants(),
            ("POST", ["tenants", "refresh"]) => {
                change("refresh the tenants");
                let result = self.tenants()?.refresh().await;
                result.map_err(|error| (StatusCode::BAD_GATEWAY, format!("{error:#}")))?;
                Ok(json!({ "status": "ok" }))
            }
            ("GET", ["tenants", code]) => {
                let (tenant, status) = self.tenant(code)?;
                Ok(self.show(&tenant, status))
            }
            ("GET", ["tenants", code, "diagnose"]) => {
                self.tenants()?;
                let ip = parameter(&head.uri, "ip").map(|text| self::ip(&text));
                Ok(self.diagnose(&tenant_id(code)?, ip.transpose()?))
            }
            ("POST", ["tenants", code, action @ ("suspend" | "unsuspend")]) => {
                let suspend = *action == "suspend";
                let tenants = self.tenants()?;
                let tenant = if suspend {
                    self.tenant(code)?.0
                } else {
                    // It may have been removed from the list since.
                    tenant_id(code)?
                };
                let result = tenants.suspend(&tenant, suspend).await;
                result.map_err(|error| failure(&error))?;
                change(&format!("{action} tenant {}", tenant.as_str()));
                Ok(json!({ "code": tenant.as_str(), "status": tenants.status(&tenant).map(name) }))
            }
            ("DELETE", ["tenants", code, "devices"]) => {
                let (tenant, _) = self.tenant(code)?;
                let removed = self.devices()?.reset(&tenant).len();
                change(&format!("remove the devices of tenant {}", tenant.as_str()));
                Ok(json!({ "removed": removed }))
            }
            ("DELETE", ["tenants", code, "devices", id]) => {
                let (tenant, _) = self.tenant(code)?;
                if !self.devices()?.remove(&tenant, id) {
                    return Err(error(StatusCode::NOT_FOUND, "no such device"));
                }
                change(&format!("remove a device of tenant {}", tenant.as_str()));
                Ok(json!({ "removed": 1 }))
            }
            ("GET", ["bans"]) => self.list_bans(),
            ("PUT", ["bans", address]) => {
                let (bans, address) = (self.bans()?, ip(address)?);
                let ban = read_ban(body).await?;
                let duration = ban.seconds.map(|s| SignedDuration::from_secs(s.into()));
                let result = bans.ban(address, &ban.reason, duration).await;
                result.map_err(|error| failure(&error))?;
                change(&format!("ban {address}"));
                Ok(json!({ "ip": address, "banned": true }))
            }
            ("DELETE", ["bans", address]) => {
                let (bans, address) = (self.bans()?, ip(address)?);
                let result = bans.unban(address).await;
                result.map_err(|error| failure(&error))?;
                change(&format!("unban {address}"));
                Ok(json!({ "ip": address, "banned": false }))
            }
            ("GET", ["passes"]) => Ok(json!(self.passes()?.overview())),
            ("PATCH", ["passes"]) => {
                let passes = self.passes()?.clone();
                let NewMode { mode } = read(body).await?;
                if !passes.has_file() {
                    let text = "[passes] needs a file, or else a restart undoes this";
                    return Err(error(StatusCode::CONFLICT, text));
                }
                let changing = tokio::spawn(async move { passes.set_mode(mode).await });
                let result = changing.await.unwrap_or_else(|error| Err(error.into()));
                result.map_err(|error| failure(&error))?;
                change(&format!("subscribers: {mode:?}").to_lowercase());
                Ok(json!({ "mode": mode }))
            }
            ("PUT", ["passes", address]) => {
                let (passes, address) = (self.passes()?.clone(), ip(address)?);
                let guest = read_guest(body).await?;
                let duration = SignedDuration::from_secs(guest.seconds.unwrap_or(GUEST).into());
                let giving = async move { passes.invite(address, guest.note, duration).await };
                let result = tokio::spawn(giving).await;
                let result = result.unwrap_or_else(|error| Err(error.into()));
                let pass = result.map_err(|error| failure(&error))?;
                change(&format!("give {address} a pass until {}", pass.until));
                Ok(json!(pass))
            }
            ("DELETE", ["passes", address]) => {
                let (passes, address) = (self.passes()?.clone(), ip(address)?);
                let result = tokio::spawn(async move { passes.uninvite(address).await }).await;
                let result = result.unwrap_or_else(|error| Err(error.into()));
                if !result.map_err(|error| failure(&error))? {
                    let text = "nobody has given this address a pass. \
                                To stop a customer, suspend the tenant";
                    return Err(error(StatusCode::NOT_FOUND, text));
                }
                change(&format!("end the pass of {address}"));
                Ok(json!({ "removed": 1 }))
            }
            ("GET", ["links"]) => Ok(json!({
                "outgoing": self.links.as_ref().map(|links| links.list()).unwrap_or_default(),
                "incoming": self.incoming.list(),
            })),
            ("PATCH", ["links", id]) => {
                let missing = || error(StatusCode::NOT_FOUND, "[links] isn't configured");
                let links = self.links.clone().ok_or_else(missing)?;
                let (NewLink { encrypted }, owned) = (read(body).await?, (*id).to_owned());
                let changing = tokio::spawn(async move { links.encrypt(&owned, encrypted).await });
                let result = changing.await;
                let result = result.unwrap_or_else(|error| Err(LinkError::Failed(error.into())));
                let link = result.map_err(link_failure)?;
                change(&format!("link {id}, encrypted: {encrypted}"));
                Ok(json!(link))
            }
            ("GET", ["alerts"]) => Ok(self.alerts()?.overview()),
            ("POST", ["alerts", "test"]) => {
                let missing = || error(StatusCode::CONFLICT, "Telegram isn't configured");
                let result = self.alerts()?.test().await.ok_or_else(missing)?;
                result.map_err(|reason| (StatusCode::BAD_GATEWAY, reason))?;
                change("send a test message");
                Ok(json!({ "status": "ok" }))
            }
            ("GET", ["names"]) => {
                let lists = self.lists()?.clone();
                let names = finish(async move { lists.list_names() }).await?;
                Ok(json!({ "names": names }))
            }
            ("POST", ["names"]) => {
                let lists = self.lists()?.clone();
                let new = read(body).await?;
                let own = finish(async move { lists.set_name(new).await }).await?;
                change(&format!("{:?} {}", own.kind, own.name).to_lowercase());
                Ok(json!(own))
            }
            ("DELETE", ["names", name]) => {
                let (lists, owned) = (self.lists()?.clone(), (*name).to_owned());
                finish(async move { lists.remove_name(&owned).await }).await?;
                change(&format!("remove name {name}"));
                Ok(json!({ "removed": 1 }))
            }
            ("GET", ["check"]) => {
                let name = parameter(&head.uri, "name");
                self.check(name.unwrap_or_default()).await
            }
            ("GET", ["bd"]) => Ok(json!(self.bd()?.overview())),
            ("GET", ["bd", "names"]) => {
                let bd = self.bd()?.clone();
                let names = finish(async move { bd.list_names() }).await?;
                Ok(json!({ "names": names }))
            }
            ("POST", ["bd", "names"]) => {
                let bd = self.bd()?.clone();
                let new = read(body).await?;
                let name = finish(async move { bd.set_name(new).await }).await?;
                change(&format!("add {} to bd, route {}", name.name, name.route));
                Ok(json!(name))
            }
            ("DELETE", ["bd", "names", name]) => {
                let (bd, owned) = (self.bd()?.clone(), (*name).to_owned());
                finish(async move { bd.remove_name(&owned).await }).await?;
                change(&format!("remove {name} from bd"));
                Ok(json!({ "removed": 1 }))
            }
            ("GET", ["bd", "lists"]) => {
                let bd = self.bd()?.clone();
                let lists = finish(async move { bd.list() }).await?;
                Ok(json!({ "lists": lists }))
            }
            ("POST", ["bd", "lists"]) => {
                let bd = self.bd()?.clone();
                let new = read(body).await?;
                let list = finish(async move { bd.add(new).await }).await?;
                change(&format!(
                    "add list {:?} to bd, route {}",
                    list.name, list.route
                ));
                Ok(json!(list))
            }
            ("PATCH", ["bd", "lists", id]) => {
                let (bd, id) = (self.bd()?.clone(), (*id).to_owned());
                let new = read(body).await?;
                let list = finish(async move { bd.change(&id, new).await }).await?;
                let state = if list.enabled { "enabled" } else { "disabled" };
                let (name, route) = (&list.name, &list.route);
                change(&format!(
                    "change list {name:?} of bd, now {state}, route {route}"
                ));
                Ok(json!(list))
            }
            ("DELETE", ["bd", "lists", id]) => {
                let (bd, owned) = (self.bd()?.clone(), (*id).to_owned());
                finish(async move { bd.remove(&owned).await }).await?;
                change(&format!("remove list {id} of bd"));
                Ok(json!({ "removed": 1 }))
            }
            ("POST", ["bd", "lists", id, "refresh"]) => {
                let (bd, id) = (self.bd()?.clone(), (*id).to_owned());
                let list = finish(async move { bd.update(&id).await }).await?;
                change(&format!("refresh list {:?} of bd", list.name));
                Ok(json!(list))
            }
            ("GET", ["site-routes"]) => {
                let routes = self.site_routes()?.clone();
                let routes = finish(async move { routes.list() }).await?;
                Ok(json!({ "routes": routes }))
            }
            ("POST", ["site-routes"]) => {
                let routes = self.site_routes()?.clone();
                let new = read(body).await?;
                let route = finish(async move { routes.set(new).await }).await?;
                change(&format!("send {} through {}", route.name, route.servers()));
                Ok(json!(route))
            }
            ("DELETE", ["site-routes", name]) => {
                let (routes, owned) = (self.site_routes()?.clone(), (*name).to_owned());
                finish(async move { routes.remove(&owned).await }).await?;
                change(&format!("remove the route of {name}"));
                Ok(json!({ "removed": 1 }))
            }
            ("POST", ["site-routes", "check"]) => {
                let routes = self.site_routes()?.clone();
                let routes = finish(async move {
                    routes.check().await;
                    routes.list()
                });
                Ok(json!({ "routes": routes.await? }))
            }
            ("GET", ["lists"]) => {
                let lists = self.lists()?.clone();
                let lists = finish(async move { lists.list() }).await?;
                Ok(json!({ "lists": lists }))
            }
            ("POST", ["lists"]) => {
                let lists = self.lists()?.clone();
                let new = read(body).await?;
                let list = finish(async move { lists.add(new).await }).await?;
                change(&format!("add list {:?}", list.name));
                Ok(json!(list))
            }
            ("PATCH", ["lists", id]) => {
                let (lists, id) = (self.lists()?.clone(), (*id).to_owned());
                let new = read(body).await?;
                let list = finish(async move { lists.change(&id, new).await }).await?;
                let state = if list.enabled { "enabled" } else { "disabled" };
                change(&format!("change list {:?}, now {state}", list.name));
                Ok(json!(list))
            }
            ("DELETE", ["lists", id]) => {
                let (lists, owned) = (self.lists()?.clone(), (*id).to_owned());
                finish(async move { lists.remove(&owned).await }).await?;
                change(&format!("remove list {id}"));
                Ok(json!({ "removed": 1 }))
            }
            ("POST", ["lists", id, "refresh"]) => {
                let (lists, id) = (self.lists()?.clone(), (*id).to_owned());
                let list = finish(async move { lists.update(&id).await }).await?;
                change(&format!("refresh list {:?}", list.name));
                Ok(json!(list))
            }
            (
                _,
                [
                    "status" | "metrics" | "tenants" | "bans" | "lists" | "names" | "check" | "bd"
                    | "passes" | "links" | "alerts" | "stats" | "queries" | "upstreams" | "system"
                    | "site-routes",
                ]
                | ["queries", "live"]
                | [
                    "tenants" | "bans" | "lists" | "names" | "links" | "passes" | "site-routes",
                    _,
                ]
                | ["lists", _, "refresh"]
                | ["alerts", "test"]
                | ["bd", "names" | "lists"]
                | ["bd", "names" | "lists", _]
                | ["bd", "lists", _, "refresh"]
                | [
                    "tenants",
                    _,
                    "suspend" | "unsuspend" | "devices" | "diagnose",
                ]
                | ["tenants", _, "devices", _],
            ) => Err(error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")),
            _ => Err(error(StatusCode::NOT_FOUND, "not found")),
        }
    }

    /// The session, if it isn't a key.
    async fn authorize(
        &self,
        method: &Method,
        headers: &HeaderMap,
    ) -> Result<Option<Session>, (StatusCode, String)> {
        if let Some(panel) = &self.panel
            && let Some(token) = headers.get(AUTHORIZATION)
        {
            let token = token.to_str().ok();
            let token = token.and_then(|token| token.strip_prefix("Bearer "));
            let session = panel.session(token.unwrap_or_default());
            if session.is_valid().await {
                return Ok(Some(session));
            }
            return Err(error(StatusCode::UNAUTHORIZED, "not signed in"));
        }
        let given = headers.get("x-api-key").map(|key| key.as_bytes());
        let is_key = |key: &str| given.is_some_and(|given| is_same(given, key.as_bytes()));
        if self.key.as_deref().is_some_and(is_key) {
            return Ok(None);
        }
        if !self.read_key.as_deref().is_some_and(is_key) {
            self.denied.inc();
            return Err(error(StatusCode::UNAUTHORIZED, "the X-API-Key is wrong"));
        }
        if method != Method::GET {
            return Err(error(
                StatusCode::FORBIDDEN,
                "this key can't change anything",
            ));
        }
        Ok(None)
    }

    fn history(&self) -> Result<&Arc<History>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[panel] isn't configured");
        self.reports.history.as_ref().ok_or_else(missing)
    }

    fn machine(&self) -> Result<&Arc<Machine>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[panel] isn't configured");
        self.reports.machine.as_ref().ok_or_else(missing)
    }

    fn tenants(&self) -> Result<&Arc<Tenants>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[tenants] isn't configured");
        self.tenants.as_ref().ok_or_else(missing)
    }

    fn bans(&self) -> Result<&Arc<Bans>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[bans] isn't configured");
        self.bans.as_ref().ok_or_else(missing)
    }

    fn lists(&self) -> Result<&Arc<ManagedLists>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "no group has a lists-file");
        self.lists.as_ref().ok_or_else(missing)
    }

    fn bd(&self) -> Result<&Arc<BdLists>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "no group is a bd-domain-list");
        self.bd.as_ref().ok_or_else(missing)
    }

    fn site_routes(&self) -> Result<&Arc<SiteRoutes>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[site-routes] isn't configured");
        self.site_routes.as_ref().ok_or_else(missing)
    }

    /// What happens to a name, from both kinds of lists.
    async fn check(&self, name: String) -> Answer {
        let (lists, bd) = (self.lists.clone(), self.bd.clone());
        let site_routes = self.site_routes.clone();
        if bd.is_none() {
            self.lists()?;
        }
        finish(async move {
            let found = bd.as_ref().map(|bd| bd.check(&name)).transpose()?;
            let found = found.flatten();
            let mut checked = match lists {
                Some(lists) => lists.check(&name)?,
                None => Checked::nowhere(&name)?,
            };
            // Only names that someone has blocked by hand come before them.
            if found.is_some() && checked.by != Some("names") {
                checked = Checked::nowhere(&name)?;
                checked.by = Some("bd");
            }
            let site_route = site_routes.and_then(|routes| routes.name_for(&checked.name));
            Ok(json!({
                "name": checked.name,
                "blocked": checked.blocked,
                "by": checked.by,
                "list": checked.list,
                "rule": checked.rule,
                "bd": found,
                // The one of the SNI proxy, which counts instead of that in `bd`
                "site_route": site_route,
            }))
        })
        .await
    }

    fn devices(&self) -> Result<&Arc<DeviceLock>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[device-lock] isn't configured");
        self.device_lock.as_ref().ok_or_else(missing)
    }

    fn passes(&self) -> Result<&Arc<Passes>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "no SNI proxy has subscribers");
        self.passes.as_ref().ok_or_else(missing)
    }

    fn alerts(&self) -> Result<&Arc<Alerts>, (StatusCode, String)> {
        let missing = || error(StatusCode::NOT_FOUND, "[alerts] isn't configured");
        self.alerts.as_ref().ok_or_else(missing)
    }

    fn tenant(&self, code: &str) -> Result<(TenantId, Status), (StatusCode, String)> {
        let tenants = self.tenants()?;
        let tenant = tenant_id(code)?;
        let status = tenants.status(&tenant);
        let status = status.ok_or_else(|| error(StatusCode::NOT_FOUND, "no such tenant"))?;
        Ok((tenant, status))
    }

    fn status(&self) -> Value {
        let tenants = self.tenants.as_ref().map(|tenants| {
            let list = tenants.list();
            let count = |status| list.iter().filter(|(_, s)| *s == status).count();
            json!({
                "active": count(Status::Active),
                "inactive": count(Status::Inactive),
                "suspended": count(Status::Suspended),
            })
        });
        let metrics = self.metrics.to_json();
        let updated = metrics["routedns.tenants.source.updated"].as_i64();
        let updated = updated.filter(|time| *time > 0);
        let devices = self.device_lock.as_ref().map(|lock| {
            let (devices, ttl) = lock.limits();
            json!({ "devices": devices, "ttl": ttl.as_secs() })
        });
        json!({
            "version": crate::VERSION,
            "started_at": self.started,
            "listeners": self.reports.listeners(),
            // How many of the last queries are kept, and statistics for how long
            "history": self.reports.limits(),
            "connections": self.sessions.count(),
            "tenants": tenants,
            "tenants_updated_at": updated.and_then(|time| Timestamp::from_second(time).ok()),
            "bans": self.bans.as_ref().map(|bans| bans.list().len()),
            "device_lock": devices,
            "subscribers": self.passes.as_ref().map(|passes| passes.mode()),
            // For each file, the days until it expires.
            "certificates": metrics["routedns.certificate.days"],
        })
    }

    fn list_tenants(&self) -> Answer {
        let connections = self.sessions.count_by_tenant();
        let devices = self.device_lock.as_ref().map(|lock| lock.count());
        let tenants = self.tenants()?.list().into_iter().map(|(tenant, status)| {
            let devices = devices.as_ref();
            json!({
                "code": tenant.as_str(),
                "status": name(status),
                "connections": connections.get(&tenant).copied().unwrap_or_default(),
                "devices": devices.map(|d| d.get(&tenant).copied().unwrap_or_default()),
            })
        });
        Ok(json!({ "tenants": tenants.collect::<Vec<_>>() }))
    }

    fn show(&self, tenant: &TenantId, status: Status) -> Value {
        let sessions = self.sessions.of_tenant(tenant).into_iter();
        let connections = sessions.map(|session| {
            json!({
                "ip": session.address,
                "listener": *session.listener,
                "since": session.since,
            })
        });
        let devices = self.device_lock.as_ref().map(|lock| {
            let devices = lock.list(tenant).into_iter().map(|device| {
                json!({
                    "id": device.id,
                    "ip": device.address,
                    "connections": device.connections,
                    // `null` while it is connected.
                    "expires_in": device.expires_in.map(|time| time.as_secs()),
                })
            });
            devices.collect::<Vec<_>>()
        });
        json!({
            "code": tenant.as_str(),
            "status": name(status),
            "connections": connections.collect::<Vec<_>>(),
            "devices": devices,
        })
    }

    fn list_bans(&self) -> Answer {
        let bans = self.bans()?.list().into_iter().map(|(ip, ban)| {
            json!({
                "ip": ip,
                "reason": ban.reason,
                "banned_at": ban.since,
                "expires_at": ban.until,
            })
        });
        Ok(json!({ "bans": bans.collect::<Vec<_>>() }))
    }
}

pub(crate) fn name(status: Status) -> &'static str {
    match status {
        Status::Active => "active",
        Status::Inactive => "inactive",
        Status::Suspended => "suspended",
    }
}

/// The codes are written to a file, so only valid ones are accepted.
fn tenant_id(code: &str) -> Result<TenantId, (StatusCode, String)> {
    let code = code.to_ascii_lowercase();
    let is_valid = crate::tenants::is_code(&code);
    let tenant = TenantId::new(&code).filter(|_| is_valid);
    tenant.ok_or_else(|| error(StatusCode::NOT_FOUND, "no such tenant"))
}

/// The value after `?key=` or `&key=`.
fn parameter(uri: &Uri, key: &str) -> Option<String> {
    let mut query = form_urlencoded::parse(uri.query()?.as_bytes());
    query.find_map(|(k, value)| (k == key).then(|| value.into_owned()))
}

fn ip(text: &str) -> Result<IpAddr, (StatusCode, String)> {
    let address = text.parse::<IpAddr>();
    let address = address.map_err(|_| error(StatusCode::BAD_REQUEST, "not an IP address"))?;
    Ok(address.to_canonical())
}

async fn read_body(body: Incoming) -> Result<Bytes, (StatusCode, String)> {
    let body = timeout(BODY_TIMEOUT, Limited::new(body, MAX_BODY).collect()).await;
    let body = body.map_err(|_| error(StatusCode::REQUEST_TIMEOUT, "the body is missing"))?;
    let too_large = |_| error(StatusCode::PAYLOAD_TOO_LARGE, "can't read the body");
    Ok(body.map_err(too_large)?.to_bytes())
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, (StatusCode, String)> {
    let invalid = |error| (StatusCode::BAD_REQUEST, format!("invalid body: {error}"));
    serde_json::from_slice(body).map_err(invalid)
}

pub(crate) async fn read<T: DeserializeOwned>(body: Incoming) -> Result<T, (StatusCode, String)> {
    parse(&read_body(body).await?)
}

async fn read_guest(body: Incoming) -> Result<NewGuest, (StatusCode, String)> {
    let body = read_body(body).await?;
    if body.is_empty() {
        return Ok(NewGuest::default());
    }
    let guest: NewGuest = parse(&body)?;
    if guest.seconds.is_some_and(|s| !(1..=MAX_GUEST).contains(&s)) {
        let text = format!("seconds must be from 1 to {MAX_GUEST}");
        return Err((StatusCode::BAD_REQUEST, text));
    }
    if guest.note.chars().count() > MAX_REASON {
        return Err(error(StatusCode::BAD_REQUEST, "the note is too long"));
    }
    Ok(guest)
}

async fn read_ban(body: Incoming) -> Result<NewBan, (StatusCode, String)> {
    let invalid = |text: &str| error(StatusCode::BAD_REQUEST, text);
    let body = read_body(body).await?;
    if body.is_empty() {
        return Ok(NewBan::default());
    }
    let ban: NewBan = parse(&body)?;
    if ban.seconds == Some(0) {
        return Err(invalid("seconds must not be 0"));
    }
    if ban.reason.chars().count() > MAX_REASON {
        return Err(invalid("the reason is too long"));
    }
    Ok(ban)
}
