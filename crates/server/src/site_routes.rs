//! Which servers the SNI proxy uses for each name, as the admin API says.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use async_trait::async_trait;
use jiff::Timestamp;
use rdns_core::{Resolver, Service};
use rdns_groups::{Action, BdDomains, OwnNames};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tracing::warn;

use crate::alerts::{Check, Problem, REACH_ROUNDS, RouteCheck};
use crate::managed_lists::{ListError, checked_note, domain};
use crate::proxy::{DIRECT, NamePattern, Timeouts};
use crate::reload;
use crate::sni_proxy::{Balance, Names, Route, Server, Servers, Target};

const VERSION: u32 = 1;
const MAX_ROUTES: usize = 200;
const MAX_SERVERS: usize = 10;
/// How many servers are checked at the same time.
const AT_ONCE: usize = 50;
/// For servers that are given without a port.
const PORT: u16 = 443;
/// What the API shows instead of a user name and password.
const HIDDEN: &str = "***";
/// What alerts call this.
const ID: &str = "site-routes";

pub struct Options {
    pub file: PathBuf,
    /// Finds the address of a site that is reached directly.
    pub resolver: Arc<dyn Resolver>,
    /// Only names on this list are forwarded.
    pub domains: Arc<BdDomains>,
    /// And not what someone has blocked by hand.
    pub own_names: Arc<OwnNames>,
    pub interval: Duration,
}

/// A route as it is in the file, with the passwords.
#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    /// In lower case and ASCII, without `*.`.
    name: String,
    servers: Vec<String>,
    #[serde(default)]
    note: String,
    since: Option<Timestamp>,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    version: u32,
    routes: Vec<Saved>,
}

/// A route that the API shall add or change.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewRoute {
    name: String,
    /// The first one that works is used.
    servers: Vec<String>,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct Shown {
    /// Such as `*.a.example`, which includes `a.example` itself.
    pub name: String,
    pub servers: Vec<ShownServer>,
    pub note: String,
    pub since: Option<Timestamp>,
    /// Whether the name is on the list. Without that, the route has no effect.
    pub listed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct ShownServer {
    /// Without the login.
    pub server: String,
    /// `null` if it isn't known.
    pub up: Option<bool>,
    /// Whether new connections use it at the moment.
    pub current: bool,
    pub checked_at: Option<Timestamp>,
    /// How long it took to connect.
    pub ms: Option<u64>,
    pub error: Option<String>,
}

impl Shown {
    /// For the log.
    pub(crate) fn servers(&self) -> String {
        let servers = self.servers.iter().map(|server| server.server.as_str());
        servers.collect::<Vec<_>>().join(", ")
    }
}

pub(crate) struct SiteRoute {
    saved: Saved,
    pub(crate) route: Route,
    check: Arc<RouteCheck>,
}

impl SiteRoute {
    fn new(saved: Saved, resolver: &Arc<dyn Resolver>) -> anyhow::Result<Self> {
        ensure!(!saved.servers.is_empty(), "there are no servers");
        ensure!(
            saved.servers.len() <= MAX_SERVERS,
            "there can't be more than {MAX_SERVERS} servers"
        );
        let mut servers = Vec::new();
        for (index, text) in saved.servers.iter().enumerate() {
            let is_same = |other: &String| hidden(other) == hidden(text);
            let number = index + 1;
            ensure!(
                !saved.servers[..index].iter().any(is_same),
                "server {number} is there twice"
            );
            servers.push(match text.as_str() {
                DIRECT => Server::site(resolver.clone()),
                text => Server::parse(text).with_context(|| format!("server {number}"))?,
            });
        }
        let check = Arc::new(RouteCheck::new(ID, &format!("*.{}", saved.name)));
        let route = Route {
            names: Names::These(vec![NamePattern::Domain(saved.name.clone())]),
            target: Target::Servers(Servers::new(servers, Balance::FailBack, false)),
            log: true,
            check: Some(check.clone()),
        };
        Ok(Self {
            saved,
            route,
            check,
        })
    }

    fn servers(&self) -> &[Server] {
        match &self.route.target {
            Target::Servers(servers) => &servers.servers,
            Target::Site(_) => &[],
        }
    }

    async fn probe(&self, index: usize, pause: Duration) {
        let server = &self.servers()[index];
        let result = server.probe(PORT, &Timeouts::default(), pause).await;
        if let Some(result) = result {
            let label = server.address(PORT).to_string();
            self.check.note_server(&label, result.as_ref().map(|_| ()));
        }
    }
}

/// By their names, and whether the file is there but can't be used. Then it must
/// not be replaced.
#[derive(Default)]
struct State {
    routes: BTreeMap<String, Arc<SiteRoute>>,
    is_broken: bool,
}

/// It has no routes until this is started.
pub struct SiteRoutes {
    options: Options,
    state: RwLock<State>,
    /// Held while the file changes.
    changing: tokio::sync::Mutex<()>,
}

impl SiteRoutes {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            state: RwLock::default(),
            changing: tokio::sync::Mutex::default(),
        }
    }

    /// The route for a name in lower case. The closest one counts, so that a name
    /// can have other servers than those above it. The list and what is blocked
    /// still decide about whether it is forwarded at all.
    pub(crate) fn find(&self, name: &str) -> Option<Arc<SiteRoute>> {
        let route = {
            let state = self.state.read().unwrap();
            let mut above = std::iter::successors(Some(name), |name| Some(name.split_once('.')?.1));
            above.find_map(|name| state.routes.get(name).cloned())?
        };
        let is_blocked = matches!(self.options.own_names.find(name), Some((_, Action::Block)));
        (!is_blocked && self.options.domains.find(name).is_some()).then_some(route)
    }

    /// The same, but only what it is called.
    pub(crate) fn name_for(&self, name: &str) -> Option<String> {
        Some(format!("*.{}", self.find(name)?.saved.name))
    }

    pub(crate) fn list(&self) -> Result<Vec<Shown>, ListError> {
        self.read(|routes| routes.values().map(|route| self.show(route)).collect())
    }

    /// Adds the route of a name, or changes the one that is there. Then its
    /// servers are checked. One that doesn't work isn't an error, since it may
    /// just not be running yet.
    pub(crate) async fn set(&self, new: NewRoute) -> Result<Shown, ListError> {
        let name = domain(&new.name)?;
        let note = checked_note(&new.note)?;
        let _changing = self.changing.lock().await;
        let before = self.read(Clone::clone)?;
        if before.len() >= MAX_ROUTES && !before.contains_key(&name) {
            let text = format!("there can't be more than {MAX_ROUTES} routes");
            return Err(ListError::Invalid(text));
        }
        let servers = new.servers.iter().zip(1..).map(|(server, number)| {
            let server = with_login(server.trim(), &name, &before);
            server.ok_or_else(|| {
                let text = "write its user name and password again, since they aren't known";
                ListError::Invalid(format!("server {number}: {text}"))
            })
        });
        let saved = Saved {
            servers: servers.collect::<Result<_, _>>()?,
            name: name.clone(),
            note,
            since: Some(Timestamp::now()),
        };
        let route = SiteRoute::new(saved, &self.options.resolver);
        let route = route.map_err(|error| ListError::Invalid(format!("{error:#}")))?;
        let route = Arc::new(route);
        // Before clients depend on it.
        self.check_all(std::slice::from_ref(&route)).await;
        let mut routes = before;
        routes.insert(name, route.clone());
        self.save(routes).await?;
        Ok(self.show(&route))
    }

    pub(crate) async fn remove(&self, name: &str) -> Result<(), ListError> {
        let name = domain(name)?;
        let _changing = self.changing.lock().await;
        let mut routes = self.read(Clone::clone)?;
        if routes.remove(&name).is_none() {
            return Err(ListError::Missing);
        }
        self.save(routes).await
    }

    /// Finds out which servers work now.
    pub(crate) async fn check(&self) {
        let routes: Vec<_> = {
            let state = self.state.read().unwrap();
            state.routes.values().cloned().collect()
        };
        self.check_all(&routes).await;
    }

    async fn check_all(&self, routes: &[Arc<SiteRoute>]) {
        // Until the next check has told more.
        let pause = 2 * self.options.interval + Timeouts::default().connect;
        let mut checks = JoinSet::new();
        for route in routes {
            for index in 0..route.servers().len() {
                if checks.len() >= AT_ONCE {
                    checks.join_next().await;
                }
                let route = route.clone();
                checks.spawn(async move { route.probe(index, pause).await });
            }
        }
        while checks.join_next().await.is_some() {}
    }

    fn show(&self, route: &SiteRoute) -> Shown {
        let mut has_current = false;
        let servers = route.saved.servers.iter().zip(route.servers());
        let servers = servers.map(|(text, server)| {
            let status = server.status();
            // Without any, clients still try them all.
            let current = !has_current && status.up != Some(false);
            has_current |= current;
            ShownServer {
                server: hidden(text),
                up: status.up,
                current,
                checked_at: status.checked_at,
                ms: status.connected_in.map(|time| time.as_millis() as u64),
                error: status.error,
            }
        });
        Shown {
            name: format!("*.{}", route.saved.name),
            servers: servers.collect(),
            note: route.saved.note.clone(),
            since: route.saved.since,
            listed: self.options.domains.find(&route.saved.name).is_some(),
        }
    }

    /// Fails if the file is broken, since the answer would be misleading.
    fn read<R>(
        &self,
        f: impl FnOnce(&BTreeMap<String, Arc<SiteRoute>>) -> R,
    ) -> Result<R, ListError> {
        let state = self.state.read().unwrap();
        if state.is_broken {
            let file = self.options.file.display();
            let error = anyhow::anyhow!("{file} couldn't be read");
            return Err(ListError::Failed(error));
        }
        Ok(f(&state.routes))
    }

    /// Only while `changing` is held.
    async fn save(&self, routes: BTreeMap<String, Arc<SiteRoute>>) -> Result<(), ListError> {
        let file = File {
            version: VERSION,
            routes: routes.values().map(|route| route.saved.clone()).collect(),
        };
        let path = &self.options.file;
        let write = async {
            let text = serde_json::to_string_pretty(&file)?;
            reload::replace_secret(path, &(text + "\n")).await?;
            anyhow::Ok(())
        };
        let result = write.await;
        result
            .with_context(|| format!("writing {}", path.display()))
            .map_err(ListError::Failed)?;
        self.state.write().unwrap().routes = routes;
        Ok(())
    }

    async fn load(&self) -> anyhow::Result<BTreeMap<String, Arc<SiteRoute>>> {
        let text = match tokio::fs::read(&self.options.file).await {
            // It is only created with the first route.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            result => result?,
        };
        let file: File = serde_json::from_slice(&text)?;
        let version = file.version;
        ensure!(version == VERSION, "unsupported version {version}");
        let routes = file.routes.into_iter().map(|mut saved| {
            saved.name = domain(&saved.name)?;
            let name = saved.name.clone();
            let route = SiteRoute::new(saved, &self.options.resolver);
            let route = route.with_context(|| name.clone())?;
            Ok((name, Arc::new(route)))
        });
        routes.collect()
    }
}

/// `socks5://***@192.0.2.1:1080` for a server with a login.
fn hidden(server: &str) -> String {
    let address = |rest: &str| Some(rest.rsplit_once('@')?.1.to_owned());
    let shown = server.split_once("://").and_then(|(scheme, rest)| {
        let address = address(rest)?;
        Some(format!("{scheme}://{HIDDEN}@{address}"))
    });
    shown.unwrap_or_else(|| server.to_owned())
}

/// The server with its login, if it is one that `hidden` has returned. That is
/// the one it has in the route of this name, or else in another one. `None` if it
/// has none there.
fn with_login(
    server: &str,
    name: &str,
    routes: &BTreeMap<String, Arc<SiteRoute>>,
) -> Option<String> {
    let server = server.strip_suffix('/').unwrap_or(server);
    let is_hidden = |(_, rest): (&str, &str)| rest.starts_with(&format!("{HIDDEN}@"));
    if !server.split_once("://").is_some_and(is_hidden) {
        return Some(server.to_owned());
    }
    let routes = routes.get(name).into_iter().chain(routes.values());
    let mut known = routes.flat_map(|route| &route.saved.servers);
    known.find(|known| hidden(known) == server).cloned()
}

#[async_trait]
impl Service for SiteRoutes {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let state = match self.load().await {
            Ok(routes) => State {
                routes,
                is_broken: false,
            },
            Err(error) => {
                let file = self.options.file.display();
                warn!("only using the routes of the configuration: {file}: {error:#}");
                State {
                    routes: BTreeMap::new(),
                    is_broken: true,
                }
            }
        };
        *self.state.write().unwrap() = state;
        let interval = self.options.interval;
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            while let Some(this) = this.upgrade() {
                this.check().await;
                drop(this);
                tokio::time::sleep(interval).await;
            }
        });
        Ok(())
    }
}

impl Check for SiteRoutes {
    fn problems(&self) -> Vec<Problem> {
        let state = self.state.read().unwrap();
        if state.is_broken {
            let file = self.options.file.display();
            return vec![Problem {
                id: ID.into(),
                text: format!("The routes of the admin API are missing: {file} can't be read."),
            }];
        }
        let routes = state.routes.values();
        routes.flat_map(|route| route.check.problems()).collect()
    }

    fn rounds(&self) -> u32 {
        REACH_ROUNDS
    }

    fn is_unsure(&self, id: &str) -> bool {
        let state = self.state.read().unwrap();
        let mut routes = state.routes.values();
        routes.any(|route| {
            // Not for a server that isn't in the route anymore
            let is_there = match route.check.server_of(id).map(str::parse) {
                Some(Ok(label)) => {
                    let port = std::net::SocketAddr::port(&label);
                    route.servers().iter().any(|s| s.address(port) == label)
                }
                _ => true,
            };
            is_there && route.check.is_unsure(id)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::os::unix::fs::PermissionsExt;

    use rdns_groups::{BdTable, DropAll};
    use tokio::net::{TcpListener, TcpSocket};

    use super::*;
    use crate::managed_lists::testing::{Directory, until};
    use crate::proxy::Failure;

    fn options(directory: &Directory, listed: &[&str]) -> Options {
        let table = BdTable::default();
        table
            .own
            .replace(listed.iter().map(|&name| (name.into(), 0)));
        let domains = BdDomains::default();
        domains.replace(table);
        Options {
            file: directory.0.join("routes.json"),
            resolver: Arc::new(DropAll::new("drop")),
            domains: Arc::new(domains),
            own_names: Arc::default(),
            interval: Duration::from_millis(50),
        }
    }

    async fn start(options: Options) -> Arc<SiteRoutes> {
        let routes = Arc::new(SiteRoutes::new(options));
        routes.clone().start().await.unwrap();
        routes
    }

    fn new(name: &str, servers: &[&str]) -> NewRoute {
        NewRoute {
            name: name.into(),
            servers: servers.iter().map(ToString::to_string).collect(),
            note: String::new(),
        }
    }

    fn servers(shown: &Shown) -> Vec<(&str, Option<bool>, bool)> {
        let servers = shown.servers.iter();
        servers
            .map(|s| (s.server.as_str(), s.up, s.current))
            .collect()
    }

    /// Nobody answers there, and nobody else can get it.
    fn closed_port() -> (TcpSocket, SocketAddr) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let address = socket.local_addr().unwrap();
        (socket, address)
    }

    #[tokio::test]
    async fn the_closest_name_counts() {
        let directory = Directory::new("site-routes-names");
        let options = options(&directory, &["bank.example", "pay.example"]);
        let own_names = options.own_names.clone();
        let routes = start(options).await;
        for name in [
            "*.bank.example",
            "https://API.bank.example/x",
            "news.example",
        ] {
            routes.set(new(name, &["direct"])).await.unwrap();
        }
        for (name, expected) in [
            ("bank.example", Some("*.bank.example")),
            ("www.bank.example", Some("*.bank.example")),
            ("api.bank.example", Some("*.api.bank.example")),
            ("v1.api.bank.example", Some("*.api.bank.example")),
            ("mybank.example", None),
            // On the list, but the configuration decides
            ("pay.example", None),
            // A route alone doesn't open the proxy for a name.
            ("news.example", None),
        ] {
            assert_eq!(routes.name_for(name).as_deref(), expected, "{name}");
        }
        let listed = routes.list().unwrap();
        let listed = listed.iter().map(|r| (r.name.as_str(), r.listed));
        let expected = [
            ("*.api.bank.example", true),
            ("*.bank.example", true),
            ("*.news.example", false),
        ];
        assert_eq!(listed.collect::<Vec<_>>(), expected);

        own_names.replace([("api.bank.example".into(), Action::Block)]);
        assert_eq!(routes.name_for("api.bank.example"), None);
        assert!(routes.name_for("www.bank.example").is_some());

        routes.remove("*.api.bank.example").await.unwrap();
        own_names.replace([]);
        let found = routes.name_for("api.bank.example");
        assert_eq!(found.as_deref(), Some("*.bank.example"));
        let again = routes.remove("api.bank.example").await;
        assert!(matches!(again, Err(ListError::Missing)));
    }

    #[tokio::test]
    async fn passwords_stay_here() {
        const LOGIN: &str = "socks5://me:se@cret@127.0.0.1:1";
        const SHOWN: &str = "socks5://***@127.0.0.1:1";
        let directory = Directory::new("site-routes-passwords");
        let routes = start(options(&directory, &[])).await;
        let unknown = routes.set(new("a.example", &[SHOWN])).await.unwrap_err();
        assert!(unknown.to_string().contains("again"), "{unknown}");
        let shown = routes.set(new("a.example", &[LOGIN])).await.unwrap();
        assert_eq!(shown.servers(), SHOWN);

        // The panel sends back what it got, also for another name.
        routes
            .set(new("a.example", &["127.0.0.1:2", SHOWN]))
            .await
            .unwrap();
        routes.set(new("b.example", &[SHOWN])).await.unwrap();
        for other in ["http://***@127.0.0.1:1", "socks5://***@127.0.0.1:2"] {
            let error = routes.set(new("b.example", &[other])).await;
            assert!(matches!(error, Err(ListError::Invalid(_))), "{other}");
        }
        let text = serde_json::to_string(&routes.list().unwrap()).unwrap();
        assert!(!text.contains("cret"), "{text}");

        let file = directory.0.join("routes.json");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // After a restart
        let routes = start(options(&directory, &[])).await;
        let logins = |name: &str| {
            let state = routes.state.read().unwrap();
            state.routes[name].saved.servers.clone()
        };
        assert_eq!(logins("a.example"), ["127.0.0.1:2", LOGIN]);
        assert_eq!(logins("b.example"), [LOGIN]);
    }

    #[tokio::test]
    async fn rejects_mistakes() {
        let directory = Directory::new("site-routes-mistakes");
        let routes = start(options(&directory, &[])).await;
        for (name, servers, expected) in [
            ("com", &["direct"][..], "top-level domain"),
            ("a b", &["direct"], "isn't a name"),
            ("a.example", &[], "there are no servers"),
            ("a.example", &["direct"; 11], "more than 10"),
            (
                "a.example",
                &["direct", "direct"],
                "server 2 is there twice",
            ),
            (
                "a.example",
                &["direct", "b.example:443"],
                "server 2: must be",
            ),
            (
                "a.example",
                &["socks5://secret@127.0.0.1:1"],
                "server 1: a SOCKS5",
            ),
            (
                "a.example",
                &["http://a:secret@127.0.0.1:1", "http://b:secret@127.0.0.1:1"],
                "server 2 is there twice",
            ),
        ] {
            let error = routes.set(new(name, servers)).await.unwrap_err();
            let text = error.to_string();
            assert!(matches!(error, ListError::Invalid(_)), "{text}");
            assert!(text.contains(expected), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }
        assert!(routes.list().unwrap().is_empty());
        assert!(!directory.0.join("routes.json").exists());
    }

    #[tokio::test]
    async fn a_broken_file_stays() {
        let directory = Directory::new("site-routes-broken");
        let file = directory.0.join("routes.json");
        for text in ["{", r#"{"version": 2, "routes": []}"#] {
            std::fs::write(&file, text).unwrap();
            let routes = start(options(&directory, &["a.example"])).await;
            assert!(routes.list().is_err());
            assert!(routes.set(new("a.example", &["direct"])).await.is_err());
            assert_eq!(routes.name_for("a.example"), None);
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
            assert_eq!(routes.problems().len(), 1);
        }
    }

    #[tokio::test]
    async fn finds_out_what_works() {
        let directory = Directory::new("site-routes-checks");
        let routes = start(options(&directory, &["a.example"])).await;
        let (reserved, first) = closed_port();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = (first.to_string(), second.local_addr().unwrap().to_string());
        let shown = routes.set(new("a.example", &[&a, &b, "direct"])).await;
        let shown = shown.unwrap();
        let expected = [
            (a.as_str(), Some(false), false),
            (b.as_str(), Some(true), true),
            ("direct", None, false),
        ];
        assert_eq!(servers(&shown), expected);
        assert!(shown.servers[0].error.is_some() && shown.servers[0].ms.is_none());
        assert!(shown.servers[1].error.is_none() && shown.servers[1].ms.is_some());
        until(|| !routes.problems().is_empty()).await;
        let problem = routes.problems().remove(0);
        let expected = format!("The server {a} of the route \"*.a.example\" of \"site-routes\"");
        assert!(problem.text.contains(&expected), "{}", problem.text);
        assert!(routes.is_unsure(&problem.id));

        // It works again, without any client.
        let first = reserved.listen(100).unwrap();
        until(|| servers(&routes.list().unwrap()[0])[0].2).await;
        assert!(routes.problems().is_empty() && !routes.is_unsure(&problem.id));

        // Without any of them, the site itself is left.
        drop((first, second));
        until(|| servers(&routes.list().unwrap()[0])[2].2).await;
        until(|| routes.problems().len() == 2).await;
        // An alert is over if the server isn't used anymore.
        routes.set(new("a.example", &["direct"])).await.unwrap();
        assert!(routes.problems().is_empty() && !routes.is_unsure(&problem.id));
    }

    /// It accepts connections, but not the login. Only clients notice that.
    #[tokio::test]
    async fn a_check_doesnt_hide_a_wrong_login() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Ok((mut stream, _)) = proxy.accept().await {
                let _ = stream.write_all(&[5, 0xff]).await;
            }
        });
        let server = Server::parse(&format!("socks5://{address}")).unwrap();
        let (timeouts, pause) = (Timeouts::default(), Duration::from_secs(60));
        assert!(server.probe(443, &timeouts, pause).await.unwrap().is_ok());
        assert_eq!(server.status().up, Some(true));
        let result = server.connect(Some("a.example"), 443, &timeouts).await;
        assert!(matches!(result, Err(Failure::Login)));
        assert!(server.probe(443, &timeouts, pause).await.is_none());
        let status = server.status();
        assert_eq!(status.up, Some(false));
        assert!(status.error.unwrap().contains("password"));
    }
}
