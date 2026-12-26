//! Lets people use the admin API from the website of the panel: who may sign
//! in, and what browsers need for it.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::ensure;
use async_trait::async_trait;
use hyper::body::Incoming;
use hyper::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, HeaderMap, HeaderValue, ORIGIN, VARY,
};
use hyper::{Method, Response, StatusCode, Uri};
use rdns_core::Service;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use crate::accounts::{Accounts, Refusal};
use crate::admin::{Body, full};
use crate::control::{error, read};

pub struct Panel {
    /// Its websites
    origins: Vec<HeaderValue>,
    accounts: Arc<Accounts>,
    /// Hashing a password takes a lot of memory, so only one at a time.
    turn: Semaphore,
}

/// Someone who is signed in.
#[derive(Clone)]
pub(crate) struct Session {
    panel: Arc<Panel>,
    token: Arc<str>,
}

impl Session {
    pub(crate) async fn is_valid(&self) -> bool {
        let (accounts, token) = (self.panel.accounts.clone(), self.token.clone());
        let check = tokio::task::spawn_blocking(move || accounts.is_session(&token)).await;
        let result = check.map_err(anyhow::Error::from).flatten();
        result.unwrap_or_else(|error| {
            warn!("can't check who is signed in: {error:#}");
            false
        })
    }
}

type Answer = Result<Value, (StatusCode, String)>;

impl Panel {
    pub fn new(origins: Vec<HeaderValue>, accounts: Accounts) -> Self {
        Self {
            origins,
            accounts: Arc::new(accounts),
            turn: Semaphore::new(1),
        }
    }

    pub(crate) fn session(self: &Arc<Self>, token: &str) -> Session {
        Session {
            panel: self.clone(),
            token: token.into(),
        }
    }

    /// The answer if a browser asks whether it may send a request.
    pub(crate) fn preflight(&self, method: &Method, headers: &HeaderMap) -> Option<Response<Body>> {
        self.origin(headers).filter(|_| method == Method::OPTIONS)?;
        let mut response = Response::new(full(String::new()));
        *response.status_mut() = StatusCode::NO_CONTENT;
        for (name, value) in [
            (ACCESS_CONTROL_ALLOW_HEADERS, "authorization, content-type"),
            (
                ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, PUT, PATCH, DELETE",
            ),
            (ACCESS_CONTROL_MAX_AGE, "7200"),
        ] {
            let value = HeaderValue::from_static(value);
            response.headers_mut().insert(name, value);
        }
        Some(response)
    }

    /// Lets the pages of the panel see the response.
    pub(crate) fn allow(&self, request: &HeaderMap, response: &mut Response<Body>) {
        let headers = response.headers_mut();
        headers.insert(VARY, HeaderValue::from_static("origin"));
        if let Some(origin) = self.origin(request) {
            headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        }
    }

    fn origin<'a>(&self, headers: &'a HeaderMap) -> Option<&'a HeaderValue> {
        let origin = headers.get(ORIGIN)?;
        self.origins.contains(origin).then_some(origin)
    }

    /// The paths that begin with `login`, for those who aren't signed in.
    pub(crate) async fn login(
        &self,
        method: &str,
        path: &[&str],
        body: Incoming,
        peer: IpAddr,
    ) -> Answer {
        match (method, path) {
            ("GET", []) => self.work(|accounts| accounts.overview()).await,
            ("POST", []) => {
                let login = read(body).await?;
                self.work(move |accounts| accounts.sign_in(peer, &login))
                    .await
            }
            ("POST", ["setup"]) => {
                let setup = read(body).await?;
                self.work(move |accounts| accounts.set_up(peer, &setup))
                    .await
            }
            ("POST", ["challenge"]) => Ok(json!({ "challenge": self.accounts.login_challenge() })),
            ("POST", ["passkey"]) => {
                let login = read(body).await?;
                self.work(move |accounts| accounts.sign_in_with_passkey(peer, &login))
                    .await
            }
            (_, [] | ["setup" | "challenge" | "passkey"]) => Err(not_allowed()),
            _ => Err(not_found()),
        }
    }

    /// The paths that begin with `account`.
    pub(crate) async fn account(
        &self,
        method: &str,
        path: &[&str],
        body: Incoming,
        peer: IpAddr,
        session: &Session,
    ) -> Answer {
        let token = session.token.clone();
        let change = |what: &str| info!(%peer, "account of the panel: {what}");
        match (method, path) {
            ("GET", []) => self.work(|accounts| accounts.account()).await,
            ("DELETE", ["session"]) => self.work(move |accounts| accounts.sign_out(&token)).await,
            ("DELETE", ["sessions"]) => {
                let work = move |accounts: &Accounts| accounts.sign_out_others(&token);
                self.work(work)
                    .await
                    .inspect(|_| change("sign out all others"))
            }
            ("PUT", ["password"]) => {
                let new = read(body).await?;
                let work = move |accounts: &Accounts| accounts.change_password(&token, &new);
                self.work(work).await.inspect(|_| change("new password"))
            }
            ("PUT", ["totp"]) => {
                let new = read(body).await?;
                let work = move |accounts: &Accounts| accounts.change_totp(&new);
                let what = |now: &Value| match now["totp"].as_bool() {
                    Some(true) => change("signing in needs a code now"),
                    _ => change("signing in needs no code any more"),
                };
                self.work(work).await.inspect(what)
            }
            ("POST", ["challenge"]) => {
                let request = read(body).await?;
                self.work(move |accounts| accounts.passkey_options(&request))
                    .await
            }
            ("POST", ["passkeys"]) => {
                let new = read(body).await?;
                let work = move |accounts: &Accounts| accounts.add_passkey(&new);
                self.work(work).await.inspect(|_| change("new passkey"))
            }
            ("DELETE", ["passkeys", id]) => {
                let id = (*id).to_owned();
                let work = move |accounts: &Accounts| accounts.remove_passkey(&id);
                self.work(work)
                    .await
                    .inspect(|_| change("remove a passkey"))
            }
            (
                _,
                []
                | ["session" | "sessions" | "password" | "totp" | "challenge" | "passkeys"]
                | ["passkeys", _],
            ) => Err(not_allowed()),
            _ => Err(not_found()),
        }
    }

    async fn work(
        &self,
        work: impl FnOnce(&Accounts) -> Result<Value, Refusal> + Send + 'static,
    ) -> Answer {
        let turn = self.turn.acquire().await;
        let accounts = self.accounts.clone();
        let result = tokio::task::spawn_blocking(move || work(&accounts)).await;
        drop(turn);
        let result = result.unwrap_or_else(|error| Err(Refusal::Failed(error.into())));
        result.map_err(|refusal| match refusal {
            Refusal::Wrong(text) => error(StatusCode::UNAUTHORIZED, text),
            Refusal::CodeNeeded => error(StatusCode::UNAUTHORIZED, CODE_NEEDED),
            Refusal::TooMany => error(
                StatusCode::TOO_MANY_REQUESTS,
                "too many wrong attempts, wait 15 minutes",
            ),
            Refusal::Invalid(text) => (StatusCode::BAD_REQUEST, text),
            Refusal::Missing => not_found(),
            Refusal::Failed(cause) => {
                warn!("the account of the panel doesn't work: {cause:#}");
                error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "see the log of the server",
                )
            }
        })
    }
}

/// The panel looks for this text.
const CODE_NEEDED: &str = "code needed";

fn not_allowed() -> (StatusCode, String) {
    error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

fn not_found() -> (StatusCode, String) {
    error(StatusCode::NOT_FOUND, "not found")
}

#[async_trait]
impl Service for Panel {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        self.accounts.announce_setup()
    }
}

/// What browsers send as `Origin` for the pages of a website.
pub fn parse_origin(text: &str) -> anyhow::Result<HeaderValue> {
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
}
