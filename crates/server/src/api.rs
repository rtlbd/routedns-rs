//! What requests to the API of the customer database have in common.

use std::time::Duration;

use anyhow::{Context, bail, ensure};
use reqwest::header::{HeaderValue, USER_AGENT};
use reqwest::{Client, Method, RequestBuilder, StatusCode, Url};

const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Api {
    client: Client,
    pub(crate) url: Url,
    key: HeaderValue,
    /// The API can be set to only accept that of the program that this one
    /// replaces.
    user_agent: &'static str,
}

impl Api {
    pub(crate) fn new(url: &str, key: &str, user_agent: &'static str) -> anyhow::Result<Self> {
        // The error would show the URL, which can contain a password.
        let Ok(url) = Url::parse(url) else {
            bail!("invalid url");
        };
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "url must start with https:// or http://"
        );
        let mut key = HeaderValue::from_str(key)
            .ok()
            .filter(|key| !key.is_empty())
            .context("invalid key")?;
        key.set_sensitive(true);
        let client = Client::builder()
            .timeout(TIMEOUT)
            // Another server must not get the key.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            client,
            url,
            key,
            user_agent,
        })
    }

    pub(crate) fn request(&self, method: Method) -> RequestBuilder {
        self.client
            .request(method, self.url.clone())
            .header(USER_AGENT, self.user_agent)
            .header("X-API-Key", self.key.clone())
    }
}

/// The body of the answer, if its status is a success or `accepted`.
pub(crate) async fn send(
    request: RequestBuilder,
    accepted: Option<StatusCode>,
    max_size: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut response = request.send().await.map_err(reqwest::Error::without_url)?;
    let status = response.status();
    ensure!(
        !status.is_redirection(),
        "the API redirects ({status}), so url has to be the new address"
    );
    ensure!(
        status.is_success() || Some(status) == accepted,
        "the API answered with {status}"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        body.extend_from_slice(&chunk);
        ensure!(body.len() <= max_size, "the answer of the API is too large");
    }
    Ok(body)
}
