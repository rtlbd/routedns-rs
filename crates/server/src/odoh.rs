//! Oblivious DNS over HTTPS (RFC 9230). A target answers encrypted queries, and
//! a proxy hides the addresses of clients from targets.

use std::borrow::Cow;

use anyhow::Context;
use form_urlencoded::parse as parse_form;
use hyper::body::Bytes;
use hyper::header::CONTENT_TYPE;
use hyper::http::request::Parts;
use hyper::{Method, Response, StatusCode};
use odoh_rs::{
    Error, ObliviousDoHConfigs, ObliviousDoHKeyPair, ObliviousDoHMessage,
    ObliviousDoHMessagePlaintext, compose, decrypt_query, encrypt_response, parse,
};
use rdns_core::ClientInfo;
use rdns_upstream::{ForwardError, ODOH_CONFIG_PATH, ODOH_MEDIA_TYPE, OdohForwarder};
use tracing::debug;

use crate::http::{DNS_MESSAGE, content, resolve, status};
use crate::listener::{Channel, Listener, PADDING_BLOCK, accept};

const PROXY_PATH: &str = "/proxy";
const QUERY_PATH: &str = "/dns-query";
/// The longest encrypted query.
const MAX_QUERY: usize = 4096;
const MAX_TARGET_PATH: usize = 1024;

/// HPKE: X25519, HKDF with SHA-256, and AES-128-GCM, which every
/// implementation has.
const KEM: u16 = 0x0020;
const KDF: u16 = 0x0001;
const AEAD: u16 = 0x0001;

pub struct Odoh {
    pub target: Option<Target>,
    pub proxy: Option<OdohForwarder>,
}

pub struct Target {
    key: ObliviousDoHKeyPair,
    /// The public key, in the form in which it is published.
    configs: Bytes,
    /// Also answer queries that aren't oblivious.
    allow_doh: bool,
}

impl Target {
    /// The same seed always results in the same key.
    pub fn new(seed: &[u8], allow_doh: bool) -> anyhow::Result<Self> {
        let key = ObliviousDoHKeyPair::from_parameters(KEM, KDF, AEAD, seed);
        let configs = ObliviousDoHConfigs::from(vec![key.public().clone().into()]);
        Ok(Self {
            configs: compose(&configs).context("key-seed")?.freeze(),
            key,
            allow_doh,
        })
    }
}

impl Odoh {
    pub(crate) async fn respond(
        &self,
        listener: &Listener,
        head: &Parts,
        body: Bytes,
        client: &ClientInfo,
    ) -> Response<Bytes> {
        match (head.uri.path(), &self.target, &self.proxy) {
            (PROXY_PATH, _, Some(proxy)) => forward(proxy, listener, head, body, client).await,
            (QUERY_PATH, Some(target), _) => {
                let is_plain = head.method != Method::POST || media_type(head) == DNS_MESSAGE;
                if is_plain && target.allow_doh {
                    let http = listener.transport.http().expect("this is part of it");
                    return resolve(listener, http, head, body, client).await;
                }
                if is_plain {
                    listener.metrics.errors.inc("httpmethod");
                    return status(StatusCode::METHOD_NOT_ALLOWED);
                }
                target.answer(listener, head, body, client).await
            }
            (ODOH_CONFIG_PATH, Some(target), _) => match head.method {
                Method::GET | Method::HEAD => {
                    content(target.configs.clone(), "application/octet-stream")
                }
                _ => status(StatusCode::METHOD_NOT_ALLOWED),
            },
            _ => status(StatusCode::NOT_FOUND),
        }
    }
}

impl Target {
    async fn answer(
        &self,
        listener: &Listener,
        head: &Parts,
        body: Bytes,
        client: &ClientInfo,
    ) -> Response<Bytes> {
        if media_type(head) != ODOH_MEDIA_TYPE {
            return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        if body.len() > MAX_QUERY {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let (query, secret) = match self.decrypt(body) {
            Ok(decrypted) => decrypted,
            Err(error) => {
                debug!(listener = %listener.id, %error, "can't decrypt query");
                listener.metrics.errors.inc("decrypt");
                return status(match error {
                    // Tells the client to get the current key.
                    Error::KeyIdMismatch => StatusCode::UNAUTHORIZED,
                    _ => StatusCode::BAD_REQUEST,
                });
            }
        };
        let Ok(message) = accept(&query.clone().into_msg()) else {
            listener.metrics.errors.inc("unpack");
            return status(StatusCode::BAD_REQUEST);
        };
        let answer = listener.respond(&message, client, Channel::Encrypted).await;
        let Some(wire) = answer else {
            return status(StatusCode::FORBIDDEN);
        };
        // The answer itself is only padded if the query had EDNS.
        let padding = wire.len().next_multiple_of(PADDING_BLOCK) - wire.len();
        let response = ObliviousDoHMessagePlaintext::new(wire, padding);
        let nonce = rand::random();
        let encrypted = encrypt_response(&query, &response, secret, nonce);
        match encrypted.and_then(|message| compose(&message)) {
            Ok(body) => content(body.freeze(), ODOH_MEDIA_TYPE),
            Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    fn decrypt(
        &self,
        mut body: Bytes,
    ) -> Result<(ObliviousDoHMessagePlaintext, odoh_rs::OdohSecret), Error> {
        let message: ObliviousDoHMessage = parse(&mut body)?;
        decrypt_query(&message, &self.key)
    }
}

async fn forward(
    proxy: &OdohForwarder,
    listener: &Listener,
    head: &Parts,
    body: Bytes,
    client: &ClientInfo,
) -> Response<Bytes> {
    if head.method != Method::POST {
        listener.metrics.errors.inc("httpmethod");
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    listener.metrics.queries.inc();
    if listener.refuses(client) {
        return status(StatusCode::FORBIDDEN);
    }
    if !listener.is_allowed(client.source_ip) {
        listener.metrics.errors.inc("acl");
        return status(StatusCode::FORBIDDEN);
    }
    if media_type(head) != ODOH_MEDIA_TYPE {
        return status(StatusCode::BAD_REQUEST);
    }
    if body.len() > MAX_QUERY {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let query = head.uri.query().unwrap_or_default();
    let parameter = |name| {
        let mut all = parse_form(query.as_bytes());
        all.find_map(|(key, value)| (key == name).then_some(value))
    };
    let path: Option<Cow<'_, str>> = parameter("targetpath");
    let is_path = |path: &Cow<'_, str>| {
        path.len() <= MAX_TARGET_PATH && path.starts_with('/') && !path.contains("..")
    };
    let (Some(host), Some(path)) = (parameter("targethost"), path.filter(is_path)) else {
        return status(StatusCode::BAD_REQUEST);
    };
    match proxy.forward(&host, &path, body).await {
        Ok((200, body)) => content(body, ODOH_MEDIA_TYPE),
        Ok((code, _)) => {
            listener.metrics.errors.inc(&format!("target{code}"));
            // Others would mean something else coming from us.
            let code = StatusCode::from_u16(code).ok();
            let code = code.filter(|c| c.is_client_error() || c.is_server_error());
            status(code.unwrap_or(StatusCode::BAD_GATEWAY))
        }
        Err(ForwardError::Target) => {
            listener.metrics.errors.inc("target");
            status(StatusCode::BAD_REQUEST)
        }
        Err(ForwardError::Failed(error)) => {
            debug!(listener = %listener.id, %host, error, "can't reach target");
            listener.metrics.errors.inc("forward");
            status(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Without its parameters.
fn media_type(head: &Parts) -> &str {
    let value = head.headers.get(CONTENT_TYPE);
    let value = value.and_then(|v| v.to_str().ok()).unwrap_or_default();
    value.split(';').next().unwrap_or_default().trim()
}
