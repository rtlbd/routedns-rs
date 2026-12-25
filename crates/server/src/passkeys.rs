//! Signing in with a passkey: the part of WebAuthn that this needs. See
//! <https://www.w3.org/TR/webauthn-3/>.

use std::sync::Mutex;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use jiff::Timestamp;
use serde::{Deserialize, Deserializer};

use crate::accounts::random;

/// How long someone can take to confirm it.
const CHALLENGE_TTL: i64 = 5 * 60;
const USER_PRESENT: u8 = 1;
/// With a PIN, a fingerprint and such.
const USER_VERIFIED: u8 = 1 << 2;
const HAS_CREDENTIAL: u8 = 1 << 6;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Create,
    Get,
}

/// Bytes that are base64url in JSON.
pub(crate) struct Encoded(pub(crate) Vec<u8>);

impl<'de> Deserialize<'de> for Encoded {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(text);
        bytes.map(Self).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// Challenges are signed instead of remembered, since anyone can ask for them.
pub(crate) struct Challenges {
    key: hmac::Key,
    /// Those that were used, with the time when they end.
    used: Mutex<Vec<(i64, Vec<u8>)>>,
}

impl Challenges {
    pub(crate) fn new() -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &random::<32>()),
            used: Mutex::default(),
        }
    }

    pub(crate) fn issue(&self, purpose: Purpose) -> String {
        self.issue_at(purpose, Timestamp::now().as_second())
    }

    pub(crate) fn issue_at(&self, purpose: Purpose, now: i64) -> String {
        let mut challenge = (now + CHALLENGE_TTL).to_be_bytes().to_vec();
        challenge.push(purpose as u8);
        challenge.extend(random::<16>());
        let tag = hmac::sign(&self.key, &challenge);
        challenge.extend(tag.as_ref());
        encode(&challenge)
    }

    /// Whether it is one of ours that can still be used. `redeem` ends that.
    fn is_valid(&self, purpose: Purpose, challenge: &[u8], now: i64) -> bool {
        let Some((content, tag)) = challenge.split_at_checked(8 + 1 + 16) else {
            return false;
        };
        let end = i64::from_be_bytes(content[..8].try_into().expect("8 bytes"));
        hmac::verify(&self.key, content, tag).is_ok()
            && content[8] == purpose as u8
            && now < end
            && !(self.used.lock().unwrap().iter()).any(|(_, used)| used == challenge)
    }

    /// Only for those with a valid signature, so that others can't fill the
    /// memory. `false` if someone else was faster.
    fn redeem(&self, challenge: Vec<u8>, now: i64) -> bool {
        let mut used = self.used.lock().unwrap();
        used.retain(|(end, _)| now < *end);
        let is_new = !used.iter().any(|(_, used)| *used == challenge);
        if is_new {
            used.push((now + CHALLENGE_TTL, challenge));
        }
        is_new
    }
}

/// What the browser says about a request to a passkey.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    r#type: String,
    challenge: Encoded,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
}

/// What a passkey and the browser say. The names are those of WebAuthn.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Response {
    pub(crate) id: Encoded,
    client_data: Encoded,
    authenticator_data: Encoded,
}

/// A response that belongs to this server.
pub(crate) struct Checked {
    /// The passkey only works for this website.
    pub(crate) host: String,
    pub(crate) counter: u32,
    challenge: Vec<u8>,
}

/// The host of `https://panel.example.com`.
pub(crate) fn host(origin: &str) -> &str {
    let (_, authority) = origin.split_once("://").unwrap_or_default();
    // Browsers have no passkeys for addresses, so there are no brackets.
    authority.split(':').next().unwrap_or_default()
}

impl Response {
    pub(crate) fn check(
        &self,
        challenges: &Challenges,
        origins: &[String],
        purpose: Purpose,
    ) -> Result<Checked, &'static str> {
        let data: ClientData = serde_json::from_slice(&self.client_data.0)
            .map_err(|_| "the data of the browser is invalid")?;
        let expected = match purpose {
            Purpose::Create => "webauthn.create",
            Purpose::Get => "webauthn.get",
        };
        if data.r#type != expected || data.cross_origin {
            return Err("the passkey was used for something else");
        }
        if !origins.contains(&data.origin) {
            return Err("the passkey was used on another website");
        }
        let now = Timestamp::now().as_second();
        if !challenges.is_valid(purpose, &data.challenge.0, now) {
            return Err("it took too long, try it again");
        }
        let (bytes, host) = (&self.authenticator_data.0, host(&data.origin));
        let Some((head, rest)) = bytes.split_at_checked(32 + 1 + 4) else {
            return Err("the data of the passkey is too short");
        };
        if head[..32] != *digest(&SHA256, host.as_bytes()).as_ref() {
            return Err("the passkey is for another website");
        }
        let flags = head[32];
        if flags & USER_PRESENT == 0 || flags & USER_VERIFIED == 0 {
            return Err("the passkey has to ask for a PIN, a fingerprint or such");
        }
        if purpose == Purpose::Create {
            // An ID of the model, the length of that of the passkey, and this.
            let id = rest.get(16..18).and_then(|length| {
                let length = u16::from_be_bytes([length[0], length[1]]);
                rest.get(18..18 + usize::from(length))
            });
            if flags & HAS_CREDENTIAL == 0 || id != Some(&self.id.0) {
                return Err("the data of the passkey has another ID");
            }
        }
        Ok(Checked {
            host: host.to_owned(),
            counter: u32::from_be_bytes(head[33..].try_into().expect("4 bytes")),
            challenge: data.challenge.0,
        })
    }

    /// Whether the passkey with this public key has signed it.
    pub(crate) fn is_signed(&self, algorithm: i64, public_key: &[u8], signature: &[u8]) -> bool {
        let Some(algorithm) = find_algorithm(algorithm) else {
            return false;
        };
        let mut signed = self.authenticator_data.0.clone();
        signed.extend(digest(&SHA256, &self.client_data.0).as_ref());
        let key = UnparsedPublicKey::new(algorithm, public_key);
        key.verify(&signed, signature).is_ok()
    }
}

impl Checked {
    /// The same response doesn't work again. `false` if it was used already.
    pub(crate) fn finish(&self, challenges: &Challenges) -> bool {
        let now = Timestamp::now().as_second();
        challenges.redeem(self.challenge.clone(), now)
    }
}

/// By the numbers of COSE. Browsers get the same list.
fn find_algorithm(number: i64) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match number {
        -7 => &signature::ECDSA_P256_SHA256_ASN1,
        -8 => &signature::ED25519,
        -257 => &signature::RSA_PKCS1_2048_8192_SHA256,
        _ => return None,
    })
}

/// Whether signatures of the key can be checked: a `SubjectPublicKeyInfo` in
/// DER, as browsers give it.
pub(crate) fn is_supported(algorithm: i64, public_key: &[u8]) -> bool {
    find_algorithm(algorithm)
        .is_some_and(|algorithm| signature::ParsedPublicKey::new(algorithm, public_key).is_ok())
}
