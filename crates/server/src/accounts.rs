//! The account of the panel, and who is signed in. There is only one, since
//! everybody who can sign in may do everything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use data_encoding::BASE32_NOPAD;
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::database;
use crate::passkeys::{self, Challenges, Encoded, Purpose, encode};

const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: usize = 200;
const MAX_NAME: usize = 64;
const MAX_PASSKEYS: u32 = 20;
/// How long a session lasts without requests: without and with `keep`.
const SESSION_TTL: [i64; 2] = [12 * 3600, 30 * 24 * 3600];
/// How often the file learns that a session is used.
const SESSION_REFRESH: i64 = 60;
/// Wrong passwords of an address, or wrong codes, and in what time.
const MAX_FAILURES: u32 = 10;
const FAILURE_TTL: Duration = Duration::from_secs(15 * 60);
/// Someone asked for it, so it is used soon.
const SETUP_TTL: i64 = 3600;
/// How long a code of an app is shown.
const TOTP_STEP: i64 = 30;
/// 160 bits, as in RFC 4226
const TOTP_SECRET: usize = 20;

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system has random numbers");
    bytes
}

fn hash(secret: &str) -> Vec<u8> {
    digest(&SHA256, secret.as_bytes()).as_ref().to_vec()
}

fn now() -> i64 {
    Timestamp::now().as_second()
}

/// Why something doesn't work.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// Something is wrong about how someone wants to sign in.
    Wrong(&'static str),
    /// The password is right, but the account also needs the code of an app.
    CodeNeeded,
    TooMany,
    Invalid(String),
    Missing,
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for Refusal {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error)
    }
}

impl From<rusqlite::Error> for Refusal {
    fn from(error: rusqlite::Error) -> Self {
        Self::Failed(error.into())
    }
}

fn invalid<T>(text: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Invalid(text.into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Login {
    name: String,
    password: String,
    /// Of the app, if the account has one.
    code: Option<String>,
    #[serde(default)]
    keep: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasskeyLogin {
    response: passkeys::Response,
    signature: Encoded,
    #[serde(default)]
    keep: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Setup {
    setup_code: String,
    name: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewPassword {
    password: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewTotp {
    password: String,
    /// In base32. Without it, the account doesn't need codes any more.
    secret: Option<String>,
    /// Shows that the app has the secret.
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasskeyRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewPasskey {
    name: String,
    algorithm: i64,
    public_key: Encoded,
    response: passkeys::Response,
}

/// The methods block, for the time of a password hash in the worst case.
pub struct Accounts {
    database: Mutex<Connection>,
    /// The websites that can use passkeys.
    origins: Vec<String>,
    challenges: Challenges,
    /// Since when, and how many.
    failures: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Accounts {
    /// If there is no account yet, the log says how to create it.
    pub fn open(file: &Path, origins: Vec<String>) -> anyhow::Result<Self> {
        Ok(Self {
            database: Mutex::new(database::open(file)?),
            origins,
            challenges: Challenges::new(),
            failures: Mutex::default(),
        })
    }

    pub(crate) fn announce_setup(&self) -> anyhow::Result<()> {
        let database = self.database.lock().unwrap();
        if !has_account(&database)? {
            let code = new_setup_code(&database, None)?;
            info!("the panel has no account yet, create it there with the setup code {code}");
        }
        Ok(())
    }

    /// What the page to sign in has to know.
    pub(crate) fn overview(&self) -> Result<Value, Refusal> {
        let has_account = has_account(&self.database.lock().unwrap())?;
        Ok(json!({ "has_account": has_account }))
    }

    pub(crate) fn sign_in(&self, address: IpAddr, login: &Login) -> Result<Value, Refusal> {
        let from = failure_key(address);
        self.check_failures(&from)?;
        let database = self.database.lock().unwrap();
        let wrong = || {
            self.add_failure(&from);
            warn!(%address, "someone couldn't sign in to the panel");
            Err(Refusal::Wrong("the name or the password is wrong"))
        };
        let account = database.query_row("SELECT name, password, totp FROM account", [], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        });
        let Some((name, password, totp)) = account.optional()? else {
            return wrong();
        };
        // In this order, a wrong name takes the same time as a wrong password.
        if !is_password(&login.password, &password)? || login.name.trim() != name {
            return wrong();
        }
        if let Some(secret) = totp {
            let Some(code) = &login.code else {
                return Err(Refusal::CodeNeeded);
            };
            // Whoever gets here knows the password, so all addresses count
            // together.
            self.check_failures("code")?;
            if !use_code(&database, &secret, code)? {
                self.add_failure("code");
                warn!(%address, "wrong code for the panel, but the right password");
                return Err(Refusal::Wrong("the code is wrong"));
            }
        }
        info!(%address, "signed in to the panel with the password");
        new_session(&database, login.keep)
    }

    pub(crate) fn login_challenge(&self) -> String {
        self.challenges.issue(Purpose::Get)
    }

    pub(crate) fn sign_in_with_passkey(
        &self,
        address: IpAddr,
        login: &PasskeyLogin,
    ) -> Result<Value, Refusal> {
        let response = &login.response;
        let checked = response.check(&self.challenges, &self.origins, Purpose::Get);
        let checked = checked.map_err(Refusal::Wrong)?;
        let database = self.database.lock().unwrap();
        let passkey = database.query_row(
            "SELECT algorithm, public_key, counter, name FROM passkeys WHERE id = ?1 AND host = ?2",
            params![response.id.0, checked.host],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        );
        let Some((algorithm, public_key, counter, name)) = passkey.optional()? else {
            return Err(Refusal::Wrong("this passkey isn't known here"));
        };
        if !response.is_signed(algorithm, &public_key, &login.signature.0) {
            warn!(%address, "wrong signature of a passkey for the panel");
            return Err(Refusal::Wrong("the signature of the passkey is wrong"));
        }
        // Those that count do it each time, so this one would be a copy.
        if (counter > 0 || checked.counter > 0) && checked.counter <= counter {
            warn!(%address, passkey = name, "the counter of a passkey didn't increase");
            return Err(Refusal::Wrong("the passkey seems to be a copy"));
        }
        if !checked.finish(&self.challenges) {
            return Err(Refusal::Wrong("this was used already"));
        }
        database.execute(
            "UPDATE passkeys SET counter = ?2, used = ?3 WHERE id = ?1",
            params![response.id.0, checked.counter, now()],
        )?;
        info!(%address, passkey = name, "signed in to the panel");
        new_session(&database, login.keep)
    }

    /// Creates the account, or replaces it with all that belongs to it.
    pub(crate) fn set_up(&self, address: IpAddr, setup: &Setup) -> Result<Value, Refusal> {
        let from = failure_key(address);
        self.check_failures(&from)?;
        let mut database = self.database.lock().unwrap();
        let code: String = setup.setup_code.to_ascii_uppercase();
        let code = code.replace(['-', ' '], "");
        let is_right = database
            .query_row(
                "SELECT 1 FROM setup_code WHERE hash = ?1 AND (expires IS NULL OR expires > ?2)",
                params![hash(&code), now()],
                |_| Ok(()),
            )
            .optional()?;
        if is_right.is_none() {
            self.add_failure(&from);
            warn!(%address, "wrong setup code for the panel");
            return Err(Refusal::Wrong("the setup code is wrong or too old"));
        }
        let name = setup.name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME {
            return invalid(format!("the name must have 1 to {MAX_NAME} characters"));
        }
        let password = new_password(&setup.password)?;
        let transaction = database.transaction()?;
        for table in ["account", "sessions", "passkeys", "setup_code"] {
            transaction.execute(&format!("DELETE FROM {table}"), [])?;
        }
        transaction.execute(
            "INSERT INTO account (id, name, password, handle) VALUES (1, ?1, ?2, ?3)",
            params![name, password, random::<32>()],
        )?;
        let session = new_session(&transaction, false)?;
        transaction.commit()?;
        info!(%address, "created the account of the panel");
        Ok(session)
    }

    /// Whether someone is signed in with this token.
    pub(crate) fn is_session(&self, token: &str) -> anyhow::Result<bool> {
        let (database, hash, now) = (self.database.lock().unwrap(), hash(token), now());
        let session = database.query_row(
            "SELECT keep, used FROM sessions WHERE hash = ?1",
            [&hash],
            |row| Ok((row.get::<_, bool>(0)?, row.get::<_, i64>(1)?)),
        );
        let Some((keep, used)) = session.optional()? else {
            return Ok(false);
        };
        if now >= used + SESSION_TTL[usize::from(keep)] {
            return Ok(false);
        }
        if now >= used + SESSION_REFRESH {
            let update = "UPDATE sessions SET used = ?2 WHERE hash = ?1";
            database.execute(update, params![hash, now])?;
        }
        Ok(true)
    }

    pub(crate) fn sign_out(&self, token: &str) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        database.execute("DELETE FROM sessions WHERE hash = ?1", [hash(token)])?;
        Ok(json!({ "status": "ok" }))
    }

    pub(crate) fn sign_out_others(&self, token: &str) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        let removed = end_others(&database, token)?;
        Ok(json!({ "removed": removed }))
    }

    pub(crate) fn account(&self) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        let (name, has_totp) =
            database.query_row("SELECT name, totp IS NOT NULL FROM account", [], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
            })?;
        let sessions = database.query_row(
            "SELECT count(*) FROM sessions WHERE used > ?1 - iif(keep, ?3, ?2)",
            params![now(), SESSION_TTL[0], SESSION_TTL[1]],
            |row| row.get::<_, i64>(0),
        )?;
        let mut passkeys = database
            .prepare("SELECT id, name, host, created, used FROM passkeys ORDER BY created, id")?;
        let time = |second| Timestamp::from_second(second).ok();
        let passkeys = passkeys.query_map([], |row| {
            Ok(json!({
                "id": encode(row.get_ref(0)?.as_blob()?),
                "name": row.get::<_, String>(1)?,
                "host": row.get::<_, String>(2)?,
                "created_at": time(row.get(3)?),
                "used_at": row.get::<_, Option<i64>>(4)?.and_then(time),
            }))
        })?;
        Ok(json!({
            "name": name,
            "totp": has_totp,
            "sessions": sessions,
            "passkeys": passkeys.collect::<Result<Vec<_>, _>>()?,
        }))
    }

    /// Everything that changes how to sign in needs the password again, so that
    /// a session alone isn't enough to take the account.
    fn confirm(&self, database: &Connection, password: &str) -> Result<(), Refusal> {
        self.check_failures("password")?;
        let hash: String =
            database.query_row("SELECT password FROM account", [], |row| row.get(0))?;
        if is_password(password, &hash)? {
            return Ok(());
        }
        self.add_failure("password");
        invalid("the password is wrong")
    }

    pub(crate) fn change_password(&self, token: &str, new: &NewPassword) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        self.confirm(&database, &new.password)?;
        let password = new_password(&new.new_password)?;
        database.execute("UPDATE account SET password = ?1", [password])?;
        end_others(&database, token)?;
        Ok(json!({ "status": "ok" }))
    }

    pub(crate) fn change_totp(&self, new: &NewTotp) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        self.confirm(&database, &new.password)?;
        let Some(secret) = &new.secret else {
            database.execute("UPDATE account SET totp = NULL", [])?;
            return Ok(json!({ "totp": false }));
        };
        let secret = BASE32_NOPAD.decode(secret.as_bytes()).ok();
        let Some(secret) = secret.filter(|secret| secret.len() == TOTP_SECRET) else {
            return invalid(format!(
                "the secret must have {TOTP_SECRET} bytes, in base32"
            ));
        };
        // Not after the last code, since the clock could have been wrong then.
        let Some(step) = find_step(&secret, &new.code, now(), 0) else {
            return invalid("the code is wrong");
        };
        let update = "UPDATE account SET totp = ?1, totp_step = ?2";
        database.execute(update, params![secret, step])?;
        Ok(json!({ "totp": true }))
    }

    /// What the browser needs to create a passkey. The challenge also shows
    /// later that the password was right.
    pub(crate) fn passkey_options(&self, request: &PasskeyRequest) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        self.confirm(&database, &request.password)?;
        let (name, handle) = database.query_row("SELECT name, handle FROM account", [], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        Ok(json!({
            "challenge": self.challenges.issue(Purpose::Create),
            "user_id": encode(&handle),
            "user_name": name,
        }))
    }

    pub(crate) fn add_passkey(&self, new: &NewPasskey) -> Result<Value, Refusal> {
        let database = self.database.lock().unwrap();
        let checked = (new.response).check(&self.challenges, &self.origins, Purpose::Create);
        let checked = checked.map_err(|text| Refusal::Invalid(text.into()))?;
        let name = new.name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME {
            return invalid(format!("the name must have 1 to {MAX_NAME} characters"));
        }
        if !passkeys::is_supported(new.algorithm, &new.public_key.0) {
            return invalid("this kind of passkey isn't supported");
        }
        let count: u32 =
            database.query_row("SELECT count(*) FROM passkeys", [], |row| row.get(0))?;
        if count >= MAX_PASSKEYS {
            return invalid(format!("there can't be more than {MAX_PASSKEYS} passkeys"));
        }
        if !checked.finish(&self.challenges) {
            return invalid("this was used already");
        }
        let id = &new.response.id.0;
        let added = database.execute(
            "INSERT INTO passkeys VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL) ON CONFLICT DO NOTHING",
            params![
                id,
                name,
                checked.host,
                new.algorithm,
                new.public_key.0,
                checked.counter,
                now()
            ],
        )?;
        if added == 0 {
            return invalid("this passkey exists already");
        }
        Ok(json!({ "id": encode(id) }))
    }

    pub(crate) fn remove_passkey(&self, id: &str) -> Result<Value, Refusal> {
        let id = serde_json::from_value::<Encoded>(id.into());
        let id = id.map_err(|_| Refusal::Missing)?;
        let database = self.database.lock().unwrap();
        match database.execute("DELETE FROM passkeys WHERE id = ?1", [id.0])? {
            0 => Err(Refusal::Missing),
            removed => Ok(json!({ "removed": removed })),
        }
    }

    fn check_failures(&self, from: &str) -> Result<(), Refusal> {
        let mut failures = self.failures.lock().unwrap();
        failures.retain(|_, (since, _)| since.elapsed() < FAILURE_TTL);
        match failures.get(from) {
            Some((_, count)) if *count >= MAX_FAILURES => Err(Refusal::TooMany),
            _ => Ok(()),
        }
    }

    fn add_failure(&self, from: &str) {
        let mut failures = self.failures.lock().unwrap();
        let (_, count) = failures
            .entry(from.to_owned())
            .or_insert((Instant::now(), 0));
        *count += 1;
    }
}

/// Creates the code for another process that has the file open, and lets
/// whoever has it replace the account.
pub fn reset(file: &Path) -> anyhow::Result<String> {
    new_setup_code(&database::open(file)?, Some(now() + SETUP_TTL))
}

fn has_account(database: &Connection) -> rusqlite::Result<bool> {
    database.query_row("SELECT count(*) FROM account", [], |row| row.get(0))
}

fn new_setup_code(database: &Connection, expires: Option<i64>) -> anyhow::Result<String> {
    // 80 bits
    let code = BASE32_NOPAD.encode(&random::<10>());
    database.execute(
        "INSERT OR REPLACE INTO setup_code VALUES (1, ?1, ?2)",
        params![hash(&code), expires],
    )?;
    let parts: Vec<_> = (0..code.len())
        .step_by(4)
        .map(|i| &code[i..i + 4])
        .collect();
    Ok(parts.join("-"))
}

fn new_session(database: &Connection, keep: bool) -> Result<Value, Refusal> {
    let (token, now) = (encode(&random::<32>()), now());
    database.execute(
        "DELETE FROM sessions WHERE used <= ?1 - iif(keep, ?3, ?2)",
        params![now, SESSION_TTL[0], SESSION_TTL[1]],
    )?;
    database.execute(
        "INSERT INTO sessions VALUES (?1, ?2, ?3)",
        params![hash(&token), keep, now],
    )?;
    Ok(json!({ "token": token }))
}

fn end_others(database: &Connection, token: &str) -> rusqlite::Result<usize> {
    database.execute("DELETE FROM sessions WHERE hash != ?1", [hash(token)])
}

/// Clients can easily take another address of their IPv6 network.
fn failure_key(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("{:x?}", &address.segments()[..4]),
    }
}

fn new_password(password: &str) -> Result<String, Refusal> {
    let length = password.chars().count();
    if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&length) {
        return invalid(format!(
            "the password must have {MIN_PASSWORD} to {MAX_PASSWORD} characters"
        ));
    }
    let failed = |error| anyhow!("can't hash the password: {error}");
    let salt = SaltString::encode_b64(&random::<16>()).map_err(failed)?;
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt);
    Ok(hash.map_err(failed)?.to_string())
}

fn is_password(password: &str, hash: &str) -> anyhow::Result<bool> {
    let hash = PasswordHash::new(hash).map_err(|error| anyhow!("invalid hash: {error}"))?;
    let result = Argon2::default().verify_password(password.as_bytes(), &hash);
    Ok(result.is_ok())
}

/// The code that apps show at this time, as in RFC 6238.
fn totp(secret: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let offset = usize::from(tag[tag.len() - 1] & 0xf);
    let number = tag[offset..offset + 4].try_into().expect("4 bytes");
    let number = u32::from_be_bytes(number) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

/// The time that a code is for. The clock of the phone can be a bit wrong.
fn find_step(secret: &[u8], code: &str, now: i64, after: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let current = now / TOTP_STEP;
    let mut steps = (current - 1..=current + 1).filter(|step| *step > after);
    steps.find(|step| crate::admin::is_same(totp(secret, *step).as_bytes(), code.as_bytes()))
}

/// Whether a code is right. It doesn't work again then.
fn use_code(database: &Connection, secret: &[u8], code: &str) -> rusqlite::Result<bool> {
    let last = database.query_row("SELECT totp_step FROM account", [], |row| row.get(0))?;
    let Some(step) = find_step(secret, code, now(), last) else {
        return Ok(false);
    };
    database.execute("UPDATE account SET totp_step = ?1", [step])?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const PASSWORD: &str = "correct horse";
    const ORIGIN: &str = "https://panel.example.com";

    struct Kept(std::path::PathBuf);

    impl Kept {
        fn new(name: &str) -> Self {
            let name = format!("rdns-accounts-{name}-{}.db", std::process::id());
            Self(std::env::temp_dir().join(name))
        }

        fn open(&self) -> Accounts {
            Accounts::open(&self.0, vec![ORIGIN.into()]).unwrap()
        }

        /// With an account, and the token of its session.
        fn set_up(&self) -> (Accounts, String) {
            let accounts = self.open();
            let setup = setup(reset(&self.0).unwrap());
            let token = token(&accounts.set_up(HERE, &setup).unwrap());
            (accounts, token)
        }
    }

    impl Drop for Kept {
        fn drop(&mut self) {
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{end}", self.0.display()));
            }
        }
    }

    fn setup(setup_code: String) -> Setup {
        Setup {
            setup_code,
            name: "me ".into(),
            password: PASSWORD.into(),
        }
    }

    fn token(answer: &Value) -> String {
        answer["token"].as_str().unwrap().to_owned()
    }

    fn login(name: &str, password: &str, code: Option<String>) -> Login {
        Login {
            name: name.into(),
            password: password.into(),
            code,
            keep: false,
        }
    }

    #[test]
    fn signs_in_with_a_password() {
        let kept = Kept::new("password");
        let accounts = kept.open();
        assert_eq!(accounts.overview().unwrap()["has_account"], false);
        let result = accounts.sign_in(HERE, &login("me", PASSWORD, None));
        assert!(matches!(result, Err(Refusal::Wrong(_))));
        let result = accounts.set_up(HERE, &setup("AAAA-AAAA-AAAA-AAAA".into()));
        assert!(matches!(result, Err(Refusal::Wrong(_))));
        // People type it in as they like.
        let code = reset(&kept.0).unwrap().to_lowercase().replace('-', " ");
        let mut weak = setup(code.clone());
        weak.password = "too short".into();
        assert!(matches!(
            accounts.set_up(HERE, &weak),
            Err(Refusal::Invalid(_))
        ));
        let first = token(&accounts.set_up(HERE, &setup(code)).unwrap());
        assert_eq!(accounts.overview().unwrap()["has_account"], true);
        assert!(accounts.is_session(&first).unwrap());
        assert!(!accounts.is_session("").unwrap());

        for (name, password) in [("me", "wrong"), ("you", PASSWORD)] {
            let result = accounts.sign_in(HERE, &login(name, password, None));
            assert!(matches!(result, Err(Refusal::Wrong(_))));
        }
        let second = accounts.sign_in(HERE, &login("me", PASSWORD, None));
        let second = token(&second.unwrap());
        assert_eq!(accounts.account().unwrap()["sessions"], 2);

        let new = |password: &str| NewPassword {
            password: password.into(),
            new_password: "something else".into(),
        };
        let result = accounts.change_password(&second, &new("wrong"));
        assert!(matches!(result, Err(Refusal::Invalid(_))));
        accounts.change_password(&second, &new(PASSWORD)).unwrap();
        assert!(!accounts.is_session(&first).unwrap(), "signed out");
        assert!(accounts.is_session(&second).unwrap());
        let result = accounts.sign_in(HERE, &login("me", PASSWORD, None));
        assert!(matches!(result, Err(Refusal::Wrong(_))));
        accounts.sign_out(&second).unwrap();
        assert!(!accounts.is_session(&second).unwrap());

        // A new code replaces all of it.
        accounts
            .set_up(HERE, &setup(reset(&kept.0).unwrap()))
            .unwrap();
        accounts
            .sign_in(HERE, &login("me", PASSWORD, None))
            .unwrap();
    }

    #[test]
    fn limits_attempts() {
        let kept = Kept::new("limits");
        let (accounts, _) = kept.set_up();
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        for number in 0..MAX_FAILURES {
            let from = address(&format!("2001:db8::{number}"));
            let result = accounts.sign_in(from, &login("me", "wrong", None));
            assert!(matches!(result, Err(Refusal::Wrong(_))));
        }
        let right = login("me", PASSWORD, None);
        let result = accounts.sign_in(address("2001:db8::ffff"), &right);
        assert!(matches!(result, Err(Refusal::TooMany)));
        accounts
            .sign_in(address("2001:db8:0:1::1"), &right)
            .unwrap();
    }

    #[test]
    fn sessions_end() {
        let kept = Kept::new("sessions");
        let (accounts, short) = kept.set_up();
        let mut keep = login("me", PASSWORD, None);
        keep.keep = true;
        let long = token(&accounts.sign_in(HERE, &keep).unwrap());
        let valid_after = |hours: i64| {
            let used = now() - hours * 3600;
            let database = accounts.database.lock().unwrap();
            let update = "UPDATE sessions SET used = ?1";
            database.execute(update, [used]).unwrap();
            drop(database);
            let count = accounts.account().unwrap()["sessions"].as_i64().unwrap();
            let valid = [&short, &long].map(|token| accounts.is_session(token).unwrap());
            assert_eq!(count, valid.iter().filter(|valid| **valid).count() as i64);
            valid
        };
        assert_eq!(valid_after(11), [true, true]);
        // Using them has started the time again.
        assert_eq!(accounts.account().unwrap()["sessions"], 2);
        assert_eq!(valid_after(13), [false, true]);
        assert_eq!(valid_after(31 * 24), [false, false]);
    }

    #[test]
    fn needs_codes_of_an_app() {
        // From RFC 6238, with the last 6 of 8 digits
        let secret = b"12345678901234567890";
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(totp(secret, time / TOTP_STEP), code);
            for shift in [-TOTP_STEP, 0, TOTP_STEP] {
                let step = find_step(secret, code, time + shift, 0);
                assert_eq!(step, Some(time / TOTP_STEP));
            }
            assert_eq!(find_step(secret, code, time + 2 * TOTP_STEP, 0), None);
            assert_eq!(find_step(secret, code, time, time / TOTP_STEP), None);
        }

        let kept = Kept::new("codes");
        let (accounts, _) = kept.set_up();
        let step = || now() / TOTP_STEP;
        let new = |secret: Option<&[u8]>, code: String| NewTotp {
            password: PASSWORD.into(),
            secret: secret.map(|secret| BASE32_NOPAD.encode(secret)),
            code,
        };
        for (secret, code) in [(&secret[..], String::new()), (b"short", totp(b"short", 0))] {
            let result = accounts.change_totp(&new(Some(secret), code));
            assert!(matches!(result, Err(Refusal::Invalid(_))));
        }
        let code = totp(secret, step());
        accounts
            .change_totp(&new(Some(secret), code.clone()))
            .unwrap();
        assert_eq!(accounts.account().unwrap()["totp"], true);
        let sign_in = |code| accounts.sign_in(HERE, &login("me", PASSWORD, code));
        assert!(matches!(sign_in(None), Err(Refusal::CodeNeeded)));
        assert!(matches!(sign_in(Some(code)), Err(Refusal::Wrong(_))));
        let mut next = totp(secret, step() + 1);
        next.insert(3, ' ');
        sign_in(Some(next)).unwrap();
        // Also from many addresses
        for _ in 1..MAX_FAILURES {
            let result = sign_in(Some("x".into()));
            assert!(matches!(result, Err(Refusal::Wrong(_))));
        }
        let result = sign_in(Some("x".into()));
        assert!(matches!(result, Err(Refusal::TooMany)));
        accounts.change_totp(&new(None, String::new())).unwrap();
        sign_in(None).unwrap();
    }

    /// Does what a browser and a passkey do.
    struct Passkey {
        key: EcdsaKeyPair,
        origin: &'static str,
        flags: u8,
        counter: u32,
    }

    impl Passkey {
        fn new() -> Self {
            Self {
                key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
                origin: ORIGIN,
                flags: 0b100_0101,
                counter: 1,
            }
        }

        fn respond(&self, kind: &str, challenge: &str) -> (Value, Vec<u8>) {
            let client = json!({
                "type": kind,
                "challenge": challenge,
                "origin": self.origin,
                "crossOrigin": false,
            });
            let client = client.to_string();
            let host = passkeys::host(self.origin);
            let mut data = digest(&SHA256, host.as_bytes()).as_ref().to_vec();
            data.push(self.flags);
            data.extend(self.counter.to_be_bytes());
            if kind == "webauthn.create" {
                data.extend([0; 16]);
                data.extend([0, 3, 1, 2, 3]);
                data.extend(b"the key in another format");
            }
            let mut signed = data.clone();
            signed.extend(digest(&SHA256, client.as_bytes()).as_ref());
            let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
            let response = json!({
                "id": encode(&[1, 2, 3]),
                "client_data": encode(client.as_bytes()),
                "authenticator_data": encode(&data),
            });
            (response, signature.as_ref().to_vec())
        }

        fn create(&self, accounts: &Accounts) -> Result<Value, Refusal> {
            use aws_lc_rs::encoding::AsDer;
            let request = PasskeyRequest {
                password: PASSWORD.into(),
            };
            let options = accounts.passkey_options(&request).unwrap();
            let challenge = options["challenge"].as_str().unwrap();
            let (response, _) = self.respond("webauthn.create", challenge);
            let public_key = self.key.public_key().as_der().unwrap();
            let new = json!({
                "name": "phone",
                "algorithm": -7,
                "public_key": encode(public_key.as_ref()),
                "response": response,
            });
            accounts.add_passkey(&serde_json::from_value(new).unwrap())
        }

        fn login(&self, challenge: &str) -> PasskeyLogin {
            let (response, signature) = self.respond("webauthn.get", challenge);
            let login = json!({ "response": response, "signature": encode(&signature) });
            serde_json::from_value(login).unwrap()
        }
    }

    #[test]
    fn signs_in_with_a_passkey() {
        let kept = Kept::new("passkey");
        let (accounts, _) = kept.set_up();
        let mut passkey = Passkey::new();
        let sign_in = |passkey: &Passkey| {
            let login = passkey.login(&accounts.login_challenge());
            accounts.sign_in_with_passkey(HERE, &login)
        };
        let is_refused = |result| matches!(result, Err(Refusal::Wrong(_)));
        assert!(is_refused(sign_in(&passkey)), "unknown");
        passkey.create(&accounts).unwrap();
        let again = passkey.create(&accounts);
        assert!(matches!(again, Err(Refusal::Invalid(_))));
        assert_eq!(accounts.account().unwrap()["passkeys"][0]["id"], "AQID");

        assert!(is_refused(sign_in(&passkey)), "the counter is the same");
        passkey.counter = 2;
        let login = passkey.login(&accounts.login_challenge());
        let session = accounts.sign_in_with_passkey(HERE, &login).unwrap();
        assert!(accounts.is_session(&token(&session)).unwrap());
        passkey.counter = 3;
        assert!(is_refused(accounts.sign_in_with_passkey(HERE, &login)));

        // Everything that could be wrong, one by one
        let other = Passkey::new().key;
        let key = std::mem::replace(&mut passkey.key, other);
        assert!(is_refused(sign_in(&passkey)), "another key");
        passkey.key = key;
        passkey.origin = "https://example.com";
        assert!(is_refused(sign_in(&passkey)), "another website");
        passkey.origin = ORIGIN;
        passkey.flags = 1;
        assert!(is_refused(sign_in(&passkey)), "without a PIN");
        passkey.flags = 0b101;
        let mut request = PasskeyRequest {
            password: "wrong".into(),
        };
        let options = accounts.passkey_options(&request);
        assert!(matches!(options, Err(Refusal::Invalid(_))));
        request.password = PASSWORD.into();
        let options = accounts.passkey_options(&request).unwrap();
        let old = accounts.challenges.issue_at(Purpose::Get, now() - 301);
        let foreign = Challenges::new().issue(Purpose::Get);
        for challenge in [options["challenge"].as_str().unwrap(), &old, &foreign, ""] {
            let login = passkey.login(challenge);
            let result = accounts.sign_in_with_passkey(HERE, &login);
            assert!(is_refused(result), "{challenge}");
        }
        sign_in(&passkey).unwrap();

        accounts.remove_passkey("AQID").unwrap();
        assert!(matches!(
            accounts.remove_passkey("AQID"),
            Err(Refusal::Missing)
        ));
        passkey.counter = 4;
        assert!(is_refused(sign_in(&passkey)), "removed");
    }
}
