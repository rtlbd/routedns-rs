//! The SQLite file of the panel: its account, queries and statistics.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use rusqlite::{Connection, TransactionBehavior};

/// Each one brings the file from the version with its index to the next.
const VERSIONS: [&str; 2] = [
    "
    CREATE TABLE account (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        name TEXT NOT NULL,
        password TEXT NOT NULL,
        -- For passkeys
        handle BLOB NOT NULL,
        -- The secret of the app that shows codes
        totp BLOB,
        -- The time of the last code, which can't be used again
        totp_step INTEGER NOT NULL DEFAULT 0
    ) STRICT;
    CREATE TABLE setup_code (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        hash BLOB NOT NULL,
        expires INTEGER
    ) STRICT;
    CREATE TABLE sessions (
        hash BLOB PRIMARY KEY,
        keep INTEGER NOT NULL,
        used INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE passkeys (
        id BLOB PRIMARY KEY,
        name TEXT NOT NULL,
        host TEXT NOT NULL,
        algorithm INTEGER NOT NULL,
        public_key BLOB NOT NULL,
        counter INTEGER NOT NULL,
        created INTEGER NOT NULL,
        used INTEGER
    ) STRICT;
    CREATE TABLE queries (
        id INTEGER PRIMARY KEY,
        -- In microseconds, like elapsed
        time INTEGER NOT NULL,
        client TEXT NOT NULL,
        tenant TEXT NOT NULL,
        listener TEXT NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        rcode TEXT NOT NULL,
        status TEXT NOT NULL,
        elapsed INTEGER NOT NULL,
        details TEXT NOT NULL
    ) STRICT;
    CREATE TABLE minutes (
        start INTEGER PRIMARY KEY,
        queries INTEGER NOT NULL,
        blocked INTEGER NOT NULL,
        rate_limited INTEGER NOT NULL,
        errors INTEGER NOT NULL,
        cached INTEGER NOT NULL,
        elapsed INTEGER NOT NULL
    ) STRICT;
    -- How often each value was seen, in periods of several lengths
    CREATE TABLE top (
        length INTEGER NOT NULL,
        start INTEGER NOT NULL,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        count INTEGER NOT NULL,
        elapsed INTEGER NOT NULL,
        PRIMARY KEY (length, start, kind, value)
    ) STRICT, WITHOUT ROWID;
",
    "
    -- What the machine did in each minute, on average
    CREATE TABLE machine (
        start INTEGER PRIMARY KEY,
        cpu REAL NOT NULL,
        memory REAL NOT NULL,
        load REAL NOT NULL,
        received REAL NOT NULL,
        sent REAL NOT NULL,
        -- UDP packets
        lost INTEGER NOT NULL
    ) STRICT;
",
];

/// Opens the file, and creates it first if there is none.
pub(crate) fn open(path: &Path) -> anyhow::Result<Connection> {
    let open = || {
        // Only for this user. The files next to it get the same permissions.
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        let mut database = Connection::open(path)?;
        // Another connection may be writing.
        database.busy_timeout(Duration::from_secs(5))?;
        database.pragma_update(None, "journal_mode", "wal")?;
        // The last changes can get lost if the power fails, but not the rest.
        database.pragma_update(None, "synchronous", "normal")?;
        update(&mut database)?;
        anyhow::Ok(database)
    };
    open().with_context(|| format!("can't open {}", path.display()))
}

fn update(database: &mut Connection) -> anyhow::Result<()> {
    let transaction = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: u32 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let new = VERSIONS.get(version as usize..);
    let new = new.context("the file is from a newer version of this program")?;
    for commands in new {
        transaction.execute_batch(commands)?;
    }
    transaction.pragma_update(None, "user_version", VERSIONS.len() as u32)?;
    transaction.commit()?;
    Ok(())
}
