//! Keeps the answers in memory across a restart.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};

use crate::entry::Entry;
use crate::key::Key;

/// Followed by key and entry for each answer, with their lengths.
const MAGIC: &[u8] = b"rdns-cache-1\n";

#[derive(Debug, Clone)]
pub struct CacheFile {
    pub path: PathBuf,
    /// How often to save, besides at the end.
    pub save_interval: Option<Duration>,
}

impl CacheFile {
    /// What was saved and hasn't expired. Nothing if there is no file yet.
    pub(crate) async fn load(&self) -> anyhow::Result<Vec<(Key, Entry)>> {
        let data = match tokio::fs::read(&self.path).await {
            Ok(data) => data,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        parse(&data).context("not a valid cache file")
    }

    pub(crate) async fn save(
        &self,
        entries: moka::sync::Cache<Key, Arc<Entry>>,
    ) -> anyhow::Result<()> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            // There is always a complete file, also if this is interrupted.
            let mut temporary = path.clone().into_os_string();
            temporary.push(".new");
            // The names that people look up are nobody else's business.
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true).mode(0o600);
            let mut file = BufWriter::new(options.open(&temporary)?);
            write(&mut file, &entries)?;
            file.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            std::fs::rename(&temporary, &path)?;
            Ok(())
        })
        .await?
    }
}

fn write(
    file: &mut BufWriter<File>,
    entries: &moka::sync::Cache<Key, Arc<Entry>>,
) -> anyhow::Result<()> {
    file.write_all(MAGIC)?;
    for (key, entry) in entries {
        for part in [key.encode(), entry.encode()] {
            file.write_all(&u32::try_from(part.len())?.to_be_bytes())?;
            file.write_all(&part)?;
        }
    }
    Ok(())
}

fn parse(data: &[u8]) -> anyhow::Result<Vec<(Key, Entry)>> {
    let mut data = data.strip_prefix(MAGIC).context("wrong format")?;
    let mut entries = Vec::new();
    while !data.is_empty() {
        let (key, entry) = (part(&mut data)?, part(&mut data)?);
        // Without a time for answers that are older than this machine runs.
        if let (Some(key), Some(entry)) = (Key::decode(key), Entry::decode(entry))
            && !entry.remaining().is_zero()
        {
            entries.push((key, entry));
        }
    }
    Ok(entries)
}

/// Takes the next part off the front.
fn part<'a>(data: &mut &'a [u8]) -> anyhow::Result<&'a [u8]> {
    let (len, rest) = data.split_first_chunk().context("too short")?;
    let len = u32::from_be_bytes(*len) as usize;
    ensure!(len <= rest.len(), "too short");
    let (part, rest) = rest.split_at(len);
    *data = rest;
    Ok(part)
}
