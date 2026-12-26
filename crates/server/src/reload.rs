//! Files that change while the server runs.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tracing::warn;

#[async_trait]
pub(crate) trait Reload: Send + Sync + 'static {
    /// What is in the files, for the log.
    const WHAT: &str;

    /// Reads the files, or changes nothing.
    async fn load(&self) -> anyhow::Result<()>;
}

/// Writes a file so that others see all of it, or none.
pub(crate) async fn replace(path: &Path, text: &str) -> io::Result<()> {
    replace_with(path, text, 0o666).await
}

/// The same for a file with passwords, which only this user can read.
pub(crate) async fn replace_secret(path: &Path, text: &str) -> io::Result<()> {
    replace_with(path, text, 0o600).await
}

async fn replace_with(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(mode);
    let mut file = options.open(&temporary).await?;
    file.write_all(text.as_bytes()).await?;
    file.sync_all().await?;
    tokio::fs::rename(&temporary, path).await
}

/// Loads the files, and again after each `refresh` as long as `this` is used.
/// A failure isn't fatal, since most clients can be served without them.
pub(crate) async fn start<T: Reload>(this: &Arc<T>, refresh: Duration) {
    let mut failed = false;
    if let Err(error) = this.load().await {
        warn!("starting without any {}: {error:#}", T::WHAT);
        failed = true;
    }
    let this = Arc::downgrade(this);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(refresh).await;
            let Some(this) = this.upgrade() else {
                return;
            };
            let result = this.load().await;
            // Not every few seconds.
            if let Err(error) = &result
                && !failed
            {
                warn!("keeping the previous {}: {error:#}", T::WHAT);
            }
            failed = result.is_err();
        }
    });
}
