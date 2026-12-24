//! Files that other programs change while the server runs.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tracing::warn;

#[async_trait]
pub(crate) trait Reload: Send + Sync + 'static {
    /// What is in the files, for the log.
    const WHAT: &str;

    /// Reads the files, or changes nothing.
    async fn load(&self) -> anyhow::Result<()>;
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
