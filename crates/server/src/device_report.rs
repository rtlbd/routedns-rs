//! Tells the API which devices use a tenant, so that it can list them. It takes
//! the place of the device-binder of the HAProxy stack, and uses the same API.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, ensure};
use rdns_core::TenantId;
use rdns_core::metrics::{Counter, Metrics};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Semaphore, mpsc};
use tracing::{debug, info, warn};

use crate::api::{self, Api};
use crate::tls::Fingerprint;

/// How many reports can wait. More are lost, since clients come first.
const QUEUE: usize = 1000;
/// How many requests there are at the same time.
const REQUESTS: usize = 8;
const MAX_ANSWER: usize = 64 << 10;

/// A device that uses a tenant.
#[derive(Debug, Clone)]
pub(crate) struct Device {
    pub(crate) tenant: TenantId,
    pub(crate) address: IpAddr,
    pub(crate) fingerprint: Fingerprint,
}

pub struct Report {
    api: Arc<Client>,
    /// How soon to report a device again.
    pub(crate) interval: Duration,
    queue: mpsc::Sender<Device>,
    /// Until this is started.
    waiting: Mutex<Option<mpsc::Receiver<Device>>>,
    lost: Counter,
}

struct Client {
    api: Api,
    has_failed: AtomicBool,
    sent: Counter,
    /// The API has its own limit, which can differ after a restart of either.
    denied: Counter,
    failures: Counter,
}

#[derive(Deserialize)]
struct Answer {
    allowed: bool,
}

impl Report {
    pub fn new(
        url: &str,
        key: &str,
        interval: Duration,
        metrics: &Metrics,
    ) -> anyhow::Result<Self> {
        ensure!(!interval.is_zero(), "interval must not be 0");
        let (queue, waiting) = mpsc::channel(QUEUE);
        let client = Client {
            api: Api::new(url, key, "HAProxy-DeviceBinder/2.0-JA3")?,
            has_failed: AtomicBool::new(false),
            sent: metrics.counter("device-lock.report.sent"),
            denied: metrics.counter("device-lock.report.denied"),
            failures: metrics.counter("device-lock.report.failure"),
        };
        Ok(Self {
            api: Arc::new(client),
            interval,
            queue,
            waiting: Mutex::new(Some(waiting)),
            lost: metrics.counter("device-lock.report.lost"),
        })
    }

    /// Never waits.
    pub(crate) fn send(&self, device: Device) {
        if self.queue.try_send(device).is_err() {
            self.lost.inc();
        }
    }

    pub(crate) fn start(&self) {
        let Some(mut waiting) = self.waiting.lock().unwrap().take() else {
            return;
        };
        let client = self.api.clone();
        tokio::spawn(async move {
            let requests = Arc::new(Semaphore::new(REQUESTS));
            while let Some(device) = waiting.recv().await {
                let Ok(permit) = requests.clone().acquire_owned().await else {
                    return;
                };
                let client = client.clone();
                tokio::spawn(async move {
                    client.report(&device).await;
                    drop(permit);
                });
            }
        });
    }
}

impl Client {
    async fn report(&self, device: &Device) {
        let result = self.bind(device).await;
        let failed_before = self.has_failed.swap(result.is_err(), Ordering::Relaxed);
        match result {
            Ok(allowed) => {
                self.sent.inc();
                if !allowed {
                    self.denied.inc();
                    debug!(tenant = %device.tenant, ip = %device.address, "the API has no place for this device");
                }
                if failed_before {
                    info!("devices are reported to the API again");
                }
            }
            Err(error) => {
                self.failures.inc();
                if !failed_before {
                    warn!("can't report devices to the API: {error:#}");
                }
            }
        }
    }

    async fn bind(&self, device: &Device) -> anyhow::Result<bool> {
        let address = device.address.to_string();
        let body = json!({
            "code": device.tenant.as_str(),
            "ip": address,
            "ja3": device.fingerprint.as_str(),
        });
        let request = self
            .api
            .request(Method::POST)
            .header("X-Real-IP", &address)
            .header("X-Forwarded-For", &address)
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string());
        // Which can also mean that the key is wrong, but then there is another
        // body.
        let body = api::send(request, Some(StatusCode::FORBIDDEN), MAX_ANSWER).await?;
        let answer: Answer = serde_json::from_slice(&body)
            .context("the API doesn't say if the device is allowed")?;
        Ok(answer.allowed)
    }
}
