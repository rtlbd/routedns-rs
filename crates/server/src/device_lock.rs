//! Limits how many devices use one tenant, like `ip_lock.lua` in HAProxy.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ipnet::IpNet;
use rdns_core::{Service, TenantId};
use tokio_util::sync::CancellationToken;

use crate::connections::client_network;
use crate::device_report::{self, Report};
use crate::tls::Fingerprint;

pub struct DeviceLock {
    /// For each tenant.
    devices: usize,
    /// How long a device keeps its place after its last connection.
    ttl: Duration,
    tenants: Mutex<HashMap<TenantId, HashMap<Device, Place>>>,
    next: AtomicU64,
    report: Option<Report>,
}

/// What tells devices apart.
type Device = (IpNet, Fingerprint);

struct Place {
    /// The open connections, and how to close them.
    connections: HashMap<u64, CancellationToken>,
    /// Counts when there are no open connections.
    until: Instant,
    /// The first one. With IPv6, they change, but it is still one device.
    address: IpAddr,
    reported: Option<Instant>,
}

/// A device, as the admin API shows it.
pub(crate) struct Listed {
    pub id: String,
    pub address: IpAddr,
    pub connections: usize,
    /// `None` while it is connected.
    pub expires_in: Option<Duration>,
}

/// Names a device in the admin API. It is the same as long as the server runs.
fn id(device: &Device) -> String {
    let mut hasher = DefaultHasher::new();
    device.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

impl Place {
    fn is_taken(&self, now: Instant) -> bool {
        !self.connections.is_empty() || self.until > now
    }

    /// Unless that was done a short time ago.
    fn report(
        &mut self,
        report: &Report,
        tenant: &TenantId,
        fingerprint: &Fingerprint,
        now: Instant,
    ) {
        let is_recent = |time| now.saturating_duration_since(time) < report.interval;
        if !self.reported.is_some_and(is_recent) {
            self.reported = Some(now);
            report.send(device_report::Device {
                tenant: tenant.clone(),
                address: self.address,
                fingerprint: fingerprint.clone(),
            });
        }
    }
}

/// A connection of a device that has a place, until this is dropped.
pub(crate) struct Held {
    lock: Arc<DeviceLock>,
    tenant: TenantId,
    device: Device,
    number: u64,
}

impl DeviceLock {
    pub fn new(devices: usize, ttl: Duration) -> Self {
        Self {
            devices,
            ttl,
            tenants: Mutex::default(),
            next: AtomicU64::default(),
            report: None,
        }
    }

    /// Tells the API about devices that have a place, once this is started.
    pub fn with_report(mut self, report: Report) -> Self {
        self.report = Some(report);
        self
    }

    /// Reports the devices that are still connected, or else the API forgets
    /// them.
    fn report_again(&self, now: Instant) {
        let Some(report) = &self.report else { return };
        for (tenant, places) in self.tenants.lock().unwrap().iter_mut() {
            for ((_, fingerprint), place) in places.iter_mut() {
                if !place.connections.is_empty() {
                    place.report(report, tenant, fingerprint, now);
                }
            }
        }
    }

    /// Asks for a place for the device with this connection, which `close`
    /// closes. `None` if other devices have all of them.
    pub(crate) fn enter(
        self: &Arc<Self>,
        tenant: &TenantId,
        address: IpAddr,
        fingerprint: Fingerprint,
        close: CancellationToken,
    ) -> Option<Held> {
        self.enter_at(tenant, address, fingerprint, close, Instant::now())
    }

    fn enter_at(
        self: &Arc<Self>,
        tenant: &TenantId,
        address: IpAddr,
        fingerprint: Fingerprint,
        close: CancellationToken,
        now: Instant,
    ) -> Option<Held> {
        let device = (client_network(address), fingerprint);
        let mut tenants = self.tenants.lock().unwrap();
        let places = tenants.entry(tenant.clone()).or_default();
        places.retain(|_, place| place.is_taken(now));
        if !places.contains_key(&device) && places.len() >= self.devices {
            return None;
        }
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let place = places.entry(device.clone()).or_insert_with(|| Place {
            connections: HashMap::new(),
            until: now,
            address: address.to_canonical(),
            reported: None,
        });
        place.connections.insert(number, close);
        if let Some(report) = &self.report {
            place.report(report, tenant, &device.1, now);
        }
        Some(Held {
            lock: self.clone(),
            tenant: tenant.clone(),
            device,
            number,
        })
    }

    /// How many devices a tenant may have, and how long they keep a place.
    pub(crate) fn limits(&self) -> (usize, Duration) {
        (self.devices, self.ttl)
    }

    /// How many places of each tenant are taken.
    pub(crate) fn count(&self) -> HashMap<TenantId, usize> {
        let now = Instant::now();
        let tenants = self.tenants.lock().unwrap();
        let counts = tenants.iter().map(|(tenant, places)| {
            let taken = places.values().filter(|place| place.is_taken(now));
            (tenant.clone(), taken.count())
        });
        counts.collect()
    }

    /// The devices of a tenant that have a place.
    pub(crate) fn list(&self, tenant: &TenantId) -> Vec<Listed> {
        let now = Instant::now();
        let tenants = self.tenants.lock().unwrap();
        let places = tenants.get(tenant).into_iter().flatten();
        let mut devices: Vec<_> = places
            .filter(|(_, place)| place.is_taken(now))
            .map(|(device, place)| Listed {
                id: id(device),
                address: place.address,
                connections: place.connections.len(),
                expires_in: place
                    .connections
                    .is_empty()
                    .then(|| place.until.saturating_duration_since(now)),
            })
            .collect();
        devices.sort_by(|a, b| (a.address, &a.id).cmp(&(b.address, &b.id)));
        devices
    }

    /// Frees the place of one device, and closes its connections. Returns
    /// whether it had one.
    pub(crate) fn remove(&self, tenant: &TenantId, device: &str) -> bool {
        let mut tenants = self.tenants.lock().unwrap();
        let Some(places) = tenants.get_mut(tenant) else {
            return false;
        };
        let known = places.keys().find(|known| id(known) == device).cloned();
        let Some(place) = known.and_then(|known| places.remove(&known)) else {
            return false;
        };
        for close in place.connections.values() {
            close.cancel();
        }
        true
    }

    /// Frees all places of a tenant and closes the connections, so that its
    /// devices have to ask again. Returns the addresses of those devices.
    pub(crate) fn reset(&self, tenant: &TenantId) -> Vec<IpAddr> {
        let places = self.tenants.lock().unwrap().remove(tenant);
        let mut addresses = Vec::new();
        for ((network, _), place) in places.unwrap_or_default() {
            addresses.push(network.addr());
            for close in place.connections.values() {
                close.cancel();
            }
        }
        addresses
    }
}

#[async_trait]
impl Service for DeviceLock {
    /// Only needed with a report.
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(report) = &self.report else {
            return Ok(());
        };
        report.start();
        let pause = (report.interval / 5).max(Duration::from_millis(10));
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(pause).await;
                let Some(this) = this.upgrade() else { return };
                this.report_again(Instant::now());
            }
        });
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut tenants = self.lock.tenants.lock().unwrap();
        let places = tenants.get_mut(&self.tenant);
        // After a reset, the place may belong to newer connections.
        if let Some(place) = places.and_then(|places| places.get_mut(&self.device))
            && place.connections.remove(&self.number).is_some()
        {
            place.until = Instant::now() + self.lock.ttl;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(600);

    fn tenant(code: &str) -> TenantId {
        TenantId::new(code).unwrap()
    }

    /// The arguments are the last number of the address, and the fingerprint.
    fn enter(lock: &Arc<DeviceLock>, address: u8, fingerprint: u64, now: Instant) -> Option<Held> {
        let address = IpAddr::from([192, 0, 2, address]);
        let fingerprint = Fingerprint(fingerprint.to_string().into());
        lock.enter_at(&tenant("a"), address, fingerprint, <_>::default(), now)
    }

    #[test]
    fn counts_addresses_and_fingerprints() {
        let lock = Arc::new(DeviceLock::new(2, TTL));
        let now = Instant::now();
        let _first = enter(&lock, 1, 1, now).unwrap();
        let _second = enter(&lock, 1, 2, now).unwrap();
        assert!(enter(&lock, 1, 3, now).is_none());
        assert!(enter(&lock, 2, 1, now).is_none());
        // A known device can have several connections.
        assert!(enter(&lock, 1, 1, now).is_some());
        // The other tenant has its own places.
        let address = IpAddr::from([192, 0, 2, 3]);
        let other = lock.enter(
            &tenant("b"),
            address,
            Fingerprint("3".into()),
            <_>::default(),
        );
        assert!(other.is_some());
    }

    #[test]
    fn keeps_the_place_for_a_while() {
        let lock = Arc::new(DeviceLock::new(1, TTL));
        let now = Instant::now();
        let first = enter(&lock, 1, 1, now);
        // However long it is connected.
        assert!(enter(&lock, 2, 1, now + TTL * 9).is_none());
        drop(first);
        assert!(enter(&lock, 2, 1, now + TTL - Duration::from_secs(1)).is_none());
        assert!(enter(&lock, 1, 1, now + Duration::from_secs(1)).is_some());
        assert!(enter(&lock, 2, 1, now + TTL * 2).is_some());
    }

    #[test]
    fn lists_and_removes_devices() {
        let lock = Arc::new(DeviceLock::new(3, TTL));
        let (a, now) = (tenant("a"), Instant::now());
        let close = CancellationToken::new();
        let address = IpAddr::from([192, 0, 2, 1]);
        let first = lock.enter(&a, address, Fingerprint("1".into()), close.clone());
        drop(enter(&lock, 2, 1, now));
        let list = lock.list(&a);
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].address, list[0].connections), (address, 1));
        assert!(list[0].expires_in.is_none());
        assert!(list[1].connections == 0 && list[1].expires_in > Some(TTL / 2));
        assert_eq!(lock.count(), HashMap::from([(a.clone(), 2)]));

        assert!(!lock.remove(&a, "0") && !lock.remove(&tenant("b"), &list[0].id));
        assert!(lock.remove(&a, &list[0].id) && close.is_cancelled());
        assert!(!lock.remove(&a, &list[0].id));
        drop(first);
        assert_eq!(lock.list(&a).len(), 1);
    }

    #[test]
    fn a_reset_closes_connections() {
        let lock = Arc::new(DeviceLock::new(1, TTL));
        let close = CancellationToken::new();
        let address: IpAddr = "2001:db8::1:2:3:4".parse().unwrap();
        let old = lock.enter(
            &tenant("a"),
            address,
            Fingerprint("1".into()),
            close.clone(),
        );
        assert!(lock.reset(&tenant("b")).is_empty() && !close.is_cancelled());
        let network: IpAddr = "2001:db8::".parse().unwrap();
        assert_eq!(lock.reset(&tenant("a")), [network]);
        assert!(close.is_cancelled());
        // The end of the old connection doesn't end the new one.
        let _new = lock.enter(
            &tenant("a"),
            address,
            Fingerprint("1".into()),
            <_>::default(),
        );
        drop(old);
        assert!(enter(&lock, 2, 2, Instant::now() + TTL * 2).is_none());
    }
}
