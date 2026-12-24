//! Limits for the connections of each client address and each tenant, like
//! those in HAProxy.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use rdns_core::TenantId;

/// Clients can choose the rest of an IPv6 address themselves.
const PREFIX6: u8 = 64;
/// Connections over QUIC whose client address may be forged, in one window.
/// After that, clients have to prove that the address is theirs.
const MAX_UNPROVEN: u32 = 1000;

/// The addresses that belong to the same client as this one.
pub(crate) fn client_network(address: IpAddr) -> IpNet {
    match address {
        IpAddr::V4(_) => IpNet::from(address),
        IpAddr::V6(_) => IpNet::new_assert(address, PREFIX6).trunc(),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limit {
    /// Connections at the same time.
    pub open: u32,
    /// New connections within `window`, whether they are accepted or not.
    pub new: u32,
    pub window: Duration,
}

/// Why a client can't connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// It has to prove its address first.
    Unproven,
    Reason(&'static str),
}

pub struct ConnectionLimits {
    /// Connections at the same time from all clients.
    total: u32,
    state: Mutex<State>,
}

struct State {
    open: u32,
    unproven: u32,
    addresses: Usage<IpNet>,
    tenants: Usage<TenantId>,
}

/// An accepted connection. It counts until this is dropped.
pub(crate) struct Permit {
    limits: Arc<ConnectionLimits>,
    key: Key,
}

enum Key {
    Address(IpNet),
    Tenant(TenantId),
}

impl ConnectionLimits {
    pub fn new(total: u32, address: Limit, tenant: Limit) -> Self {
        let now = Instant::now();
        Self {
            total,
            state: Mutex::new(State {
                open: 0,
                unproven: 0,
                addresses: Usage::new(address, now),
                tenants: Usage::new(tenant, now),
            }),
        }
    }

    /// Asks for a new connection from this address. It is `proven` unless
    /// someone else could have sent the packet.
    pub(crate) fn address(
        self: &Arc<Self>,
        address: IpAddr,
        proven: bool,
    ) -> Result<Permit, Refusal> {
        self.address_at(address, proven, Instant::now())
    }

    fn address_at(
        self: &Arc<Self>,
        address: IpAddr,
        proven: bool,
        now: Instant,
    ) -> Result<Permit, Refusal> {
        let key = client_network(address);
        let state = &mut *self.state.lock().unwrap();
        if state.addresses.advance(now) {
            state.unproven = 0;
        }
        if !proven {
            // Forged packets can't use up more than half of what the real
            // owner of the address may have, or fill the memory.
            if state.unproven >= MAX_UNPROVEN || state.addresses.is_half_used(&key, now) {
                return Err(Refusal::Unproven);
            }
            state.unproven += 1;
        }
        // Checked last, so that a client that never stops is still counted.
        state
            .addresses
            .connect(&key, now, state.open < self.total)
            .map_err(|limit| {
                Refusal::Reason(match limit {
                    Exceeded::Open => "address-connections",
                    Exceeded::New => "address-rate",
                    Exceeded::Total => "connections",
                })
            })?;
        state.open += 1;
        Ok(Permit {
            limits: self.clone(),
            key: Key::Address(key),
        })
    }

    /// Asks for a new connection of this tenant.
    pub(crate) fn tenant(self: &Arc<Self>, tenant: &TenantId) -> Result<Permit, &'static str> {
        let now = Instant::now();
        let state = &mut *self.state.lock().unwrap();
        state.tenants.advance(now);
        let result = state.tenants.connect(tenant, now, true);
        result.map_err(|limit| match limit {
            Exceeded::New => "tenant-rate",
            Exceeded::Open | Exceeded::Total => "tenant-connections",
        })?;
        Ok(Permit {
            limits: self.clone(),
            key: Key::Tenant(tenant.clone()),
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let state = &mut *self.limits.state.lock().unwrap();
        match &self.key {
            Key::Address(address) => {
                state.open -= 1;
                state.addresses.disconnect(address);
            }
            Key::Tenant(tenant) => state.tenants.disconnect(tenant),
        }
    }
}

enum Exceeded {
    Open,
    New,
    Total,
}

struct Usage<K> {
    limit: Limit,
    open: HashMap<K, u32>,
    /// New connections in the window that began at `started`, and in the one
    /// before it.
    current: HashMap<K, u32>,
    previous: HashMap<K, u32>,
    started: Instant,
}

impl<K: Eq + Hash + Clone> Usage<K> {
    fn new(limit: Limit, now: Instant) -> Self {
        assert!(!limit.window.is_zero());
        Self {
            limit,
            open: HashMap::new(),
            current: HashMap::new(),
            previous: HashMap::new(),
            started: now,
        }
    }

    /// Returns whether a new window begins.
    fn advance(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.started);
        if elapsed < self.limit.window {
            return false;
        }
        self.previous = std::mem::take(&mut self.current);
        self.started += self.limit.window;
        if elapsed >= self.limit.window * 2 {
            self.previous = HashMap::new();
            self.started = now;
        }
        true
    }

    /// About how many connections were new in the time of one window up to
    /// now. A plain count per window would allow twice the limit at its end.
    fn recent(&self, key: &K, now: Instant) -> f64 {
        let count = |counts: &HashMap<K, u32>| f64::from(counts.get(key).copied().unwrap_or(0));
        let elapsed = now.saturating_duration_since(self.started);
        let rest = 1.0 - elapsed.div_duration_f64(self.limit.window);
        count(&self.current) + count(&self.previous) * rest.max(0.0)
    }

    fn open(&self, key: &K) -> u32 {
        self.open.get(key).copied().unwrap_or(0)
    }

    fn is_half_used(&self, key: &K, now: Instant) -> bool {
        self.open(key) >= self.limit.open.div_ceil(2)
            || self.recent(key, now) >= f64::from(self.limit.new) / 2.0
    }

    fn connect(&mut self, key: &K, now: Instant, has_room: bool) -> Result<(), Exceeded> {
        let count = self.current.entry(key.clone()).or_default();
        *count = count.saturating_add(1);
        if self.recent(key, now) > f64::from(self.limit.new) {
            return Err(Exceeded::New);
        }
        if self.open(key) >= self.limit.open {
            return Err(Exceeded::Open);
        }
        if !has_room {
            return Err(Exceeded::Total);
        }
        *self.open.entry(key.clone()).or_default() += 1;
        Ok(())
    }

    fn disconnect(&mut self, key: &K) {
        if let Some(open) = self.open.get_mut(key) {
            *open -= 1;
            if *open == 0 {
                self.open.remove(key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(10);

    fn limits(total: u32, open: u32, new: u32) -> Arc<ConnectionLimits> {
        let limit = Limit {
            open,
            new,
            window: WINDOW,
        };
        Arc::new(ConnectionLimits::new(total, limit, limit))
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn reason(result: Result<Permit, Refusal>) -> Option<Refusal> {
        result.err()
    }

    #[test]
    fn limits_open_connections() {
        let limits = limits(3, 2, 100);
        let connect = |address| limits.address(ip(address), true);
        let first = connect("192.0.2.1").unwrap();
        let _second = connect("192.0.2.1").unwrap();
        let refused = Some(Refusal::Reason("address-connections"));
        assert_eq!(reason(connect("192.0.2.1")), refused);
        let _other = connect("2001:db8::1").unwrap();
        let refused = Some(Refusal::Reason("connections"));
        assert_eq!(reason(connect("192.0.2.3")), refused);
        drop(first);
        let _again = connect("192.0.2.1").unwrap();
        assert_eq!(limits.state.lock().unwrap().open, 3);
    }

    #[test]
    fn addresses_of_one_ipv6_network_count_together() {
        let limits = limits(9, 1, 100);
        let _first = limits.address(ip("2001:db8::1"), true).unwrap();
        assert!(limits.address(ip("2001:db8::ffff:1"), true).is_err());
        assert!(limits.address(ip("2001:db8:0:1::1"), true).is_ok());
    }

    #[test]
    fn limits_new_connections() {
        let limits = limits(9, 9, 4);
        let start = limits.state.lock().unwrap().addresses.started;
        let connect = |seconds: f64| {
            let now = start + Duration::from_secs_f64(seconds);
            limits.address_at(ip("192.0.2.1"), true, now).is_ok()
        };
        let results = [9.0; 5].map(connect);
        assert_eq!(results, [true, true, true, true, false]);
        // At the start of the next window, the previous one still counts.
        assert!(!connect(10.1));
        // Now only two of its five do, besides the last attempt and this one.
        assert!(connect(16.0));
        assert!(!connect(16.0));
        // After a long time, none do.
        assert_eq!([60.0; 5].map(connect), results);
    }

    #[test]
    fn forged_addresses_leave_room_for_the_owner() {
        for (open, new) in [(4, 100), (100, 4)] {
            let limits = limits(1000, open, new);
            let connect = |proven| limits.address(ip("192.0.2.1"), proven);
            let _forged = [connect(false).unwrap(), connect(false).unwrap()];
            for _ in 0..100 {
                assert_eq!(reason(connect(false)), Some(Refusal::Unproven));
            }
            let _owner = [connect(true).unwrap(), connect(true).unwrap()];
            assert!(connect(true).is_err());
        }
    }

    #[test]
    fn forged_addresses_do_not_fill_the_memory() {
        let limits = limits(u32::MAX, 9, 9);
        let start = limits.state.lock().unwrap().addresses.started;
        let connect = |address: u32, now| {
            let address = IpAddr::V4(address.into());
            limits.address_at(address, false, now).map(drop)
        };
        for address in 0..MAX_UNPROVEN {
            connect(address, start).unwrap();
        }
        assert_eq!(connect(MAX_UNPROVEN, start), Err(Refusal::Unproven));
        assert_eq!(connect(MAX_UNPROVEN, start + WINDOW), Ok(()));
        assert_eq!(limits.state.lock().unwrap().addresses.current.len(), 1);
    }

    #[test]
    fn limits_tenants_apart_from_addresses() {
        let limits = limits(1, 1, 2);
        let acme = TenantId::new("acme").unwrap();
        let first = limits.tenant(&acme).unwrap();
        assert_eq!(limits.tenant(&acme).err(), Some("tenant-connections"));
        assert!(limits.tenant(&TenantId::new("b").unwrap()).is_ok());
        assert!(limits.address(ip("192.0.2.1"), true).is_ok());
        drop(first);
        assert_eq!(limits.tenant(&acme).err(), Some("tenant-rate"));
        assert!(limits.state.lock().unwrap().tenants.open.is_empty());
    }
}
