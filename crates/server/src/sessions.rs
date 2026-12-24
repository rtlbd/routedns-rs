//! The connections that are open, to show them and to close those of clients
//! that may no longer connect.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use rdns_core::TenantId;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct Sessions(Mutex<State>);

#[derive(Default)]
struct State {
    open: HashMap<u64, Session>,
    next: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub address: IpAddr,
    /// Only if this server has found it by the server name.
    pub tenant: Option<TenantId>,
    pub listener: Arc<str>,
    pub since: Timestamp,
    close: CancellationToken,
}

/// An open connection, until this is dropped.
pub(crate) struct Tracked {
    sessions: Arc<Sessions>,
    number: u64,
}

impl Sessions {
    /// Adds a connection, which `close` closes.
    pub(crate) fn track(
        self: &Arc<Self>,
        address: IpAddr,
        tenant: Option<TenantId>,
        listener: Arc<str>,
        close: CancellationToken,
    ) -> Tracked {
        let session = Session {
            address: address.to_canonical(),
            tenant,
            listener,
            since: Timestamp::now(),
            close,
        };
        let state = &mut *self.0.lock().unwrap();
        let number = state.next;
        state.next += 1;
        state.open.insert(number, session);
        Tracked {
            sessions: self.clone(),
            number,
        }
    }

    pub(crate) fn close(&self, is_unwanted: impl Fn(&Session) -> bool) {
        let state = self.0.lock().unwrap();
        for session in state.open.values().filter(|session| is_unwanted(session)) {
            session.close.cancel();
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.0.lock().unwrap().open.len()
    }

    /// How many connections each tenant has.
    pub(crate) fn count_by_tenant(&self) -> HashMap<TenantId, usize> {
        let mut counts = HashMap::new();
        let state = self.0.lock().unwrap();
        for tenant in state.open.values().filter_map(|s| s.tenant.as_ref()) {
            *counts.entry(tenant.clone()).or_default() += 1;
        }
        counts
    }

    /// The oldest first.
    pub(crate) fn of_tenant(&self, tenant: &TenantId) -> Vec<Session> {
        let state = self.0.lock().unwrap();
        let of_tenant = |session: &&Session| session.tenant.as_ref() == Some(tenant);
        let mut sessions: Vec<_> = state.open.values().filter(of_tenant).cloned().collect();
        sessions.sort_by_key(|session| session.since);
        sessions
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.sessions.0.lock().unwrap().open.remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes_only_what_it_should() {
        let sessions = Arc::new(Sessions::default());
        let track = |address: &str, tenant| {
            let close = CancellationToken::new();
            let tenant = TenantId::new(tenant);
            let address = address.parse().unwrap();
            let tracked = sessions.track(address, tenant, "dot".into(), close.clone());
            (tracked, close)
        };
        let (first, closed) = track("::ffff:192.0.2.1", "a");
        let (_second, other) = track("192.0.2.2", "a");
        let (_third, _) = track("192.0.2.2", "");
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        sessions.close(|session| session.address == address);
        assert!(closed.is_cancelled() && !other.is_cancelled());

        let a = TenantId::new("a").unwrap();
        assert_eq!(sessions.count(), 3);
        assert_eq!(sessions.count_by_tenant(), HashMap::from([(a.clone(), 2)]));
        drop(first);
        assert_eq!(sessions.of_tenant(&a).len(), 1);
    }
}
