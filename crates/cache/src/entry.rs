use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::Message;
use rdns_core::records_mut;
use tokio::time::Instant;

/// Of the encoding, and of the names of keys in a server.
pub(crate) const VERSION: u8 = 1;
const PREFETCHABLE: u8 = 1;
/// Version, flags, time stored in milliseconds, lifetime in seconds.
const HEADER: usize = 1 + 1 + 8 + 4;

pub(crate) struct Entry {
    /// The answer as sent by the server. It takes far less memory than a
    /// parsed one.
    pub(crate) wire: Box<[u8]>,
    pub(crate) stored: Instant,
    pub(crate) lifetime: Duration,
    /// Whether to get a new answer shortly before this one expires.
    pub(crate) prefetchable: bool,
}

impl Entry {
    pub(crate) fn remaining(&self) -> Duration {
        self.lifetime.saturating_sub(self.stored.elapsed())
    }

    /// The answer to this query, with TTLs reduced by its age, unless it has
    /// expired.
    pub(crate) fn answer(&self, query: &Message) -> Option<Message> {
        let age = self.stored.elapsed();
        if age >= self.lifetime {
            return None;
        }
        let mut message = Message::from_vec(&self.wire).ok()?;
        let age = u32::try_from(age.as_secs()).ok()?;
        for record in records_mut(&mut message) {
            record.ttl = record.ttl.checked_sub(age).filter(|ttl| *ttl > 0)?;
        }
        adapt(&mut message, query);
        Some(message)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let stored = since_epoch().saturating_sub(self.stored.elapsed());
        let mut value = Vec::with_capacity(HEADER + self.wire.len());
        value.push(VERSION);
        value.push(if self.prefetchable { PREFETCHABLE } else { 0 });
        value.extend((stored.as_millis() as u64).to_be_bytes());
        value.extend((self.lifetime.as_secs() as u32).to_be_bytes());
        value.extend(&self.wire);
        value
    }

    pub(crate) fn decode(value: &[u8]) -> Option<Self> {
        let (header, wire) = value.split_first_chunk::<HEADER>()?;
        let [version, flags, rest @ ..] = header;
        if *version != VERSION {
            return None;
        }
        let (stored, lifetime) = rest.split_first_chunk::<8>()?;
        let stored = Duration::from_millis(u64::from_be_bytes(*stored));
        let lifetime = u32::from_be_bytes(lifetime.try_into().ok()?);
        // The clock may have been set back since.
        let age = since_epoch().saturating_sub(stored);
        Some(Self {
            wire: wire.into(),
            stored: Instant::now().checked_sub(age)?,
            lifetime: Duration::from_secs(lifetime.into()),
            prefetchable: flags & PREFETCHABLE != 0,
        })
    }
}

/// Turns the answer to an equal query into one to this query.
pub(crate) fn adapt(message: &mut Message, query: &Message) {
    message.metadata.id = query.metadata.id;
    message.metadata.recursion_desired = query.metadata.recursion_desired;
    // With the case of this query, not that of the other one.
    message.queries.clone_from(&query.queries);
}

fn since_epoch() -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_keep_the_age() {
        let entry = Entry {
            wire: [1, 2, 3].into(),
            stored: Instant::now() - Duration::from_secs(50),
            lifetime: Duration::from_secs(300),
            prefetchable: true,
        };
        let value = entry.encode();
        let decoded = Entry::decode(&value).unwrap();
        assert_eq!(decoded.wire, entry.wire);
        assert_eq!(decoded.lifetime, entry.lifetime);
        assert!(decoded.prefetchable);
        let age = decoded.stored.elapsed().as_secs_f64();
        assert!((49.9..51.0).contains(&age), "{age}");

        assert!(Entry::decode(&value[..HEADER - 1]).is_none());
        let mut other_version = value;
        other_version[0] = 9;
        assert!(Entry::decode(&other_version).is_none());
    }
}
