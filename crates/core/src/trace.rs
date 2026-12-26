//! What the stages of the pipeline did with a query, for logs and statistics.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};

use crate::{Answer, ResolveError};

/// Collects notes about one query. Clones share them.
#[derive(Debug, Clone, Default)]
pub struct Trace(Arc<Mutex<Notes>>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notes {
    /// The rule that decided last about the query or its answer. It can also
    /// have sent the query to another resolver instead of blocking it.
    pub rule: Option<Rule>,
    /// The client or its tenant was over a rate limit.
    pub limited: bool,
    /// Whether the answer was in a cache, if there is one.
    pub cached: Option<bool>,
    /// The upstream server that answered.
    pub upstream: Option<Upstream>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// ID of the group that has the list.
    pub group: String,
    /// Empty if the group doesn't know.
    pub list: String,
    pub rule: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub id: String,
    pub elapsed: Duration,
}

impl Trace {
    pub fn rule(&self, group: &str, list: &str, rule: &str) {
        self.0.lock().unwrap().rule = Some(Rule {
            group: group.to_owned(),
            list: list.to_owned(),
            rule: rule.to_owned(),
        });
    }

    pub fn limited(&self) {
        self.0.lock().unwrap().limited = true;
    }

    /// With several caches, the last one that was asked counts.
    pub fn cached(&self, hit: bool) {
        self.0.lock().unwrap().cached = Some(hit);
    }

    pub fn upstream(&self, id: &str, elapsed: Duration) {
        self.0.lock().unwrap().upstream = Some(Upstream {
            id: id.to_owned(),
            elapsed,
        });
    }

    pub fn notes(&self) -> Notes {
        self.0.lock().unwrap().clone()
    }

    /// Without a copy, for the last one who needs them.
    pub fn take(&self) -> Notes {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// What became of a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    Allowed,
    Blocked,
    RateLimited,
    Error,
}

impl Status {
    /// A name that doesn't exist isn't blocked, unless it was this server that
    /// said so.
    pub fn new(result: &Result<Answer, ResolveError>, notes: &Notes) -> Self {
        let refusal = if notes.limited {
            Self::RateLimited
        } else {
            Self::Blocked
        };
        let (message, is_policy) = match result {
            Ok(Answer::Upstream(answer)) => (answer.message(), false),
            Ok(Answer::Policy(message)) => (message, true),
            Ok(Answer::Drop) => return refusal,
            Err(_) => return Self::Error,
        };
        match message.metadata.response_code {
            ResponseCode::NoError if is_sinkhole(message) => Self::Blocked,
            ResponseCode::NoError => Self::Allowed,
            ResponseCode::NXDomain if is_policy => Self::Blocked,
            ResponseCode::NXDomain => Self::Allowed,
            ResponseCode::Refused if is_policy => refusal,
            _ => Self::Error,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::RateLimited => "rate_limited",
            Self::Error => "error",
        }
    }
}

/// Whether all addresses are `0.0.0.0` or `::`, which is how many servers
/// block names.
fn is_sinkhole(message: &Message) -> bool {
    let mut addresses = message.answers.iter().filter_map(|r| r.data.ip_addr());
    let first = addresses.next();
    first.is_some_and(|ip| ip.is_unspecified()) && addresses.all(|ip| ip.is_unspecified())
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record};

    use super::*;
    use crate::{UpstreamAnswer, reply};

    #[test]
    fn status_depends_on_the_origin() {
        let message = |code| reply(&Message::query(), code);
        let with_address = |last| {
            let mut message = message(ResponseCode::NoError);
            let data = RData::A(A::new(0, 0, 0, last));
            message.add_answer(Record::from_rdata(Name::root(), 60, data));
            message
        };
        let upstream = |message| Ok(Answer::Upstream(UpstreamAnswer::new(message)));
        let policy = |message| Ok(Answer::Policy(message));
        let limited = Notes {
            limited: true,
            ..Notes::default()
        };
        let none = Notes::default();
        use ResponseCode::{NXDomain, NoError, Refused, ServFail};
        for (result, notes, expected) in [
            (upstream(message(NoError)), &none, Status::Allowed),
            (upstream(message(NXDomain)), &none, Status::Allowed),
            (upstream(message(ServFail)), &none, Status::Error),
            (upstream(message(Refused)), &none, Status::Error),
            (upstream(with_address(0)), &none, Status::Blocked),
            (upstream(with_address(1)), &none, Status::Allowed),
            (policy(message(NoError)), &none, Status::Allowed),
            (policy(message(NXDomain)), &none, Status::Blocked),
            (policy(message(Refused)), &none, Status::Blocked),
            (policy(message(Refused)), &limited, Status::RateLimited),
            (upstream(message(NoError)), &limited, Status::Allowed),
            (Ok(Answer::Drop), &none, Status::Blocked),
            (Ok(Answer::Drop), &limited, Status::RateLimited),
            (Err(ResolveError("down".into())), &none, Status::Error),
        ] {
            assert_eq!(Status::new(&result, notes), expected, "{result:?}");
        }
    }
}
