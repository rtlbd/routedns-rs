use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use rdns_core::{Answer, ResolveError};

use crate::static_answer::EXTENDED_ERROR;

/// Which answers count as a failure of the resolver, besides errors.
#[derive(Debug, Default, Clone, Copy)]
pub struct Failures {
    pub servfail: bool,
    /// No records, or only aliases without their target.
    pub empty: bool,
}

impl Failures {
    pub(crate) fn is_failure(self, result: &Result<Answer, ResolveError>) -> bool {
        match result {
            Err(_) => true,
            Ok(answer) => answer.message().is_some_and(|message| {
                self.servfail && message.metadata.response_code == ResponseCode::ServFail
                    || self.empty && is_empty(message) && !is_blocked(message)
            }),
        }
    }
}

fn is_empty(message: &Message) -> bool {
    let mut types = message.answers.iter().map(|record| record.record_type());
    types.all(|record_type| record_type == RecordType::CNAME)
}

/// Whether the server says that it left the answer out on purpose. Another one
/// shouldn't be asked then.
fn is_blocked(message: &Message) -> bool {
    const BLOCKED_CENSORED_FILTERED: [u16; 3] = [15, 16, 17];
    let edns = message.edns.as_ref();
    let option = edns.and_then(|edns| edns.option(EdnsCode::from(EXTENDED_ERROR)));
    let Some(EdnsOption::Unknown(_, data)) = option else {
        return false;
    };
    data.first_chunk()
        .is_some_and(|code| BLOCKED_CENSORED_FILTERED.contains(&u16::from_be_bytes(*code)))
}
