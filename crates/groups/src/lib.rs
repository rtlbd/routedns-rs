//! Pipeline stages that decide where a query goes or change its answer.

mod blocklist;
mod fail_back;
mod modify;
mod query_log;
mod rate_limit;
mod router;
pub mod rules;

pub use blocklist::{Blocklist, Location, Source};
pub use fail_back::FailBack;
pub use modify::{EcsModifier, EcsOperation, TtlModifier};
pub use query_log::{LogWriter, QueryLog};
pub use rate_limit::{IpRateLimiter, Limit, TenantRateLimiter};
pub use router::{Route, Router};

#[cfg(test)]
mod testing;
