//! Pipeline stages that decide where a query goes or change its answer.

mod adblock;
mod balance;
mod bd_domains;
mod blocklist;
mod fail_back;
mod failure;
mod fastest_tcp;
mod geo;
mod lists;
mod log;
mod modify;
mod networks;
mod own_names;
mod patterns;
mod query_log;
mod rate_limit;
mod records;
mod router;
mod rules;
mod static_answer;
mod syslog;
mod template;

pub use balance::{Fastest, Random, RoundRobin};
pub use bd_domains::{BdDomainList, BdDomains, BdFound, BdList, BdNames, BdTable};
pub use blocklist::{
    Blocklist, BlocklistOptions, ClientBlocklist, ResponseBlocklist, ResponseBlocklistOptions,
    ResponseLists,
};
pub use fail_back::FailBack;
pub use failure::Failures;
pub use fastest_tcp::FastestTcp;
pub use lists::{List, ListFailure, Lists, Location, NameLists, NetworkLists, Source};
pub use log::LogWriter;
pub use modify::{
    EcsModifier, EcsOperation, EdnsModifier, Replace, ResponseCollapse, ResponseMinimize,
    TruncateRetry, TtlModifier, TtlSelect,
};
pub use networks::{NetworkFormat, Networks};
pub use own_names::{Action, OwnNames};
pub use query_log::{LogFormat, QueryLog, answer_texts};
pub use rate_limit::{IpRateLimiter, Limit, TenantRateLimiter};
pub use records::class as parse_class;
pub use router::{Conditions, Route, Router};
pub use rules::{Format, Rules};
pub use static_answer::{DropAll, ExtendedError, StaticOptions, StaticResponder};
pub use syslog::{Syslog, SyslogOptions, SyslogServer};
pub use template::Template;

#[cfg(test)]
mod testing;
