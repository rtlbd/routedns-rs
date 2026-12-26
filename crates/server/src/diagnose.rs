//! Why something doesn't work for a customer, as far as this server knows. The
//! DNS server and the proxy server each know their own part.

use std::collections::BTreeSet;
use std::net::IpAddr;

use jiff::{SignedDuration, Timestamp};
use rdns_core::TenantId;
use serde::Serialize;
use serde_json::{Value, json};

use crate::connections::client_network;
use crate::control::{Control, name};
use crate::passes::{Mode, Verdict, shown};
use crate::tenant_source::Subscription;
use crate::tenants::{Activity, Status, Visit};

/// Someone who was turned away before that has most likely moved on.
const RECENT: SignedDuration = SignedDuration::from_hours(1);

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Problem {
    /// For programs.
    id: &'static str,
    /// For the admin.
    text: String,
}

fn problem(id: &'static str, text: impl Into<String>) -> Problem {
    let text = text.into();
    Problem { id, text }
}

impl Control {
    /// `ip` is where the customer is at the moment, if that is known.
    pub(crate) fn diagnose(&self, tenant: &TenantId, ip: Option<IpAddr>) -> Value {
        let tenants = self.tenants.as_ref();
        let status = tenants.and_then(|tenants| tenants.status(tenant));
        let subscription = tenants.and_then(|tenants| tenants.subscription(tenant));
        let activity = tenants.map(|tenants| tenants.activity(tenant));
        let activity = activity.unwrap_or_default();
        let (passes, refused) = match &self.passes {
            Some(passes) => {
                let (passes, refused) = passes.of(tenant);
                (Some(passes), Some(refused))
            }
            None => (None, None),
        };
        let now = Timestamp::now();

        let mut problems = Vec::new();
        problems.extend(subscription_problem(status, subscription));
        if status.is_some() {
            let given = ip.into_iter();
            let visits = activity.seen.iter().map(|visit| visit.ip);
            let refusals = activity.refused.iter().map(|(visit, _)| visit.ip);
            let addresses: BTreeSet<_> = given.chain(visits).chain(refusals).collect();
            // A proxy server only knows the addresses that have a pass.
            let has_pass = |ip: IpAddr| {
                let network = shown(&client_network(ip));
                passes.iter().flatten().any(|pass| pass.ip == network)
            };
            let bans = self.bans.iter().flat_map(|bans| bans.list());
            let banned = bans.map(|(ip, _)| ip);
            let banned = banned.filter(|ip| addresses.contains(ip) || has_pass(*ip));
            problems.extend(banned.map(|ip| problem("banned", format!("{ip} is banned"))));
            problems.extend(self.refusal(&activity, now));
        }
        // The others already explain why there is nothing.
        if status == Some(Status::Active) && problems.is_empty() {
            if self.serves_tenants && activity.seen.is_none() {
                let since = self.started;
                let text =
                    format!("no device has connected for DNS since this server started, {since}");
                problems.push(problem("not-seen", text));
            }
            problems.extend(self.pass_problem(tenant, ip));
        }

        let visit =
            |visit: &Visit| json!({ "ip": visit.ip, "listener": &*visit.listener, "at": visit.at });
        let refusal = activity.refused.as_ref().map(|(refused, reason)| {
            let mut shown = visit(refused);
            shown["reason"] = json!(reason);
            shown
        });
        json!({
            "code": tenant.as_str(),
            "status": status.map_or("unknown", name),
            "expires_at": match subscription {
                Some(Subscription::Until(until)) => Some(until),
                _ => None,
            },
            "problems": problems,
            "last_seen": activity.seen.as_ref().map(visit),
            "last_refused": refusal,
            "passes": passes,
            "refused": refused,
        })
    }

    /// The last time that a device was turned away, if that isn't long ago.
    fn refusal(&self, activity: &Activity, now: Timestamp) -> Option<Problem> {
        let (visit, reason) = activity.refused.as_ref()?;
        if now.duration_since(visit.at) > RECENT {
            return None;
        }
        let (ip, at) = (visit.ip, visit.at);
        match *reason {
            "device-lock" => {
                let (devices, _) = self.device_lock.as_ref()?.limits();
                let text = format!(
                    "all {devices} places for devices are taken, so another one at {ip} was turned away, {at}"
                );
                Some(problem("devices", text))
            }
            "tenant-connections" | "tenant-rate" => {
                let text = format!("a device at {ip} was turned away, {at}: too many connections");
                Some(problem("connections", text))
            }
            // Those that are about the subscription are known by now.
            _ => None,
        }
    }

    /// Whether the proxy would turn the customer away.
    fn pass_problem(&self, tenant: &TenantId, ip: Option<IpAddr>) -> Option<Problem> {
        let passes = self.passes.as_ref()?;
        if passes.mode() == Mode::Off {
            return None;
        }
        let Some(ip) = ip else {
            let has_none = passes.of(tenant).0.is_empty();
            let text = "no address has a pass: no device has asked for a Bangladeshi name lately";
            return has_none.then(|| problem("no-pass", text));
        };
        match passes.look_up(ip) {
            (Verdict::Ok | Verdict::Guest, _) => None,
            (Verdict::NoPass, _) => {
                let text = format!(
                    "{ip} has no pass: no device there has asked for a Bangladeshi name lately"
                );
                Some(problem("no-pass", text))
            }
            (Verdict::Inactive | Verdict::Suspended, _) => {
                let text = format!("{ip} has a pass, but of another customer who may not use it");
                Some(problem("no-pass", text))
            }
        }
    }
}

fn subscription_problem(
    status: Option<Status>,
    subscription: Option<Subscription>,
) -> Option<Problem> {
    let ended = "the subscription has ended";
    Some(match (status, subscription) {
        (Some(Status::Active), _) => return None,
        (None, _) => problem("unknown", "there is no customer with this code"),
        (Some(Status::Suspended), _) => problem("suspended", "the customer is suspended"),
        (Some(Status::Inactive), Some(Subscription::Until(until))) => {
            problem("expired", format!("{ended}, {until}"))
        }
        (Some(Status::Inactive), Some(Subscription::NoDate)) => problem(
            "no-date",
            "the database says that the subscription is active, but not until when, so it doesn't count",
        ),
        (Some(Status::Inactive), Some(Subscription::SwitchedOff)) => problem(
            "switched-off",
            "the subscription is switched off in the database",
        ),
        (Some(Status::Inactive), None) => problem("expired", ended),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_is_wrong_with_a_subscription() {
        let until = Subscription::Until("2026-12-01T00:00:00Z".parse().unwrap());
        for (status, subscription, expected) in [
            (Some(Status::Active), Some(until), None),
            (Some(Status::Inactive), Some(until), Some("expired")),
            (Some(Status::Inactive), None, Some("expired")),
            (
                Some(Status::Inactive),
                Some(Subscription::NoDate),
                Some("no-date"),
            ),
            (
                Some(Status::Inactive),
                Some(Subscription::SwitchedOff),
                Some("switched-off"),
            ),
            // Also if it has ended meanwhile, since that alone wouldn't help.
            (Some(Status::Suspended), Some(until), Some("suspended")),
            (None, None, Some("unknown")),
        ] {
            let problem = subscription_problem(status, subscription);
            assert_eq!(problem.map(|problem| problem.id), expected);
        }
    }
}
