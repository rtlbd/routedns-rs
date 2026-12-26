pub mod accounts;
pub mod admin;
pub mod alerts;
mod api;
pub mod bans;
pub mod bd_lists;
pub mod certificate;
pub mod config;
pub mod connections;
pub mod control;
mod database;
pub mod device_lock;
pub mod device_report;
mod diagnose;
mod dtls;
pub mod forward_proxy;
pub mod history;
pub mod http;
pub mod links;
pub mod listener;
pub mod machine;
pub mod managed_lists;
pub mod odoh;
pub mod panel;
pub mod passes;
mod passkeys;
pub mod pipeline;
pub mod proxy;
mod quic;
mod reload;
pub mod reports;
pub mod sessions;
pub mod site_routes;
pub mod sni_proxy;
mod socks;
pub mod tcp;
pub mod tenant_source;
pub mod tenants;
pub mod tls;
mod udp;

/// Set by the image build.
pub const VERSION: &str = match option_env!("ROUTEDNS_RS_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
