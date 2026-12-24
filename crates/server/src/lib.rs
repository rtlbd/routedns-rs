pub mod admin;
pub mod api;
pub mod bans;
pub mod config;
pub mod connections;
pub mod device_lock;
mod dtls;
pub mod history;
pub mod http;
pub mod listener;
pub mod odoh;
pub mod pipeline;
mod quic;
mod reload;
pub mod tcp;
pub mod tenants;
pub mod tls;
mod udp;

/// Set by the image build.
pub const VERSION: &str = match option_env!("ROUTEDNS_RS_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
