use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use routedns_rs::VERSION;
use routedns_rs::config::Config;
use routedns_rs::proxy::ProxyListener;
use routedns_rs::{accounts, pipeline};
use tokio::net::TcpStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// How long queries in progress may take after a shutdown request. Docker
/// kills a container 10 seconds after asking it to stop.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(8);

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Multi-tenant DNS resolver.
#[derive(Parser)]
#[command(version = VERSION)]
struct Args {
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Print a code with which the panel lets you create its account again, and
    /// exit. This ends all sessions and removes the previous account with its
    /// passkeys, but only once the code is used. It works for an hour.
    #[arg(long)]
    reset_panel: bool,
    /// Check that a server accepts connections at this address, and exit.
    #[arg(long, value_name = "ADDRESS", exclusive = true)]
    probe: Option<SocketAddr>,
    /// Configuration file.
    #[arg(required_unless_present = "probe")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut filter = EnvFilter::builder()
        .with_default_directive(tracing::Level::INFO.into())
        .from_env()
        .context("invalid RUST_LOG")?;
    // The DTLS library warns about what clients send, so anyone could fill the
    // log. Our own messages say why a connection was closed.
    if !std::env::var("RUST_LOG").is_ok_and(|filter| filter.contains("dtls=")) {
        filter = filter.add_directive("dtls=off".parse()?);
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(filter)
        .init();

    let args = Args::parse();
    if let Some(address) = args.probe {
        timeout(PROBE_TIMEOUT, TcpStream::connect(address))
            .await
            .context("connection timed out")??;
        return Ok(());
    }
    let config = args.config.context("no configuration file")?;
    let path = config.display();
    let text = std::fs::read_to_string(&config).with_context(|| format!("reading {path}"))?;
    let parsed = Config::parse(&text).with_context(|| path.to_string())?;
    if args.reset_panel {
        let panel = parsed.panel.context("there is no [panel]")?;
        println!("{}", accounts::reset(&panel.file)?);
        return Ok(());
    }
    let pipeline = pipeline::build(parsed).with_context(|| path.to_string())?;
    if args.check {
        println!("{path}: configuration is valid");
        return Ok(());
    }

    info!(version = VERSION, "starting");
    allow_many_files(pipeline.max_files);
    let mut terminate = signal(SignalKind::terminate())?;
    let shutdown = CancellationToken::new();
    // Bind everything first: starting with only some listeners is worse than
    // not starting.
    let mut admin = Vec::new();
    for listener in pipeline.admin {
        let context = format!("listener {:?} on {}", listener.id, listener.address);
        admin.push(listener.bind().await.context(context)?);
    }
    let mut starting = JoinSet::new();
    for service in &pipeline.services {
        starting.spawn(service.clone().start());
    }
    tokio::select! {
        result = async {
            while let Some(result) = starting.join_next().await {
                result??;
            }
            anyhow::Ok(())
        } => result?,
        _ = terminate.recv() => return Ok(()),
    }
    let mut listeners = Vec::new();
    for listener in pipeline.listeners {
        let context = format!("listener {:?} on {}", listener.id, listener.address);
        listeners.push(listener.bind().await.context(context)?);
    }
    let place = |proxy: &ProxyListener| format!("listener {:?} on {}", proxy.id, proxy.address);
    let mut sni_proxies = Vec::new();
    for proxy in pipeline.sni_proxies {
        let context = place(&proxy.listener);
        sni_proxies.push(proxy.bind().await.context(context)?);
    }
    let mut http_proxies = Vec::new();
    for proxy in pipeline.http_proxies {
        let context = place(&proxy.0.listener);
        http_proxies.push(proxy.bind().await.context(context)?);
    }
    let mut socks_proxies = Vec::new();
    for proxy in pipeline.socks_proxies {
        let context = place(&proxy.0.listener);
        socks_proxies.push(proxy.bind().await.context(context)?);
    }
    let mut running = JoinSet::new();
    for listener in admin {
        running.spawn(listener.serve(shutdown.clone()));
    }
    for listener in listeners {
        running.spawn(listener.serve(shutdown.clone()));
    }
    for proxy in sni_proxies {
        running.spawn(proxy.serve(shutdown.clone()));
    }
    for proxy in http_proxies {
        running.spawn(proxy.serve(shutdown.clone()));
    }
    for proxy in socks_proxies {
        running.spawn(proxy.serve(shutdown.clone()));
    }

    tokio::select! {
        _ = terminate.recv() => {}
        result = tokio::signal::ctrl_c() => result?,
    }
    info!("shutting down");
    shutdown.cancel();
    if timeout(DRAIN_TIMEOUT, running.join_all()).await.is_err() {
        warn!("some queries didn't finish in time");
    }
    for service in &pipeline.services {
        service.stop().await;
    }
    Ok(())
}

/// Every connection is a file. Programs often start with a limit of 1024, for
/// the sake of old ones, but may raise it themselves.
fn allow_many_files(needed: Option<u64>) {
    let raised = getrlimit(Resource::RLIMIT_NOFILE).and_then(|(_, most)| {
        setrlimit(Resource::RLIMIT_NOFILE, most, most)?;
        Ok(most)
    });
    match (raised, needed) {
        (Err(error), _) => warn!(%error, "can't raise the limit of open files"),
        (Ok(limit), Some(needed)) if limit < needed => warn!(
            limit,
            needed, "the limit of open files is too low for [connection-limits]"
        ),
        _ => {}
    }
}
