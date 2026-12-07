use anyhow::Result;
use clap::Parser;
use ferry_config::FileConfigStore;
use ferry_proxy::{CompiledSnapshot, FerryEngine};
use std::path::PathBuf;
use tokio::sync::watch;

#[derive(Parser, Debug)]
#[command(
    name = "ferry",
    version,
    about = "Ferry — Next-gen dual-mode edge gateway, CDN & security proxy"
)]
struct Args {
    /// Path to TOML configuration file
    #[arg(short = 'c', long = "config", default_value = "examples/ferry.toml")]
    config: PathBuf,

    /// Validate configuration and exit (preflight check)
    #[arg(short = 't', long = "test")]
    test: bool,

    /// Emit logs as structured JSON
    #[arg(long = "json-log")]
    json_log: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if args.json_log {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    let store = FileConfigStore::new(&args.config);
    let cfg = store.load_sync()?;

    if args.test {
        let snap = CompiledSnapshot::compile(cfg)?;
        println!(
            "OK: configuration '{}' is valid (ingress: listeners={}, tenants={}, routes={}, upstreams={} | egress: listeners={}, policies={}, escapers={} | plugins={})",
            args.config.display(),
            snap.config.listeners.len(),
            snap.tenants.len(),
            snap.config.routes.len(),
            snap.upstreams.len(),
            snap.config.egress.listeners.len(),
            snap.config.egress.policies.len(),
            snap.config.egress.escapers.len(),
            snap.config.plugins.len(),
        );
        return Ok(());
    }

    let engine = FerryEngine::new(cfg)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Handle Ctrl-C graceful shutdown
    let tx_ctrlc = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("received shutdown signal, draining connections...");
            let _ = tx_ctrlc.send(true);
        }
    });

    // Handle SIGHUP explicit hot reload on Unix
    #[cfg(unix)]
    {
        let eng = std::sync::Arc::clone(&engine);
        let reload_store = store.clone();
        tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                while sig.recv().await.is_some() {
                    tracing::info!("received SIGHUP, reloading configuration...");
                    match reload_store.load_sync() {
                        Ok(new_cfg) => {
                            if let Err(e) = eng.reload_config(new_cfg) {
                                tracing::error!(error = %e, "SIGHUP reload rejected");
                            }
                        }
                        Err(e) => tracing::error!(error = %e, "SIGHUP config parse failed"),
                    }
                }
            }
        });
    }

    engine.serve(Some(store), shutdown_rx).await?;
    Ok(())
}
