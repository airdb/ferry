//! `ferry-fw` — Privilege-separated system firewall daemon (inspired by GoEdge `firewall-server`).
//!
//! Runs independently from the public-facing `ferry` data plane and listens on a local
//! Unix Domain Socket (`/run/ferry/fw.sock`). Supports `nftables` (Linux Named Set with native
//! kernel TTL expiry) and automatic `mock` fallback on macOS / unprivileged containers.

use anyhow::Result;
use clap::Parser;
use dashmap::DashMap;
use ferry_waf::BanEntry;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

#[derive(Parser, Debug)]
#[command(name = "ferry-fw", version, about = "Ferry privilege-separated firewall daemon")]
struct Args {
    /// Unix Domain Socket path
    #[arg(short = 's', long = "socket", default_value = "/tmp/ferry-fw.sock")]
    socket: PathBuf,

    /// Firewall backend: auto | nftables | mock
    #[arg(short = 'b', long = "backend", default_value = "auto")]
    backend: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum FwRequest {
    Ping,
    BanIps { entries: Vec<BanEntry> },
    UnbanIps { cidrs: Vec<String> },
    List,
}

#[derive(Debug, Serialize)]
struct ActiveBan {
    cidr: String,
    action: String,
    remaining_secs: u64,
}

struct FwState {
    backend_name: &'static str,
    use_nft: bool,
    active: DashMap<String, (String, Instant)>,
}

impl FwState {
    fn new(requested: &str) -> Self {
        let nft_available = cfg!(target_os = "linux")
            && Command::new("nft")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);

        let use_nft = match requested {
            "nftables" => true,
            "mock" => false,
            _ => nft_available,
        };

        if use_nft {
            // Best-effort ensure inet ferry table & blacklist named set exist
            let _ = Command::new("nft")
                .args(["add", "table", "inet", "ferry"])
                .status();
            let _ = Command::new("nft")
                .args([
                    "add", "set", "inet", "ferry", "blacklist",
                    "{ type ipv4_addr; flags interval,timeout; }",
                ])
                .status();
        }

        Self {
            backend_name: if use_nft { "nftables" } else { "mock" },
            use_nft,
            active: DashMap::new(),
        }
    }

    fn ban_ips(&self, entries: Vec<BanEntry>) -> usize {
        let now = Instant::now();
        let mut applied = 0;
        for e in entries {
            let ttl = e.ttl_sec.max(1);
            self.active
                .insert(e.cidr.clone(), (e.action.clone(), now + Duration::from_secs(ttl)));
            if self.use_nft {
                let elem = format!("{{ {} timeout {}s }}", e.cidr, ttl);
                let _ = Command::new("nft")
                    .args(["add", "element", "inet", "ferry", "blacklist", &elem])
                    .status();
            }
            applied += 1;
        }
        applied
    }

    fn unban_ips(&self, cidrs: Vec<String>) -> usize {
        let mut removed = 0;
        for c in cidrs {
            if self.active.remove(&c).is_some() {
                removed += 1;
            }
            if self.use_nft {
                let elem = format!("{{ {c} }}");
                let _ = Command::new("nft")
                    .args(["delete", "element", "inet", "ferry", "blacklist", &elem])
                    .status();
            }
        }
        removed
    }

    fn list_active(&self) -> Vec<ActiveBan> {
        let now = Instant::now();
        self.active.retain(|_, (_, exp)| *exp > now);
        self.active
            .iter()
            .map(|r| ActiveBan {
                cidr: r.key().clone(),
                action: r.value().0.clone(),
                remaining_secs: r.value().1.saturating_duration_since(now).as_secs(),
            })
            .collect()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if args.socket.exists() {
        let _ = std::fs::remove_file(&args.socket);
    }
    if let Some(parent) = args.socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let state = Arc::new(FwState::new(&args.backend));
    let listener = UnixListener::bind(&args.socket)?;
    tracing::info!(
        socket = %args.socket.display(),
        backend = state.backend_name,
        "ferry-fw daemon started"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("ferry-fw shutting down");
                let _ = std::fs::remove_file(&args.socket);
                break;
            }
            accept_res = listener.accept() => {
                let Ok((stream, _)) = accept_res else { continue; };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    while let Ok(n) = reader.read_line(&mut line).await {
                        if n == 0 { break; }
                        let resp = handle_line(&st, line.trim());
                        let _ = write_half.write_all(format!("{resp}\n").as_bytes()).await;
                        line.clear();
                    }
                });
            }
        }
    }
    Ok(())
}

fn handle_line(state: &FwState, line: &str) -> String {
    match serde_json::from_str::<FwRequest>(line) {
        Ok(FwRequest::Ping) => serde_json::json!({
            "ok": true,
            "pong": true,
            "backend": state.backend_name,
            "active_set_size": state.list_active().len()
        })
        .to_string(),
        Ok(FwRequest::BanIps { entries }) => {
            let applied = state.ban_ips(entries);
            serde_json::json!({
                "ok": true,
                "applied": applied,
                "active_set_size": state.list_active().len()
            })
            .to_string()
        }
        Ok(FwRequest::UnbanIps { cidrs }) => {
            let removed = state.unban_ips(cidrs);
            serde_json::json!({
                "ok": true,
                "removed": removed,
                "active_set_size": state.list_active().len()
            })
            .to_string()
        }
        Ok(FwRequest::List) => serde_json::json!({
            "ok": true,
            "backend": state.backend_name,
            "entries": state.list_active()
        })
        .to_string(),
        Err(e) => serde_json::json!({
            "ok": false,
            "error": format!("invalid request: {e}")
        })
        .to_string(),
    }
}
