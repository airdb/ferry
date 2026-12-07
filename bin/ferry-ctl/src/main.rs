use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use ferry_config::FileConfigStore;
use ferry_proxy::{CompiledSnapshot, SimulateRequest};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "ferry-ctl", version, about = "Ferry operations & diagnostics CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Validate TOML config syntax, references, CIDRs, regexes and Condition DSL
    Test {
        #[arg(short = 'c', long = "config", default_value = "examples/ferry.toml")]
        config: PathBuf,
    },
    /// Simulate Tenant + Route + Condition DSL + Plugin matching
    Simulate {
        #[arg(short = 'c', long = "config", default_value = "examples/ferry.toml")]
        config: PathBuf,
        #[arg(long)]
        listener: Option<String>,
        #[arg(long, default_value = "api.example.com")]
        host: String,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "127.0.0.1")]
        ip: String,
        /// Optional ISO country code override (e.g. CN, DE, US, SG)
        #[arg(long)]
        country: Option<String>,
        /// Optional authenticated user identity (e.g. alice)
        #[arg(long)]
        user: Option<String>,
        /// Optional user group membership (repeatable, e.g. --group engineering)
        #[arg(long = "group")]
        groups: Vec<String>,
        /// Custom request headers in 'Key: Value' format (repeatable)
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
    },
    /// Built-in HTTP /ping health probe (zero curl dependency for minimal containers)
    Ping {
        #[arg(long, default_value = "127.0.0.1:9090")]
        addr: String,
        #[arg(long, default_value = "/ping")]
        path: String,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Test { config } => {
            let store = FileConfigStore::new(&config);
            let cfg = store.load_sync()?;
            let snap = CompiledSnapshot::compile(cfg)?;
            println!(
                "PASS: '{}' validated cleanly (ingress: listeners={}, tenants={}, routes={}, upstreams={} | egress: listeners={}, policies={}, escapers={} | plugins={})",
                config.display(),
                snap.config.listeners.len(),
                snap.tenants.len(),
                snap.config.routes.len(),
                snap.upstreams.len(),
                snap.config.egress.listeners.len(),
                snap.config.egress.policies.len(),
                snap.config.egress.escapers.len(),
                snap.config.plugins.len(),
            );
        }
        Commands::Simulate {
            config,
            listener,
            host,
            path,
            method,
            ip,
            country,
            user,
            groups,
            headers,
        } => {
            let store = FileConfigStore::new(&config);
            let cfg = store.load_sync()?;
            let snap = CompiledSnapshot::compile(cfg)?;

            let mut hdr_map = BTreeMap::new();
            for h in headers {
                if let Some((k, v)) = h.split_once(':') {
                    hdr_map.insert(k.trim().to_string(), v.trim().to_string());
                }
            }

            let res = snap.simulate(&SimulateRequest {
                listener,
                host,
                path,
                method,
                client_ip: ip,
                country,
                user,
                groups,
                headers: hdr_map,
            });
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Ping {
            addr,
            path,
            timeout_secs,
        } => {
            let timeout = Duration::from_secs(timeout_secs.max(1));
            let mut stream = TcpStream::connect(&addr)?;
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: ferry-ctl\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes())?;
            let mut resp = String::new();
            stream.read_to_string(&mut resp)?;
            let status_code = resp
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            if (200..400).contains(&status_code) {
                println!("OK ({status_code})");
            } else {
                bail!("ping failed with HTTP status {status_code}");
            }
        }
    }
    Ok(())
}
