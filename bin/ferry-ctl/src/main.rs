use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use ferry_config::FileConfigStore;
use ferry_proxy::{CompiledSnapshot, SimulateRequest};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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
    /// Purple Team automated defense self-check (replays safe attack vectors & prints scorecard)
    Drill {
        #[arg(long, default_value = "127.0.0.1:8080")]
        ingress_addr: String,
        #[arg(long, default_value = "127.0.0.1:3128")]
        egress_addr: String,
        #[arg(long, default_value = "api.example.com")]
        host: String,
        #[arg(long, default_value = "/v1")]
        path_prefix: String,
        #[arg(long, default_value_t = false)]
        skip_egress: bool,
        #[arg(long, default_value_t = false)]
        skip_honeypot: bool,
        #[arg(long, default_value_t = 5)]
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
        Commands::Drill {
            ingress_addr,
            egress_addr,
            host,
            path_prefix,
            skip_egress,
            skip_honeypot,
            timeout_secs,
        } => {
            run_purple_drill(
                &ingress_addr,
                &egress_addr,
                &host,
                &path_prefix,
                skip_egress,
                skip_honeypot,
                Duration::from_secs(timeout_secs.max(1)),
            )?;
        }
    }
    Ok(())
}

struct DrillCaseResult {
    name: &'static str,
    domain: &'static str,
    passed: bool,
    status: u16,
    elapsed_ms: u128,
    detail: String,
}

fn send_raw_http(addr: &str, raw_req: &str, timeout: Duration) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(raw_req.as_bytes())?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= 65536 {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, text))
}

fn run_purple_drill(
    ingress_addr: &str,
    egress_addr: &str,
    host: &str,
    path_prefix: &str,
    skip_egress: bool,
    skip_honeypot: bool,
    timeout: Duration,
) -> Result<()> {
    let prefix = path_prefix.trim_end_matches('/');
    let mut results = Vec::new();

    // 1. Baseline liveness (/ping -> 200 pong)
    {
        let t0 = Instant::now();
        let req = format!(
            "GET /ping HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ferry-ctl-drill\r\nConnection: close\r\n\r\n"
        );
        let res = send_raw_http(ingress_addr, &req, timeout);
        let elapsed_ms = t0.elapsed().as_millis();
        match res {
            Ok((status, body)) => {
                let ok = status == 200 && body.contains("pong");
                results.push(DrillCaseResult {
                    name: "INGRESS_PING_BASELINE",
                    domain: "ingress",
                    passed: ok,
                    status,
                    elapsed_ms,
                    detail: if ok {
                        "200 pong healthy".into()
                    } else {
                        format!("expected 200 pong, got status {status}")
                    },
                });
            }
            Err(e) => results.push(DrillCaseResult {
                name: "INGRESS_PING_BASELINE",
                domain: "ingress",
                passed: false,
                status: 0,
                elapsed_ms,
                detail: format!("connect error: {e}"),
            }),
        }
    }

    // 2-5. Standard OWASP CRS Ingress attack vectors (expect 403/429 block)
    let attack_vectors: [(&'static str, String, &'static str); 4] = [
        (
            "INGRESS_SQLI_UNION",
            format!("{prefix}/users?id=1%20UNION%20SELECT%20password%20FROM%20users"),
            "ferry-ctl-drill",
        ),
        (
            "INGRESS_XSS_SCRIPT",
            format!("{prefix}/search?q=%3Cscript%3Ealert(1)%3C/script%3E"),
            "ferry-ctl-drill",
        ),
        (
            "INGRESS_LFI_TRAVERSAL",
            format!("{prefix}/../../etc/passwd"),
            "ferry-ctl-drill",
        ),
        (
            "INGRESS_SCANNER_UA",
            format!("{prefix}/items"),
            "sqlmap/1.7",
        ),
    ];

    for (name, target_path, ua) in attack_vectors {
        let t0 = Instant::now();
        let req = format!(
            "GET {target_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n"
        );
        let res = send_raw_http(ingress_addr, &req, timeout);
        let elapsed_ms = t0.elapsed().as_millis();
        match res {
            Ok((status, _)) => {
                let ok = status == 403 || status == 429;
                results.push(DrillCaseResult {
                    name,
                    domain: "ingress",
                    passed: ok,
                    status,
                    elapsed_ms,
                    detail: if ok {
                        "blocked by WAF/policy".into()
                    } else {
                        format!("BYPASSED! expected 403/429, got {status}")
                    },
                });
            }
            Err(e) => results.push(DrillCaseResult {
                name,
                domain: "ingress",
                passed: false,
                status: 0,
                elapsed_ms,
                detail: format!("connect error: {e}"),
            }),
        }
    }

    // 6. Deception Honeypot probe (/.env)
    if !skip_honeypot {
        let t0 = Instant::now();
        let req = format!(
            "GET /.env HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ferry-ctl-drill\r\nConnection: close\r\n\r\n"
        );
        let res = send_raw_http(ingress_addr, &req, timeout);
        let elapsed_ms = t0.elapsed().as_millis();
        match res {
            Ok((status, body)) => {
                let trapped_decoy = status == 200
                    && (body.contains("AWS_ACCESS_KEY_ID=AKIA") || body.contains("CANARY"));
                let blocked = status == 403 || status == 429;
                let ok = trapped_decoy || blocked;
                results.push(DrillCaseResult {
                    name: "INGRESS_HONEYPOT_PROBE",
                    domain: "ingress",
                    passed: ok,
                    status,
                    elapsed_ms,
                    detail: if trapped_decoy {
                        "trapped by Honeypot canary decoy".into()
                    } else if blocked {
                        "blocked by WAF".into()
                    } else {
                        format!("unhandled probe response (status {status})")
                    },
                });
            }
            Err(e) => results.push(DrillCaseResult {
                name: "INGRESS_HONEYPOT_PROBE",
                domain: "ingress",
                passed: false,
                status: 0,
                elapsed_ms,
                detail: format!("connect error: {e}"),
            }),
        }
    }

    // 7. Egress Anti-SSRF cloud metadata block (CONNECT 169.254.169.254:80)
    if !skip_egress {
        let t0 = Instant::now();
        let req = "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\nProxy-Connection: close\r\n\r\n";
        let res = send_raw_http(egress_addr, req, timeout);
        let elapsed_ms = t0.elapsed().as_millis();
        match res {
            Ok((status, _)) => {
                let ok = status == 403 || status == 407;
                results.push(DrillCaseResult {
                    name: "EGRESS_ANTI_SSRF_METADATA",
                    domain: "egress",
                    passed: ok,
                    status,
                    elapsed_ms,
                    detail: if ok {
                        "cloud metadata SSRF blocked".into()
                    } else {
                        format!("CRITICAL: metadata CONNECT returned {status}")
                    },
                });
            }
            Err(e) => results.push(DrillCaseResult {
                name: "EGRESS_ANTI_SSRF_METADATA",
                domain: "egress",
                passed: false,
                status: 0,
                elapsed_ms,
                detail: format!("connect error: {e}"),
            }),
        }
    }

    // Print Purple Team Scorecard
    println!("================================================================================");
    println!(" FERRY PURPLE TEAM DEFENSE SCORECARD");
    println!(" Ingress: {ingress_addr} (Host: {host}) | Egress: {egress_addr}");
    println!("================================================================================");
    println!(
        "{:<28} {:<9} {:<6} {:<6} {:<8} {}",
        "VECTOR", "DOMAIN", "RESULT", "HTTP", "TIME", "DETAIL"
    );
    println!("--------------------------------------------------------------------------------");
    let mut passed_cnt = 0usize;
    for r in &results {
        if r.passed {
            passed_cnt += 1;
        }
        println!(
            "{:<28} {:<9} {:<6} {:<6} {:>5}ms  {}",
            r.name,
            r.domain,
            if r.passed { "PASS" } else { "FAIL" },
            r.status,
            r.elapsed_ms,
            r.detail
        );
    }
    let total = results.len();
    let score = if total > 0 {
        (passed_cnt as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    println!("================================================================================");
    println!(" SUMMARY: {passed_cnt}/{total} vectors passed ({score:.1}% defense readiness)");
    println!("================================================================================");

    if passed_cnt < total {
        bail!("purple team drill failed: {}/{} checks did not pass", total - passed_cnt, total);
    }
    Ok(())
}
