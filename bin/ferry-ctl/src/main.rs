use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use ferry_config::{resolve_secret, FileConfigStore};
use ferry_conn::{KillFilter, LiveConnSnapshot};
use ferry_proxy::{CompiledSnapshot, SimulateRequest};
use ferry_tls::{inspect_pem_file, normalize_san_list, LocalRootCa};
use ferry_trace::{sign_xray_token_with_level, DomainTraceDetail, RequestTrace};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    /// Inspect FlightRecorder request traces & multi-hop stage waterfalls (Ingress & Egress)
    Trace {
        /// Request-ID or Trace-ID to inspect (omit to list recent recorded traces)
        id: Option<String>,
        /// Single node Admin address (`host:port` or `http://host:port`)
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        /// Comma-separated Admin addresses for multi-tier Ingress/Egress cascade aggregation
        #[arg(long)]
        admins: Option<String>,
        /// Filter recent list by direction (`ingress` | `egress`)
        #[arg(long)]
        direction: Option<String>,
        /// Optional Admin API Bearer token (falls back to `FERRY_ADMIN_TOKEN` env var)
        #[arg(long)]
        admin_token: Option<String>,
        /// Output raw JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// Generate an HMAC-SHA256 signed `X-Ferry-Trace` token for authenticated public X-Ray diagnosis (Levels 1..=3)
    TraceToken {
        /// HMAC secret string or `env://VAR` / `file://PATH` (falls back to `FERRY_TRACE_SECRET` env var)
        #[arg(long)]
        secret: Option<String>,
        /// Progressive X-Ray verbosity level (`1` = timing & next-hop, `2` = +desc & diag, `3` = +client fp & match tree)
        #[arg(short = 'l', long, default_value_t = 1)]
        level: u8,
        /// Optional explicit Unix timestamp (defaults to current UTC epoch seconds)
        #[arg(long)]
        unix_ts: Option<u64>,
    },
    /// Stream real-time ephemeral Live Tap request traces from Admin `/api/traces/tap`
    Tap {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long)]
        direction: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        path_prefix: Option<String>,
        #[arg(long)]
        status_min: Option<u16>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, default_value_t = 30)]
        ttl_secs: u64,
        #[arg(long, default_value_t = 50)]
        max_events: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect, kill, or gracefully drain active long-lived connections (`ferry-conn`: WebSocket / SSE / CONNECT / L4)
    Conn {
        #[command(subcommand)]
        action: ConnCommands,
    },
    /// Inspect multi-layer passive TLS (`JA3`/`JA4`) & HTTP (`JA4H`) fingerprint statistics and spoofing counters
    Fp {
        #[command(subcommand)]
        action: FpCommands,
    },
    /// Inspect Zero-Config Auto-TLS status, export the live Local Root CA, or offline-mint PEM certificates
    Cert {
        #[command(subcommand)]
        action: CertCommands,
    },
}

#[derive(Subcommand, Debug)]
enum CertCommands {
    /// Inspect active Auto-TLS mode, Local Root CA fingerprint, covered SANs, and HTTPS listeners
    Status {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Export the running node's Local Root CA (`ferry-local-ca.crt`) and print OS/curl trust instructions
    ExportCa {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        /// Output PEM path (omit or pass `-` to print to stdout)
        #[arg(short = 'o', long = "out", default_value = "ferry-local-ca.crt")]
        out: String,
    },
    /// Offline-generate a Local Root CA + leaf TLS server PEM pair on disk (zero `openssl` dependency!)
    Init {
        /// Output directory for `ferry-local-ca.crt`, `ferry-local-ca.key`, `server.crt`, `server.key`
        #[arg(long, default_value = "./certs")]
        dir: PathBuf,
        /// Repeatable domain or IP SANs (automatically includes `localhost`, `127.0.0.1`, `::1`)
        #[arg(short = 'd', long = "domain")]
        domains: Vec<String>,
        /// Node label embedded in Root CA Common Name
        #[arg(long, default_value = "ferry-local")]
        name: String,
    },
    /// Offline-inspect any X.509 PEM/DER certificate file (CN, Issuer, SANs, SHA-256, days remaining; zero `openssl` dependency)
    Inspect {
        /// Path to `.crt` / `.pem` / `.der` file
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Probe a standalone `ferry-fcgen` daemon (UDS or mTLS/TCP) by minting a test leaf certificate
    TestFcgen {
        /// Remote `ferry-fcgen` endpoint (e.g. `unix:///run/ferry/fcgen.sock` or `127.0.0.1:9443`)
        #[arg(long)]
        endpoint: String,
        /// Target SNI hostname to request a fake leaf certificate for
        #[arg(long, default_value = "api.openai.com")]
        host: String,
        /// Transport mode: `uds` | `mtls` | `tcp` (auto-inferred if endpoint starts with `unix://`)
        #[arg(long)]
        transport: Option<String>,
        #[arg(long)]
        ca_cert: Option<String>,
        #[arg(long)]
        client_cert: Option<String>,
        #[arg(long)]
        client_key: Option<String>,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
    /// Probe a standalone `ferry-keyless` daemon (mTLS/TCP or UDS) with a TLS 1.3 CertificateVerify test digest
    TestKeyless {
        /// Remote `ferry-keyless` endpoint (e.g. `127.0.0.1:9445` or `unix:///run/ferry/keyless.sock`)
        #[arg(long)]
        endpoint: String,
        /// Registered `key_id` on `ferry-keyless`
        #[arg(long)]
        key_id: String,
        /// Signature scheme to test (default `ecdsa_nistp256_sha256`)
        #[arg(long, default_value = "ecdsa_nistp256_sha256")]
        scheme: String,
        #[arg(long)]
        ca_cert: Option<String>,
        #[arg(long)]
        client_cert: Option<String>,
        #[arg(long)]
        client_key: Option<String>,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
}

#[derive(Subcommand, Debug)]
enum FpCommands {
    /// Show TLS/HTTP fingerprint inspection counts, client family distribution, spoofing anomalies & Top JA4 list
    Stats {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long, default_value_t = 20)]
        top: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConnCommands {
    /// Show node-wide connection quotas, soft-watermark status, per-protocol active counts & kill reasons
    Stats {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List active long-lived connections (WebSocket, SSE, Egress CONNECT, L4 TCP/UDP) sorted by bytes/age/idle
    Ls {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        /// Filter by protocol (`websocket` | `sse_stream` | `egress_connect` | `l4_tcp` | `l4_udp`)
        #[arg(long)]
        protocol: Option<String>,
        /// Filter by direction (`ingress` | `egress`)
        #[arg(long)]
        direction: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        ip: Option<String>,
        /// Sort order: `bytes` (default) | `age` | `idle`
        #[arg(long, default_value = "bytes")]
        sort: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Terminate matching active long-lived connections immediately in-flight
    Kill {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long)]
        id: Option<u64>,
        #[arg(long)]
        ip: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Transition node into `Draining` state (`/ping` returns `503` for SLB/K8s detachment while existing tunnels finish)
    Drain {
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        admin_token: Option<String>,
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
        Commands::Trace {
            id,
            admin,
            admins,
            direction,
            admin_token,
            json,
            timeout_secs,
        } => {
            let endpoints: Vec<String> = match admins {
                Some(list) => list
                    .split(',')
                    .map(normalize_admin_addr)
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => vec![normalize_admin_addr(&admin)],
            };
            let resolved_token = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            run_trace_cli(
                id.as_deref(),
                &endpoints,
                direction.as_deref(),
                resolved_token.as_deref(),
                json,
                Duration::from_secs(timeout_secs.max(1)),
            )?;
        }
        Commands::TraceToken {
            secret,
            level,
            unix_ts,
        } => {
            let raw = match secret.or_else(|| std::env::var("FERRY_TRACE_SECRET").ok()) {
                Some(s) if !s.trim().is_empty() => resolve_secret(&s)?,
                _ => bail!(
                    "missing HMAC secret: pass --secret <SECRET_OR_ENV://...> or export FERRY_TRACE_SECRET"
                ),
            };
            let ts = unix_ts.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            });
            let clamped_lvl = level.clamp(1, 3);
            let token = sign_xray_token_with_level(raw.as_bytes(), ts, clamped_lvl);
            println!("{token}");
            eprintln!(
                "# Ready-to-use curl header (level={clamped_lvl}):\n#   -H \"X-Ferry-Trace: {token}\""
            );
        }
        Commands::Tap {
            admin,
            admin_token,
            direction,
            host,
            path_prefix,
            status_min,
            reason,
            ttl_secs,
            max_events,
            json,
        } => {
            let ep = normalize_admin_addr(&admin);
            let resolved_token = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            run_tap_cli(
                &ep,
                resolved_token.as_deref(),
                direction.as_deref(),
                host.as_deref(),
                path_prefix.as_deref(),
                status_min,
                reason.as_deref(),
                ttl_secs,
                max_events,
                json,
            )?;
        }
        Commands::Conn { action } => {
            run_conn_cli(action)?;
        }
        Commands::Fp { action } => {
            run_fp_cli(action)?;
        }
        Commands::Cert { action } => {
            run_cert_cli(action)?;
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

fn normalize_admin_addr(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string()
}

fn http_get_json_body(
    addr: &str,
    path: &str,
    admin_token: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String)> {
    let auth_hdr = match admin_token {
        Some(tok) => format!("Authorization: Bearer {}\r\n", tok.trim()),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}User-Agent: ferry-ctl-trace\r\nConnection: close\r\n\r\n"
    );
    let (status, full) = send_raw_http(addr, &req, timeout)?;
    let body = full
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

fn run_trace_cli(
    id_opt: Option<&str>,
    endpoints: &[String],
    direction: Option<&str>,
    admin_token: Option<&str>,
    as_json: bool,
    timeout: Duration,
) -> Result<()> {
    if let Some(id) = id_opt {
        let mut all_spans: Vec<RequestTrace> = Vec::new();
        for ep in endpoints {
            let path = format!("/api/traces/{id}");
            match http_get_json_body(ep, &path, admin_token, timeout) {
                Ok((200, body)) => {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                        if let Some(arr) = val.get("spans") {
                            if let Ok(mut spans) =
                                serde_json::from_value::<Vec<RequestTrace>>(arr.clone())
                            {
                                all_spans.append(&mut spans);
                            }
                        }
                    }
                }
                Ok((status @ (401 | 403), _)) => {
                    bail!(
                        "admin endpoint '{}' returned HTTP {} (pass --admin-token <TOKEN> or export FERRY_ADMIN_TOKEN)",
                        ep,
                        status
                    );
                }
                _ => {}
            }
        }
        if all_spans.is_empty() {
            bail!(
                "no trace found for id '{}' across endpoints {:?}",
                id,
                endpoints
            );
        }
        all_spans.sort_by(|a, b| a.hop.cmp(&b.hop).then_with(|| a.timestamp.cmp(&b.timestamp)));
        if as_json {
            println!("{}", serde_json::to_string_pretty(&all_spans)?);
            return Ok(());
        }
        render_multi_hop_waterfall(id, &all_spans);
        return Ok(());
    }

    // No ID supplied -> list recent recorded traces across endpoints
    let mut recent: Vec<RequestTrace> = Vec::new();
    let query_path = match direction {
        Some(d) if !d.is_empty() => format!("/api/traces?direction={d}&limit=30"),
        _ => "/api/traces?limit=30".to_string(),
    };
    for ep in endpoints {
        let (status, body) = http_get_json_body(ep, &query_path, admin_token, timeout)?;
        if status == 401 || status == 403 {
            bail!(
                "admin endpoint '{}' returned HTTP {} (pass --admin-token <TOKEN> or export FERRY_ADMIN_TOKEN)",
                ep,
                status
            );
        }
        if status == 200 {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                if let Some(arr) = val.get("items") {
                    if let Ok(mut list) = serde_json::from_value::<Vec<RequestTrace>>(arr.clone()) {
                        recent.append(&mut list);
                    }
                }
            }
        }
    }
    recent.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    if as_json {
        println!("{}", serde_json::to_string_pretty(&recent)?);
        return Ok(());
    }
    println!(
        "{:<38} {:<16} {:<8} {:<6} {:<24} {:>8}  {}",
        "REQUEST_ID", "NODE (HOP)", "DIR", "HTTP", "REASON_CODE", "TOTAL", "TARGET"
    );
    println!("{}", "-".repeat(120));
    for t in recent.iter().take(30) {
        let target = if t.direction.as_str() == "egress" {
            format!("{} {}", t.method, t.host)
        } else {
            format!("{} {}{}", t.method, t.host, t.path)
        };
        println!(
            "{:<38} {:<16} {:<8} {:<6} {:<24} {:>6.2}ms  {}",
            t.request_id,
            format!("{} (#{})", t.node_id, t.hop),
            t.direction.as_str(),
            t.status,
            t.reason_code,
            t.total_ms,
            target
        );
    }
    if recent.is_empty() {
        println!("(no traces currently buffered; send errors or requests with '-H \"X-Ferry-Trace: 1\"')");
    }
    Ok(())
}

fn render_multi_hop_waterfall(query_id: &str, spans: &[RequestTrace]) {
    println!("========================================================================================");
    println!(
        " FERRY FLIGHT RECORDER TRACE: {}  ({} hop span(s), trace_id={})",
        query_id,
        spans.len(),
        spans[0].trace_id
    );
    println!("========================================================================================");

    for sp in spans {
        let indent = "  ".repeat((sp.hop.saturating_sub(1) as usize).min(6));
        let via_str = if sp.via.is_empty() {
            String::new()
        } else {
            format!(" via=[{}]", sp.via.join(" -> "))
        };
        println!(
            "{indent}[hop={}] {} | {} | HTTP {} | {:.2}ms | {}{}",
            sp.hop,
            sp.node_id,
            sp.direction.as_str().to_ascii_uppercase(),
            sp.status,
            sp.total_ms,
            sp.reason_code,
            via_str
        );
        println!(
            "{indent}  Request: {} {}://{}{}  (req_id={}, client={} [{}], country={})",
            sp.method,
            sp.scheme,
            sp.host,
            if sp.direction.as_str() == "ingress" {
                sp.path.as_str()
            } else {
                ""
            },
            sp.request_id,
            sp.client_ip,
            sp.ip_source,
            sp.geo.country.as_deref().unwrap_or("-")
        );
        if let Some(det) = &sp.reason_detail {
            println!("{indent}  Detail : {det}");
        }
        if sp.fingerprint.ja4.is_some()
            || sp.fingerprint.ja4h.is_some()
            || !sp.fingerprint.anomalies.is_empty()
        {
            println!(
                "{indent}  Fingerp: family={} ({}) ja4={} ja4h={} anomalies=[{}]",
                if sp.fingerprint.client_family.is_empty() {
                    "-"
                } else {
                    &sp.fingerprint.client_family
                },
                if sp.fingerprint.device_type.is_empty() {
                    "-"
                } else {
                    &sp.fingerprint.device_type
                },
                sp.fingerprint.ja4.as_deref().unwrap_or("-"),
                sp.fingerprint.ja4h.as_deref().unwrap_or("-"),
                sp.fingerprint.anomalies.join(",")
            );
        }

        // Domain summary
        match &sp.domain_detail {
            DomainTraceDetail::Ingress {
                tenant,
                route,
                upstream,
                subcluster,
                buffering,
                cache_status,
                attempts,
                fallback_used,
                ..
            } => {
                println!(
                    "{indent}  Ingress: tenant={tenant} route={} upstream={} subcluster={} cache={cache_status} mode={buffering} fallback={fallback_used}",
                    route.as_deref().unwrap_or("-"),
                    upstream.as_deref().unwrap_or("-"),
                    subcluster.as_deref().unwrap_or("-")
                );
                for att in attempts {
                    println!(
                        "{indent}    attempt#{}: target={} subcluster={} ({:.2}ms) -> {}",
                        att.attempt,
                        att.target,
                        att.subcluster.as_deref().unwrap_or("-"),
                        att.duration_ms,
                        att.outcome
                    );
                }
            }
            DomainTraceDetail::Egress {
                policy,
                escaper,
                escaper_kind,
                dst_host,
                dst_port,
                dns_resolved_ips,
                ssrf_blocked_ip,
                dialed_addr,
                mitm_decrypted,
                close_reason,
                parent_proxy_status,
                ..
            } => {
                println!(
                    "{indent}  Egress : dst={dst_host}:{dst_port} policy={} escaper={} ({}) dialed={} mitm={}",
                    policy.as_deref().unwrap_or("-"),
                    escaper.as_deref().unwrap_or("-"),
                    escaper_kind.as_deref().unwrap_or("-"),
                    dialed_addr.as_deref().unwrap_or("-"),
                    if *mitm_decrypted { "decrypted" } else { "passthrough" }
                );
                if !dns_resolved_ips.is_empty() {
                    println!("{indent}    dns_ips=[{}]", dns_resolved_ips.join(", "));
                }
                if let Some(bip) = ssrf_blocked_ip {
                    println!("{indent}    ssrf_blocked_ip={bip}");
                }
                if let Some(cr) = close_reason {
                    println!("{indent}    tunnel_close={cr}");
                }
                if let Some(pps) = parent_proxy_status {
                    println!("{indent}    parent_proxy_status={pps}");
                }
            }
        }

        // Stage Waterfall Bars
        let total = sp.total_ms.max(0.001);
        println!("{indent}  Stage Waterfall:");
        for st in &sp.stages {
            let bar_cells = (((st.duration_ms / total) * 24.0).round() as usize).clamp(1, 24);
            let bar = "#".repeat(bar_cells);
            println!(
                "{indent}    {:<22} {:>7.2}ms |{:<24}| {}",
                st.name,
                st.duration_ms,
                bar,
                st.detail.as_deref().unwrap_or("")
            );
        }

        if !sp.match_trace.is_empty() {
            println!("{indent}  Rule Match Trace:");
            for m in &sp.match_trace {
                println!(
                    "{indent}    [{:<7}] {:<24} (pri={}) {}",
                    m.outcome, m.rule, m.priority, m.reason
                );
            }
        }
        println!("----------------------------------------------------------------------------------------");
    }
}

fn http_post_json_body(
    addr: &str,
    path: &str,
    admin_token: Option<&str>,
    payload: &str,
    timeout: Duration,
) -> Result<(u16, String)> {
    let auth_hdr = match admin_token {
        Some(tok) => format!("Authorization: Bearer {}\r\n", tok.trim()),
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nUser-Agent: ferry-ctl-conn\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let (status, full) = send_raw_http(addr, &req, timeout)?;
    let body = full
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

fn run_conn_cli(action: ConnCommands) -> Result<()> {
    let timeout = Duration::from_secs(3);
    match action {
        ConnCommands::Stats {
            admin,
            admin_token,
            json,
        } => {
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let (status, body) = http_get_json_body(&ep, "/api/conns/stats", tok.as_deref(), timeout)?;
            if status != 200 {
                bail!("GET /api/conns/stats returned HTTP {status}: {body}");
            }
            let val: serde_json::Value = serde_json::from_str(&body)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }
            println!(
                "Drain State         : {}",
                val["drain_state"].as_str().unwrap_or("unknown")
            );
            println!(
                "Global Sockets      : {} / {} (soft_watermark={})",
                val["admission"]["global_active"].as_u64().unwrap_or(0),
                val["admission"]["global_limit"].as_u64().unwrap_or(0),
                val["admission"]["soft_watermark_active"]
                    .as_bool()
                    .unwrap_or(false)
            );
            println!(
                "Active Long Conns   : {} (ws={}, sse={}, connect={}, l4_tcp={}, l4_udp={})",
                val["active_long_connections"].as_u64().unwrap_or(0),
                val["by_protocol"]["websocket"].as_u64().unwrap_or(0),
                val["by_protocol"]["sse_stream"].as_u64().unwrap_or(0),
                val["by_protocol"]["egress_connect"].as_u64().unwrap_or(0),
                val["by_protocol"]["l4_tcp"].as_u64().unwrap_or(0),
                val["by_protocol"]["l4_udp"].as_u64().unwrap_or(0),
            );
            println!(
                "Rejected (4-Tier)   : global={}, listener={}, ip={}, tenant={}",
                val["admission"]["rejected_global"].as_u64().unwrap_or(0),
                val["admission"]["rejected_listener"].as_u64().unwrap_or(0),
                val["admission"]["rejected_ip"].as_u64().unwrap_or(0),
                val["admission"]["rejected_tenant"].as_u64().unwrap_or(0),
            );
            println!(
                "Killed By Reason    : admin={}, lockdown={}, idle={}, lifetime={}, drain={}",
                val["killed"]["admin_kill"].as_u64().unwrap_or(0),
                val["killed"]["security_lockdown"].as_u64().unwrap_or(0),
                val["killed"]["idle_timeout"].as_u64().unwrap_or(0),
                val["killed"]["max_lifetime"].as_u64().unwrap_or(0),
                val["killed"]["drain_timeout"].as_u64().unwrap_or(0),
            );
        }
        ConnCommands::Ls {
            admin,
            admin_token,
            protocol,
            direction,
            tenant,
            ip,
            sort,
            limit,
            json,
        } => {
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let mut qp = vec![
                format!("sort={sort}"),
                format!("limit={}", limit.clamp(1, 1000)),
            ];
            if let Some(p) = protocol.filter(|s| !s.is_empty()) {
                qp.push(format!("protocol={p}"));
            }
            if let Some(d) = direction.filter(|s| !s.is_empty()) {
                qp.push(format!("direction={d}"));
            }
            if let Some(t) = tenant.filter(|s| !s.is_empty()) {
                qp.push(format!("tenant={t}"));
            }
            if let Some(i) = ip.filter(|s| !s.is_empty()) {
                qp.push(format!("ip={i}"));
            }
            let path = format!("/api/conns?{}", qp.join("&"));
            let (status, body) = http_get_json_body(&ep, &path, tok.as_deref(), timeout)?;
            if status != 200 {
                bail!("GET {path} returned HTTP {status}: {body}");
            }
            let val: serde_json::Value = serde_json::from_str(&body)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }
            let items: Vec<LiveConnSnapshot> =
                serde_json::from_value(val["items"].clone()).unwrap_or_default();
            println!(
                "{:<6} {:<15} {:<8} {:<12} {:<16} {:>7} {:>7} {:>10} {:>10}  {:<36}  {}",
                "ID", "PROTOCOL", "DIR", "TENANT", "CLIENT_IP", "AGE(s)", "IDLE(s)", "BYTES_IN", "BYTES_OUT", "TLS_JA4", "TARGET"
            );
            println!("{}", "-".repeat(150));
            for c in &items {
                println!(
                    "{:<6} {:<15} {:<8} {:<12} {:<16} {:>7} {:>7} {:>10} {:>10}  {:<36}  {}",
                    c.conn_id,
                    c.protocol,
                    c.direction,
                    c.tenant,
                    c.client_ip,
                    c.age_secs,
                    c.idle_secs,
                    c.bytes_in,
                    c.bytes_out,
                    c.ja4.as_deref().unwrap_or("-"),
                    c.target
                );
            }
            if items.is_empty() {
                println!("(no active long-lived connections matching filter)");
            }
        }
        ConnCommands::Kill {
            admin,
            admin_token,
            id,
            ip,
            tenant,
            protocol,
            target,
            all,
        } => {
            let filter = KillFilter {
                conn_id: id,
                client_ip: ip,
                tenant,
                protocol,
                target,
                all,
            };
            if filter.is_empty() {
                bail!("refusing empty kill filter: pass --id, --ip, --tenant, --protocol, --target, or --all");
            }
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let payload = serde_json::to_string(&filter)?;
            let (status, body) =
                http_post_json_body(&ep, "/api/conns/kill", tok.as_deref(), &payload, timeout)?;
            if status != 200 {
                bail!("POST /api/conns/kill returned HTTP {status}: {body}");
            }
            let val: serde_json::Value = serde_json::from_str(&body)?;
            println!(
                "Killed {} active long-lived connection(s)",
                val["killed"].as_u64().unwrap_or(0)
            );
        }
        ConnCommands::Drain { admin, admin_token } => {
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let (status, body) =
                http_post_json_body(&ep, "/api/conns/drain", tok.as_deref(), "{}", timeout)?;
            if status != 200 {
                bail!("POST /api/conns/drain returned HTTP {status}: {body}");
            }
            let val: serde_json::Value = serde_json::from_str(&body)?;
            println!(
                "Node entered '{}' state (active_long_connections={})",
                val["drain_state"].as_str().unwrap_or("draining"),
                val["active_long_connections"].as_u64().unwrap_or(0)
            );
        }
    }
    Ok(())
}

fn run_fp_cli(action: FpCommands) -> Result<()> {
    let timeout = Duration::from_secs(3);
    match action {
        FpCommands::Stats {
            admin,
            admin_token,
            top,
            json,
        } => {
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let path = format!("/api/fingerprints/stats?top={}", top.clamp(1, 200));
            let (status, body) = http_get_json_body(&ep, &path, tok.as_deref(), timeout)?;
            if status != 200 {
                bail!("GET {path} returned HTTP {status}: {body}");
            }
            let val: serde_json::Value = serde_json::from_str(&body)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }
            println!(
                "TLS Inspected       : ingress={}, egress_connect={}",
                val["tls_inspected_ingress"].as_u64().unwrap_or(0),
                val["tls_inspected_egress"].as_u64().unwrap_or(0),
            );
            println!(
                "HTTP JA4H Inspected : {}",
                val["http_inspected_total"].as_u64().unwrap_or(0)
            );
            println!(
                "Spoof / Anomalies   : ua_tls_mismatch={}, sec_ch_mismatch={}, domain_fronting={}, direct_ip_tls={}",
                val["anomalies_ua_tls_mismatch"].as_u64().unwrap_or(0),
                val["anomalies_sec_ch_mismatch"].as_u64().unwrap_or(0),
                val["anomalies_domain_fronting"].as_u64().unwrap_or(0),
                val["anomalies_direct_ip_tls"].as_u64().unwrap_or(0),
            );
            println!(
                "Blocked By Policy   : {}",
                val["blocked_total"].as_u64().unwrap_or(0)
            );
            if let Some(fams) = val["by_family"].as_object() {
                if !fams.is_empty() {
                    let summary: Vec<String> = fams
                        .iter()
                        .map(|(k, v)| format!("{k}={}", v.as_u64().unwrap_or(0)))
                        .collect();
                    println!("Client Families     : {}", summary.join(", "));
                }
            }
            if let Some(arr) = val["top_ja4"].as_array() {
                if !arr.is_empty() {
                    println!("\n{:<38} {:<18} {:>10}", "JA4 FINGERPRINT", "FAMILY", "HITS");
                    println!("{}", "-".repeat(70));
                    for row in arr {
                        println!(
                            "{:<38} {:<18} {:>10}",
                            row["fingerprint"].as_str().unwrap_or("-"),
                            row["family"].as_str().unwrap_or("-"),
                            row["hits"].as_u64().unwrap_or(0),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_tap_cli(
    addr: &str,
    admin_token: Option<&str>,
    direction: Option<&str>,
    host: Option<&str>,
    path_prefix: Option<&str>,
    status_min: Option<u16>,
    reason: Option<&str>,
    ttl_secs: u64,
    max_events: usize,
    as_json: bool,
) -> Result<()> {
    let mut qp = vec![
        format!("ttl_secs={}", ttl_secs.clamp(1, 300)),
        format!("max_events={}", max_events.clamp(1, 1000)),
    ];
    if let Some(d) = direction.filter(|s| !s.is_empty()) {
        qp.push(format!("direction={d}"));
    }
    if let Some(h) = host.filter(|s| !s.is_empty()) {
        qp.push(format!("host={h}"));
    }
    if let Some(p) = path_prefix.filter(|s| !s.is_empty()) {
        qp.push(format!("path_prefix={p}"));
    }
    if let Some(sm) = status_min {
        qp.push(format!("status_min={sm}"));
    }
    if let Some(rc) = reason.filter(|s| !s.is_empty()) {
        qp.push(format!("reason={rc}"));
    }

    let path = format!("/api/traces/tap?{}", qp.join("&"));
    let auth_hdr = match admin_token {
        Some(tok) => format!("Authorization: Bearer {}\r\n", tok.trim()),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}User-Agent: ferry-ctl-tap\r\nConnection: close\r\n\r\n"
    );

    let mut stream = TcpStream::connect(addr)?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.set_read_timeout(Some(Duration::from_secs(ttl_secs.clamp(1, 300) + 5)))?;
    stream.write_all(req.as_bytes())?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code == 401 || status_code == 403 {
        bail!(
            "admin tap endpoint '{}' returned HTTP {} (pass --admin-token <TOKEN> or export FERRY_ADMIN_TOKEN)",
            addr,
            status_code
        );
    }
    if status_code != 200 {
        bail!("admin tap endpoint '{}' returned HTTP {}", addr, status_code);
    }

    // Consume HTTP response headers until blank line
    loop {
        let mut hdr = String::new();
        let n = reader.read_line(&mut hdr)?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }

    for line_res in reader.lines() {
        let Ok(line) = line_res else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        if as_json {
            println!("{trimmed}");
            continue;
        }
        if let Ok(trace) = serde_json::from_str::<RequestTrace>(trimmed) {
            let stages_str = trace
                .stages
                .iter()
                .map(|s| format!("{}:{:.2}ms", s.name, s.duration_ms))
                .collect::<Vec<_>>()
                .join(" -> ");
            println!(
                "[TAP {}] {} | HTTP {} | {:>6.2}ms | {} | {} {}{} | [{}]",
                trace.node_id,
                trace.direction.as_str().to_ascii_uppercase(),
                trace.status,
                trace.total_ms,
                trace.reason_code,
                trace.method,
                trace.host,
                if trace.direction.as_str() == "ingress" {
                    trace.path.as_str()
                } else {
                    ""
                },
                stages_str
            );
        } else if let Ok(ev) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(ev_name) = ev.get("event").and_then(|v| v.as_str()) {
                eprintln!("# [ferry-ctl tap] {ev_name}");
                if matches!(ev_name, "tap_expired" | "tap_limit_reached") {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn run_cert_cli(action: CertCommands) -> Result<()> {
    let timeout = Duration::from_secs(3);
    match action {
        CertCommands::Status {
            admin,
            admin_token,
            json,
        } => {
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let (status, body) = http_get_json_body(&ep, "/api/tls/status", tok.as_deref(), timeout)?;
            if status != 200 {
                bail!("GET /api/tls/status returned HTTP {status}: {body}");
            }
            let val: serde_json::Value = serde_json::from_str(&body)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }
            println!("=== Ferry Zero-Config Auto-TLS & Local PKI Status ===");
            println!(
                "Auto-TLS Enabled    : {} (mode={})",
                val["enabled"].as_bool().unwrap_or(false),
                val["auto_mode"].as_str().unwrap_or("off")
            );
            println!(
                "HTTPS Listeners     : {:?}",
                val["https_listeners"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
                    .unwrap_or_default()
            );
            println!(
                "On-Demand SNI       : {} (cached_sni_count={})",
                val["on_demand_sni"].as_bool().unwrap_or(false),
                val["cached_sni_count"].as_u64().unwrap_or(0)
            );
            println!(
                "Local Root CA       : {}",
                val["ca_subject"].as_str().unwrap_or("-")
            );
            println!(
                "CA SHA-256          : {}",
                val["ca_fingerprint_sha256"].as_str().unwrap_or("-")
            );
            println!(
                "CA Persisted Path   : {}",
                val["ca_persisted_path"].as_str().unwrap_or("(in-memory ephemeral)")
            );
            println!(
                "Default Leaf SANs   : {:?}",
                val["default_sans"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
                    .unwrap_or_default()
            );
            if let Some(certs) = val["certificates"].as_array() {
                if !certs.is_empty() {
                    println!("\nTracked Certificates ({}):", certs.len());
                    println!(
                        "  {:<26} {:<18} {:<30} {:>10}  {}",
                        "NAME", "SOURCE", "SUBJECT_CN", "DAYS_LEFT", "NOT_AFTER_UTC"
                    );
                    for c in certs {
                        let days = c["days_remaining"].as_i64().unwrap_or(0);
                        let warn = if c["expired"].as_bool().unwrap_or(false) {
                            " [EXPIRED]"
                        } else if c["expiring_soon"].as_bool().unwrap_or(false) {
                            " [EXPIRING_SOON]"
                        } else {
                            ""
                        };
                        println!(
                            "  {:<26} {:<18} {:<30} {:>10}  {}{}",
                            c["name"].as_str().unwrap_or("-"),
                            c["source"].as_str().unwrap_or("-"),
                            c["subject_cn"].as_str().unwrap_or("-"),
                            days,
                            c["not_after_utc"].as_str().unwrap_or("-"),
                            warn
                        );
                    }
                }
            }
        }
        CertCommands::ExportCa {
            admin,
            admin_token,
            out,
        } => {
            let ep = normalize_admin_addr(&admin);
            let tok = admin_token
                .or_else(|| std::env::var("FERRY_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let (status, pem) = http_get_json_body(&ep, "/api/tls/ca.crt", tok.as_deref(), timeout)?;
            if status != 200 {
                bail!("GET /api/tls/ca.crt returned HTTP {status}: {pem}");
            }
            if out == "-" || out.trim().is_empty() {
                print!("{pem}");
                return Ok(());
            }
            std::fs::write(&out, pem.as_bytes())?;
            println!("Exported Ferry Local Root CA to '{out}'");
            eprintln!("# Test HTTPS + HTTP/2 without `-k`:");
            eprintln!("#   curl --cacert {out} -v https://127.0.0.1:8443/ping -H \"X-Ferry-Trace: 2\"");
            eprintln!("# Trust system-wide on macOS:");
            eprintln!("#   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {out}");
            eprintln!("# Trust system-wide on Debian/Ubuntu:");
            eprintln!("#   sudo cp {out} /usr/local/share/ca-certificates/ferry-local-ca.crt && sudo update-ca-certificates");
        }
        CertCommands::Init { dir, domains, name } => {
            std::fs::create_dir_all(&dir)?;
            let ca = LocalRootCa::load_or_create(&name, Some(&dir.to_string_lossy()))?;
            let sans = normalize_san_list(&domains);
            let leaf = ca.issue_leaf(&sans)?;

            let server_crt = dir.join("server.crt");
            let server_key = dir.join("server.key");
            std::fs::write(&server_crt, leaf.cert_pem.as_bytes())?;
            std::fs::write(&server_key, leaf.key_pem.as_bytes())?;

            let ca_crt = dir.join("ferry-local-ca.crt");
            println!(
                "Generated ECDSA P-256 Local Root CA & Leaf Server Certificate (0 openssl dependency):"
            );
            println!("  Root CA Cert : {} (sha256={})", ca_crt.display(), ca.fingerprint_sha256());
            println!("  Server Cert  : {}", server_crt.display());
            println!("  Server Key   : {}", server_key.display());
            println!("  Covered SANs : {:?}", leaf.sans);
        }
        CertCommands::Inspect { path, json } => {
            let label = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let meta = inspect_pem_file(&label, "file", &path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
                return Ok(());
            }
            println!("=== X.509 Certificate Metadata ({}) ===", path.display());
            println!("Subject CN   : {}", meta.subject_cn.as_deref().unwrap_or("-"));
            println!("Issuer CN    : {}", meta.issuer_cn.as_deref().unwrap_or("-"));
            println!("Is CA        : {}", meta.is_ca);
            println!("Serial (hex) : {}", meta.serial_hex);
            println!("Not Before   : {}", meta.not_before_utc);
            println!(
                "Not After    : {} ({} days remaining{})",
                meta.not_after_utc,
                meta.days_remaining,
                if meta.expired {
                    ", EXPIRED!"
                } else if meta.expiring_soon {
                    ", EXPIRING SOON!"
                } else {
                    ""
                }
            );
            println!("SANs         : {:?}", meta.sans);
            println!("SHA-256      : {}", meta.fingerprint_sha256);
        }
        CertCommands::TestFcgen {
            endpoint,
            host,
            transport,
            ca_cert,
            client_cert,
            client_key,
            timeout_ms,
        } => {
            let eff_transport = transport.unwrap_or_else(|| {
                if endpoint.starts_with("unix://") {
                    "uds".into()
                } else if ca_cert.is_some() || client_cert.is_some() {
                    "mtls".into()
                } else {
                    "tcp".into()
                }
            });
            let cfg = ferry_config::EgressCertAgentConfig {
                mode: "remote".into(),
                transport: eff_transport.clone(),
                endpoints: vec![endpoint.clone()],
                ca_cert_path: ca_cert,
                client_cert_path: client_cert,
                client_key_path: client_key,
                timeout_ms,
                ..Default::default()
            };
            let agent = ferry_tls::CertAgent::from_config(&cfg, None)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let t0 = std::time::Instant::now();
            let ck = rt.block_on(agent.fetch(&host))?;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!("ferry-fcgen probe OK:");
            println!("  Endpoint     : {endpoint} (transport={eff_transport})");
            println!("  Requested SNI: {host}");
            println!("  Chain Length : {} cert(s)", ck.cert.len());
            println!("  Latency      : {elapsed_ms:.2} ms");
        }
        CertCommands::TestKeyless {
            endpoint,
            key_id,
            scheme,
            ca_cert,
            client_cert,
            client_key,
            timeout_ms,
        } => {
            let parsed_scheme = ferry_tls::str_to_scheme(&scheme)
                .ok_or_else(|| anyhow::anyhow!("unsupported signature scheme '{scheme}'"))?;
            let cfg = ferry_config::IngressKeylessConfig {
                endpoints: vec![endpoint.clone()],
                ca_cert_path: ca_cert,
                client_cert_path: client_cert,
                client_key_path: client_key,
                timeout_ms,
                max_concurrent_handshakes: 4,
            };
            let client = ferry_tls::KeylessClient::from_config(&cfg)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let mut probe_msg = ferry_tls::TLS13_SERVER_CERT_VERIFY_PREFIX.to_vec();
            probe_msg.extend_from_slice(&[0x42; 32]);
            let t0 = std::time::Instant::now();
            let sig = rt
                .block_on(client.sign_remote(&key_id, parsed_scheme, &probe_msg))
                .map_err(|e| anyhow::anyhow!("ferry-keyless sign failed: {e}"))?;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!("ferry-keyless probe OK:");
            println!("  Endpoint     : {endpoint}");
            println!("  Key ID       : {key_id}");
            println!("  Scheme       : {scheme}");
            println!("  Signature    : {} bytes", sig.len());
            println!("  Latency      : {elapsed_ms:.2} ms");
        }
    }
    Ok(())
}
