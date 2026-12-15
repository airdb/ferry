//! `ferry-fcgen` — Standalone Fake Certificate Generator Daemon (RFC 21).
//!
//! Isolates the internal MITM Intermediate/Root CA private key in a minimal, dedicated process
//! with zero data-plane dependencies. Serves framed signing requests over Unix Domain Socket
//! (`unix:///run/ferry/fcgen.sock`, `0600`) or mTLS TCP.

use anyhow::{bail, Context, Result};
use clap::Parser;
use ferry_tls::{
    read_framed_json, write_framed_json, FakeCertGenerator, FakeCertPolicy, FcgenSignRequest,
    FcgenSignResponse, LocalRootCa,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::Deserialize;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

#[derive(Parser, Debug)]
#[command(
    name = "ferry-fcgen",
    version,
    about = "Ferry standalone fake certificate generator daemon (CA private-key isolation · RFC 21)"
)]
struct Cli {
    /// Path to `ferry-fcgen.toml` configuration file
    #[arg(short, long)]
    config: Option<String>,
    /// Validate configuration and CA loading, then exit
    #[arg(short, long)]
    test: bool,
    /// Quick override for listen address (e.g. unix:///tmp/ferry-fcgen.sock or 127.0.0.1:9443)
    #[arg(long)]
    listen: Option<String>,
    /// Generate an ephemeral in-memory ECDSA P-256 CA when no config file is provided
    #[arg(long)]
    auto_ca: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct FcgenFileConfig {
    #[serde(default)]
    server: ServerSection,
    #[serde(default)]
    ca: CaSection,
    #[serde(default)]
    cert_policy: CertPolicySection,
    #[serde(default)]
    workers: WorkersSection,
}

#[derive(Debug, Clone, Deserialize)]
struct ServerSection {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default = "default_socket_mode")]
    socket_mode: String,
    #[serde(default)]
    tls_cert_path: Option<String>,
    #[serde(default)]
    tls_key_path: Option<String>,
    #[serde(default)]
    client_ca_path: Option<String>,
    #[serde(default)]
    metrics_addr: Option<String>,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            socket_mode: default_socket_mode(),
            tls_cert_path: None,
            tls_key_path: None,
            client_ca_path: None,
            metrics_addr: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct CaSection {
    #[serde(default)]
    cert_path: Option<String>,
    #[serde(default)]
    key_path: Option<String>,
    #[serde(default)]
    auto_generate: bool,
    #[serde(default = "default_true")]
    protect_apple_services: bool,
    #[serde(default)]
    deny_domains: Vec<String>,
}

impl Default for CaSection {
    fn default() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            auto_generate: false,
            protect_apple_services: true,
            deny_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct CertPolicySection {
    #[serde(default = "default_3600")]
    leaf_ttl_secs: u64,
    #[serde(default = "default_300")]
    not_before_skew_secs: u64,
    #[serde(default)]
    allow_wildcards: bool,
}

impl Default for CertPolicySection {
    fn default() -> Self {
        Self {
            leaf_ttl_secs: 3600,
            not_before_skew_secs: 300,
            allow_wildcards: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct WorkersSection {
    #[serde(default = "default_1024")]
    max_queue_depth: usize,
}

impl Default for WorkersSection {
    fn default() -> Self {
        Self {
            max_queue_depth: 1024,
        }
    }
}

fn default_listen() -> String {
    "unix:///tmp/ferry-fcgen.sock".into()
}
fn default_socket_mode() -> String {
    "0600".into()
}
fn default_true() -> bool {
    true
}
fn default_3600() -> u64 {
    3600
}
fn default_300() -> u64 {
    300
}
fn default_1024() -> usize {
    1024
}

fn build_tls_acceptor(srv: &ServerSection) -> Result<Option<TlsAcceptor>> {
    let (Some(cert_path), Some(key_path)) = (&srv.tls_cert_path, &srv.tls_key_path) else {
        return Ok(None);
    };
    let cert_file = File::open(cert_path).with_context(|| format!("open {cert_path}"))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse server cert PEM")?;

    let key_file = File::open(key_path).with_context(|| format!("open {key_path}"))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .context("parse server key PEM")?
        .context("missing server private key")?;

    let builder = ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ]);

    let cfg = if let Some(ca_path) = &srv.client_ca_path {
        let ca_file = File::open(ca_path).with_context(|| format!("open {ca_path}"))?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut roots = RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca_reader) {
            roots.add(c.context("parse client CA cert")?)?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .context("build mTLS client verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("build mTLS ServerConfig")?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("build TLS ServerConfig")?
    };

    Ok(Some(TlsAcceptor::from(Arc::new(cfg))))
}

async fn handle_stream<S>(
    mut stream: S,
    generator: Arc<FakeCertGenerator>,
    queue_sem: Arc<Semaphore>,
    inflight: Arc<AtomicUsize>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let req: FcgenSignRequest = match read_framed_json(&mut stream).await {
            Ok(r) => r,
            Err(_) => break,
        };
        let t0 = Instant::now();
        let resp = match queue_sem.clone().try_acquire_owned() {
            Ok(_permit) => {
                inflight.fetch_add(1, Ordering::Relaxed);
                let gen = Arc::clone(&generator);
                let req_clone = req.clone();
                let res = tokio::task::spawn_blocking(move || gen.handle_wire_request(&req_clone))
                    .await
                    .unwrap_or_else(|e| FcgenSignResponse {
                        ok: false,
                        error_code: Some("EGR_MITM_CERT_GEN_FAILED".into()),
                        error_msg: Some(format!("worker panicked: {e}")),
                        cert_chain_der_b64: Vec::new(),
                        leaf_key_pkcs8_der_b64: None,
                        not_after_unix: None,
                    });
                inflight.fetch_sub(1, Ordering::Relaxed);
                res
            }
            Err(_) => FcgenSignResponse {
                ok: false,
                error_code: Some("EGR_MITM_CERT_AGENT_TIMEOUT".into()),
                error_msg: Some("fcgen worker queue saturated (backpressure)".into()),
                cert_chain_der_b64: Vec::new(),
                leaf_key_pkcs8_der_b64: None,
                not_after_unix: None,
            },
        };
        tracing::info!(
            sni = %req.host,
            ok = resp.ok,
            error_code = ?resp.error_code,
            latency_us = t0.elapsed().as_micros() as u64,
            "ferry-fcgen sign audit"
        );
        if write_framed_json(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

async fn serve_metrics(addr: String, generator: Arc<FakeCertGenerator>, inflight: Arc<AtomicUsize>) {
    let Ok(listener) = TcpListener::bind(&addr).await else {
        tracing::error!(addr = %addr, "failed binding ferry-fcgen metrics listener");
        return;
    };
    tracing::info!(addr = %addr, "ferry-fcgen metrics listening (/healthz, /metrics)");
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let gen = Arc::clone(&generator);
        let inf = Arc::clone(&inflight);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (status, ctype, body) = if req.starts_with("GET /metrics") {
                (
                    "200 OK",
                    "text/plain; version=0.0.4",
                    gen.render_prometheus(inf.load(Ordering::Relaxed)),
                )
            } else {
                ("200 OK", "application/json", "{\"status\":\"ok\"}\n".into())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ferry_fcgen=info,ferry_tls=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = if let Some(path) = &cli.config {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed reading config '{path}'"))?;
        toml::from_str::<FcgenFileConfig>(&raw)
            .with_context(|| format!("failed parsing TOML '{path}'"))?
    } else {
        FcgenFileConfig::default()
    };

    if let Some(listen) = cli.listen {
        cfg.server.listen = listen;
    }
    if cli.auto_ca {
        cfg.ca.auto_generate = true;
    }

    let policy = FakeCertPolicy {
        leaf_ttl_secs: cfg.cert_policy.leaf_ttl_secs,
        not_before_skew_secs: cfg.cert_policy.not_before_skew_secs,
        allow_wildcards: cfg.cert_policy.allow_wildcards,
        protect_apple_services: cfg.ca.protect_apple_services,
        deny_domains: cfg.ca.deny_domains.clone(),
    };

    let generator = match (&cfg.ca.cert_path, &cfg.ca.key_path) {
        (Some(c), Some(k)) => Arc::new(
            FakeCertGenerator::from_pem_files(Path::new(c), Path::new(k), policy)
                .map_err(|e| anyhow::anyhow!("load CA PEM failed: {e}"))?,
        ),
        _ if cfg.ca.auto_generate => {
            let ca = Arc::new(
                LocalRootCa::generate("ferry-fcgen")
                    .map_err(|e| anyhow::anyhow!("auto CA generation failed: {e}"))?,
            );
            Arc::new(FakeCertGenerator::new(ca, policy))
        }
        _ => bail!(
            "CA cert_path/key_path must be configured in [ca] (or pass --auto-ca for local dev)"
        ),
    };

    let tls_acceptor = build_tls_acceptor(&cfg.server)?;

    if cli.test {
        tracing::info!(
            listen = %cfg.server.listen,
            ca_subject = %generator.ca().subject(),
            "ferry-fcgen configuration preflight OK"
        );
        return Ok(());
    }

    let queue_sem = Arc::new(Semaphore::new(cfg.workers.max_queue_depth.max(1)));
    let inflight = Arc::new(AtomicUsize::new(0));

    if let Some(maddr) = cfg.server.metrics_addr.clone() {
        tokio::spawn(serve_metrics(
            maddr,
            Arc::clone(&generator),
            Arc::clone(&inflight),
        ));
    }

    if let Some(uds_path) = cfg.server.listen.strip_prefix("unix://") {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = Path::new(uds_path);
            if p.exists() {
                let _ = std::fs::remove_file(p);
            }
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let listener = tokio::net::UnixListener::bind(p)
                .with_context(|| format!("bind UDS '{uds_path}'"))?;
            let mode = u32::from_str_radix(cfg.server.socket_mode.trim_start_matches("0o"), 8)
                .unwrap_or(0o600);
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
            tracing::info!(uds = %uds_path, mode = format!("{mode:o}"), "ferry-fcgen listening");
            loop {
                let (stream, _) = listener.accept().await?;
                let gen = Arc::clone(&generator);
                let sem = Arc::clone(&queue_sem);
                let inf = Arc::clone(&inflight);
                tokio::spawn(async move {
                    handle_stream(stream, gen, sem, inf).await;
                });
            }
        }
        #[cfg(not(unix))]
        {
            let _ = uds_path;
            bail!("Unix domain sockets are not supported on this platform");
        }
    } else {
        let listener = TcpListener::bind(&cfg.server.listen)
            .await
            .with_context(|| format!("bind TCP '{}'", cfg.server.listen))?;
        tracing::info!(
            addr = %cfg.server.listen,
            tls = tls_acceptor.is_some(),
            "ferry-fcgen listening"
        );
        loop {
            let (stream, _) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let gen = Arc::clone(&generator);
            let sem = Arc::clone(&queue_sem);
            let inf = Arc::clone(&inflight);
            let acc = tls_acceptor.clone();
            tokio::spawn(async move {
                if let Some(tls) = acc {
                    if let Ok(tls_stream) = tls.accept(stream).await {
                        handle_stream(tls_stream, gen, sem, inf).await;
                    }
                } else {
                    handle_stream(stream, gen, sem, inf).await;
                }
            });
        }
    }
}
