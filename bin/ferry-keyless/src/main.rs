//! `ferry-keyless` — Standalone Ingress Keyless SSL Private-Key Signing Service (RFC 22).
//!
//! Keeps production TLS private keys strictly inside the core security zone / HSM boundary.
//! Edge `ferry` POP nodes hold only public `.crt` chains and request remote handshake transcript
//! signatures over mTLS (or local UDS), protected by Anti-Oracle guardrails and client CN ACLs.

use anyhow::{bail, Context, Result};
use clap::Parser;
use ferry_tls::{
    extract_peer_cert_identity, read_framed_json, str_to_scheme, write_framed_json,
    KeylessSecurityPolicy, KeylessServerEngine, KeylessSignRequest, KeylessSignResponse,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

#[derive(Parser, Debug)]
#[command(
    name = "ferry-keyless",
    version,
    about = "Ferry standalone Ingress Keyless SSL remote signing daemon (RFC 22)"
)]
struct Cli {
    /// Path to `ferry-keyless.toml` configuration file
    #[arg(short, long)]
    config: String,
    /// Validate configuration and private keys, then exit
    #[arg(short, long)]
    test: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct KeylessFileConfig {
    #[serde(default)]
    server: ServerSection,
    #[serde(default)]
    security: SecuritySection,
    #[serde(default)]
    keys: BTreeMap<String, KeyEntryConfig>,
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
struct SecuritySection {
    #[serde(default = "default_true")]
    require_tls13_context_prefix: bool,
    #[serde(default)]
    allowed_schemes: Vec<String>,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            require_tls13_context_prefix: true,
            allowed_schemes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct KeyEntryConfig {
    key_path: String,
    #[serde(default)]
    allowed_clients: Vec<String>,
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
    "127.0.0.1:9445".into()
}
fn default_socket_mode() -> String {
    "0600".into()
}
fn default_true() -> bool {
    true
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
    client_cn: Option<String>,
    engine: Arc<KeylessServerEngine>,
    queue_sem: Arc<Semaphore>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let req: KeylessSignRequest = match read_framed_json(&mut stream).await {
            Ok(r) => r,
            Err(_) => break,
        };
        let t0 = Instant::now();
        let resp = match queue_sem.clone().try_acquire_owned() {
            Ok(_permit) => {
                let eng = Arc::clone(&engine);
                let cn = client_cn.clone();
                let req_clone = req.clone();
                tokio::task::spawn_blocking(move || {
                    eng.handle_wire_request(cn.as_deref(), &req_clone)
                })
                .await
                .unwrap_or_else(|e| KeylessSignResponse {
                    ok: false,
                    error_code: Some("ING_TLS_KEYLESS_ERROR".into()),
                    error_msg: Some(format!("worker panicked: {e}")),
                    signature_b64: None,
                })
            }
            Err(_) => KeylessSignResponse {
                ok: false,
                error_code: Some("ING_TLS_KEYLESS_OVERLOADED".into()),
                error_msg: Some("keyless worker queue saturated".into()),
                signature_b64: None,
            },
        };
        tracing::info!(
            client_cn = ?client_cn,
            key_id = %req.key_id,
            scheme = %req.scheme,
            ok = resp.ok,
            error_code = ?resp.error_code,
            latency_us = t0.elapsed().as_micros() as u64,
            "ferry-keyless sign audit"
        );
        if write_framed_json(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

async fn serve_metrics(addr: String, engine: Arc<KeylessServerEngine>) {
    let Ok(listener) = TcpListener::bind(&addr).await else {
        tracing::error!(addr = %addr, "failed binding ferry-keyless metrics listener");
        return;
    };
    tracing::info!(addr = %addr, "ferry-keyless metrics listening (/healthz, /metrics)");
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (status, ctype, body) = if req.starts_with("GET /metrics") {
                ("200 OK", "text/plain; version=0.0.4", eng.render_prometheus())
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
                .unwrap_or_else(|_| "ferry_keyless=info,ferry_tls=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let raw = std::fs::read_to_string(&cli.config)
        .with_context(|| format!("failed reading config '{}'", cli.config))?;
    let cfg: KeylessFileConfig = toml::from_str(&raw)
        .with_context(|| format!("failed parsing TOML '{}'", cli.config))?;

    let mut policy = KeylessSecurityPolicy {
        require_tls13_context_prefix: cfg.security.require_tls13_context_prefix,
        ..Default::default()
    };
    if !cfg.security.allowed_schemes.is_empty() {
        let mut parsed = Vec::new();
        for s in &cfg.security.allowed_schemes {
            let scheme = str_to_scheme(s)
                .with_context(|| format!("unsupported signature scheme '{s}' in [security]"))?;
            parsed.push(scheme);
        }
        policy.allowed_schemes = parsed;
    }

    let mut engine = KeylessServerEngine::new(policy);
    for (key_id, entry) in &cfg.keys {
        let path = entry
            .key_path
            .strip_prefix("file://")
            .unwrap_or(&entry.key_path);
        engine
            .register_pem_key_file(key_id, path, entry.allowed_clients.clone())
            .map_err(|e| anyhow::anyhow!("register key '{key_id}': {e}"))?;
    }
    if engine.key_count() == 0 {
        bail!("at least one private key must be configured under [keys.<key_id>]");
    }
    let engine = Arc::new(engine);
    let tls_acceptor = build_tls_acceptor(&cfg.server)?;

    if cli.test {
        tracing::info!(
            listen = %cfg.server.listen,
            keys = engine.key_count(),
            tls = tls_acceptor.is_some(),
            "ferry-keyless configuration preflight OK"
        );
        return Ok(());
    }

    let queue_sem = Arc::new(Semaphore::new(cfg.workers.max_queue_depth.max(1)));
    if let Some(maddr) = cfg.server.metrics_addr.clone() {
        tokio::spawn(serve_metrics(maddr, Arc::clone(&engine)));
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
            tracing::info!(uds = %uds_path, keys = engine.key_count(), "ferry-keyless listening");
            loop {
                let (stream, _) = listener.accept().await?;
                let eng = Arc::clone(&engine);
                let sem = Arc::clone(&queue_sem);
                tokio::spawn(async move {
                    handle_stream(stream, Some("uds-local".into()), eng, sem).await;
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
            keys = engine.key_count(),
            "ferry-keyless listening"
        );
        loop {
            let (stream, _) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let eng = Arc::clone(&engine);
            let sem = Arc::clone(&queue_sem);
            let acc = tls_acceptor.clone();
            tokio::spawn(async move {
                if let Some(tls) = acc {
                    if let Ok(tls_stream) = tls.accept(stream).await {
                        let peer_cn = extract_peer_cert_identity(
                            tls_stream.get_ref().1.peer_certificates(),
                        )
                        .and_then(|id| id.cn);
                        handle_stream(tls_stream, peer_cn, eng, sem).await;
                    }
                } else {
                    handle_stream(stream, None, eng, sem).await;
                }
            });
        }
    }
}
