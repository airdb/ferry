//! Fake Certificate Dynamic Generator & Wire Framing (`ferry-tls::fake_cert_gen` · RFC 21).
//!
//! Shared pure-Rust (`ring` ECDSA P-256) leaf certificate generator used by both:
//! - In-process `CertAgent` (`mode = "in_process"`)
//! - Standalone `bin/ferry-fcgen` daemon (`mode = "remote"`)

use crate::keygen::{is_valid_sni_hostname, LocalRootCa};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use ferry_config::DEFAULT_MITM_BYPASS_DOMAINS;
use ferry_core::ProxyError;
use ferry_router::DomainMatcher;
use rustls::sign::CertifiedKey;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum framed RPC payload size (128 KiB) to prevent memory exhaustion DoS.
pub const MAX_WIRE_FRAME_BYTES: usize = 128 * 1024;

/// Write a 4-byte big-endian length-prefixed JSON frame.
pub async fn write_framed_json<W, T>(writer: &mut W, msg: &T) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_WIRE_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "wire frame exceeds MAX_WIRE_FRAME_BYTES",
        ));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}

/// Read a 4-byte big-endian length-prefixed JSON frame.
pub async fn read_framed_json<R, T>(reader: &mut R) -> std::io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_WIRE_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid wire frame length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Wire request sent from `ferry` `RemoteFcgenIssuer` to `bin/ferry-fcgen`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FcgenSignRequest {
    pub host: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Wire response returned by `bin/ferry-fcgen`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FcgenSignResponse {
    pub ok: bool,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_msg: Option<String>,
    #[serde(default)]
    pub cert_chain_der_b64: Vec<String>,
    #[serde(default)]
    pub leaf_key_pkcs8_der_b64: Option<String>,
    #[serde(default)]
    pub not_after_unix: Option<i64>,
}

/// Policy guardrails enforced on the signing side (`ferry-fcgen` or embedded generator).
#[derive(Debug, Clone)]
pub struct FakeCertPolicy {
    pub leaf_ttl_secs: u64,
    pub not_before_skew_secs: u64,
    pub allow_wildcards: bool,
    pub protect_apple_services: bool,
    pub deny_domains: Vec<String>,
}

impl Default for FakeCertPolicy {
    fn default() -> Self {
        Self {
            leaf_ttl_secs: 3600,
            not_before_skew_secs: 300,
            allow_wildcards: false,
            protect_apple_services: true,
            deny_domains: Vec::new(),
        }
    }
}

/// Issued leaf certificate bundle returned by `FakeCertGenerator`.
pub struct FcgenIssuedBundle {
    pub cert_chain_der: Vec<Vec<u8>>,
    pub leaf_key_pkcs8_der: Vec<u8>,
    pub certified_key: Arc<CertifiedKey>,
    pub not_after_unix: i64,
}

#[derive(Debug, Clone)]
pub enum FcgenError {
    Denied(String),
    Internal(String),
}

impl FcgenError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::Denied(_) => "EGR_MITM_CERT_DENIED",
            Self::Internal(_) => "EGR_MITM_CERT_GEN_FAILED",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Denied(m) | Self::Internal(m) => m,
        }
    }
}

/// Pure-Rust ECDSA P-256 fake leaf certificate generator with built-in signing guardrails.
pub struct FakeCertGenerator {
    ca: Arc<LocalRootCa>,
    policy: FakeCertPolicy,
    deny_matcher: DomainMatcher<()>,
    sign_ok: AtomicU64,
    sign_denied: AtomicU64,
    sign_errors: AtomicU64,
}

impl FakeCertGenerator {
    pub fn new(ca: Arc<LocalRootCa>, policy: FakeCertPolicy) -> Self {
        let mut deny_matcher = DomainMatcher::new();
        if policy.protect_apple_services {
            for d in DEFAULT_MITM_BYPASS_DOMAINS {
                deny_matcher.insert(d, ());
            }
        }
        for d in &policy.deny_domains {
            let norm = d.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                deny_matcher.insert(&norm, ());
            }
        }
        Self {
            ca,
            policy,
            deny_matcher,
            sign_ok: AtomicU64::new(0),
            sign_denied: AtomicU64::new(0),
            sign_errors: AtomicU64::new(0),
        }
    }

    pub fn from_pem_files(
        cert_path: &Path,
        key_path: &Path,
        policy: FakeCertPolicy,
    ) -> Result<Self, ProxyError> {
        let ca = Arc::new(LocalRootCa::load_from_pem_files(
            "ferry-fcgen",
            cert_path,
            key_path,
        )?);
        Ok(Self::new(ca, policy))
    }

    pub fn ca(&self) -> &Arc<LocalRootCa> {
        &self.ca
    }

    /// Validate host against guardrails and mint a short-lived leaf certificate.
    pub fn sign_host(
        &self,
        raw_host: &str,
        ttl_override: Option<u64>,
    ) -> Result<FcgenIssuedBundle, FcgenError> {
        let host = raw_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return Err(FcgenError::Denied("empty hostname".into()));
        }
        if host.contains('*') && !self.policy.allow_wildcards {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return Err(FcgenError::Denied(format!(
                "wildcard certificate minting is denied for '{host}'"
            )));
        }
        let is_ip = host.parse::<IpAddr>().is_ok();
        if !is_ip && !is_valid_sni_hostname(&host) {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return Err(FcgenError::Denied(format!(
                "invalid SNI hostname '{host}'"
            )));
        }
        if !is_ip && self.deny_matcher.lookup(&host).is_some() {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return Err(FcgenError::Denied(format!(
                "host '{host}' is in fcgen deny_domains"
            )));
        }

        let ttl_secs = ttl_override
            .unwrap_or(self.policy.leaf_ttl_secs)
            .clamp(60, self.policy.leaf_ttl_secs.max(60));

        match self.ca.issue_leaf_with_ttl(
            &[host.clone()],
            ttl_secs,
            self.policy.not_before_skew_secs,
        ) {
            Ok(bundle) => {
                self.sign_ok.fetch_add(1, Ordering::Relaxed);
                let not_after_unix = Utc::now().timestamp() + ttl_secs as i64;
                Ok(FcgenIssuedBundle {
                    cert_chain_der: vec![bundle.cert_der, self.ca.cert_der().to_vec()],
                    leaf_key_pkcs8_der: bundle.key_pkcs8_der,
                    certified_key: Arc::new(bundle.certified_key),
                    not_after_unix,
                })
            }
            Err(e) => {
                self.sign_errors.fetch_add(1, Ordering::Relaxed);
                Err(FcgenError::Internal(format!("leaf cert mint failed: {e}")))
            }
        }
    }

    /// Handle a decoded wire request and produce a wire response.
    pub fn handle_wire_request(&self, req: &FcgenSignRequest) -> FcgenSignResponse {
        match self.sign_host(&req.host, req.ttl_secs) {
            Ok(bundle) => FcgenSignResponse {
                ok: true,
                error_code: None,
                error_msg: None,
                cert_chain_der_b64: bundle
                    .cert_chain_der
                    .iter()
                    .map(|c| BASE64.encode(c))
                    .collect(),
                leaf_key_pkcs8_der_b64: Some(BASE64.encode(&bundle.leaf_key_pkcs8_der)),
                not_after_unix: Some(bundle.not_after_unix),
            },
            Err(e) => FcgenSignResponse {
                ok: false,
                error_code: Some(e.reason_code().to_string()),
                error_msg: Some(e.message().to_string()),
                cert_chain_der_b64: Vec::new(),
                leaf_key_pkcs8_der_b64: None,
                not_after_unix: None,
            },
        }
    }

    pub fn render_prometheus(&self, queue_depth: usize) -> String {
        format!(
            "# HELP ferry_fcgen_sign_requests_total Total fake certificate sign requests handled by ferry-fcgen\n\
             # TYPE ferry_fcgen_sign_requests_total counter\n\
             ferry_fcgen_sign_requests_total{{result=\"ok\"}} {}\n\
             ferry_fcgen_sign_requests_total{{result=\"denied\"}} {}\n\
             ferry_fcgen_sign_requests_total{{result=\"error\"}} {}\n\
             # HELP ferry_fcgen_worker_queue_depth Current in-flight worker queue depth in ferry-fcgen\n\
             # TYPE ferry_fcgen_worker_queue_depth gauge\n\
             ferry_fcgen_worker_queue_depth {}\n",
            self.sign_ok.load(Ordering::Relaxed),
            self.sign_denied.load(Ordering::Relaxed),
            self.sign_errors.load(Ordering::Relaxed),
            queue_depth,
        )
    }
}
