//! Async Fake Certificate Agent (`ferry-tls::cert_agent` · RFC 21).
//!
//! Provides a dual-mode `CertIssuer` abstraction with:
//! - **`InProcessIssuer`**: zero-config embedded issuer (offloaded via `spawn_blocking`).
//! - **`RemoteFcgenIssuer`**: connects to standalone `bin/ferry-fcgen` over UDS (`unix://...`),
//!   mTLS TCP, or plain TCP with round-robin endpoint failover and bounded timeouts.
//! - **`CertAgent`**: bounded TTL cache + negative cache + `Singleflight` request coalescing.

use crate::acceptor::AutoTlsRuntime;
use crate::connector::{UpstreamTlsConnector, UpstreamTlsSpec};
use crate::fake_cert_gen::{
    read_framed_json, write_framed_json, FakeCertGenerator, FcgenSignRequest, FcgenSignResponse,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use dashmap::DashMap;
use ferry_config::EgressCertAgentConfig;
use ferry_core::ProxyError;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Notify;

#[derive(Debug, Clone)]
pub enum CertAgentError {
    Unreachable(String),
    Timeout(String),
    Denied(String),
    GenFailed(String),
}

impl CertAgentError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::Unreachable(_) => "EGR_MITM_CERT_AGENT_UNREACHABLE",
            Self::Timeout(_) => "EGR_MITM_CERT_AGENT_TIMEOUT",
            Self::Denied(_) => "EGR_MITM_CERT_DENIED",
            Self::GenFailed(_) => "EGR_MITM_CERT_GEN_FAILED",
        }
    }
}

impl std::fmt::Display for CertAgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(m) => write!(f, "fcgen unreachable: {m}"),
            Self::Timeout(m) => write!(f, "fcgen timeout: {m}"),
            Self::Denied(m) => write!(f, "fcgen denied: {m}"),
            Self::GenFailed(m) => write!(f, "fcgen failed: {m}"),
        }
    }
}

impl std::error::Error for CertAgentError {}

#[derive(Clone)]
pub struct IssuedLeafCert {
    pub certified_key: Arc<CertifiedKey>,
    pub expires_at: Instant,
}

#[async_trait]
pub trait CertIssuer: Send + Sync {
    async fn issue_leaf(&self, host: &str) -> Result<IssuedLeafCert, CertAgentError>;
}

/// Embedded in-process issuer (default standalone mode) backed by `AutoTlsRuntime` or `FakeCertGenerator`.
pub struct InProcessIssuer {
    auto_tls: Option<Arc<AutoTlsRuntime>>,
    generator: Option<Arc<FakeCertGenerator>>,
    ttl: Duration,
}

impl InProcessIssuer {
    pub fn from_auto_tls(auto_tls: Arc<AutoTlsRuntime>) -> Self {
        Self {
            auto_tls: Some(auto_tls),
            generator: None,
            ttl: Duration::from_secs(3600),
        }
    }

    pub fn from_generator(generator: Arc<FakeCertGenerator>, ttl: Duration) -> Self {
        Self {
            auto_tls: None,
            generator: Some(generator),
            ttl,
        }
    }
}

#[async_trait]
impl CertIssuer for InProcessIssuer {
    async fn issue_leaf(&self, host: &str) -> Result<IssuedLeafCert, CertAgentError> {
        let host_owned = host.to_string();
        if let Some(gen) = &self.generator {
            let gen = Arc::clone(gen);
            let ttl = self.ttl;
            let res = tokio::task::spawn_blocking(move || gen.sign_host(&host_owned, None))
                .await
                .map_err(|e| CertAgentError::GenFailed(format!("spawn_blocking join error: {e}")))?;
            return match res {
                Ok(b) => Ok(IssuedLeafCert {
                    certified_key: b.certified_key,
                    expires_at: Instant::now() + ttl,
                }),
                Err(crate::fake_cert_gen::FcgenError::Denied(m)) => Err(CertAgentError::Denied(m)),
                Err(crate::fake_cert_gen::FcgenError::Internal(m)) => {
                    Err(CertAgentError::GenFailed(m))
                }
            };
        }

        let auto_tls = self
            .auto_tls
            .as_ref()
            .ok_or_else(|| CertAgentError::GenFailed("in-process AutoTlsRuntime missing".into()))?
            .clone();
        let ttl = self.ttl;
        let ck = tokio::task::spawn_blocking(move || auto_tls.resolve_sni(Some(&host_owned)))
            .await
            .map_err(|e| CertAgentError::GenFailed(format!("spawn_blocking join error: {e}")))?;
        Ok(IssuedLeafCert {
            certified_key: ck,
            expires_at: Instant::now() + ttl,
        })
    }
}

/// Remote issuer communicating with standalone `bin/ferry-fcgen` over UDS or TCP/mTLS.
pub struct RemoteFcgenIssuer {
    endpoints: Vec<String>,
    transport: String,
    tls_connector: Option<UpstreamTlsConnector>,
    timeout: Duration,
    rr_cursor: AtomicUsize,
}

impl RemoteFcgenIssuer {
    pub fn from_config(cfg: &EgressCertAgentConfig) -> Result<Self, ProxyError> {
        if cfg.endpoints.is_empty() {
            return Err(ProxyError::Config(
                "egress.mitm.cert_agent mode='remote' requires at least one endpoint".into(),
            ));
        }
        let transport = cfg.transport.trim().to_ascii_lowercase();
        let tls_connector = if transport == "mtls" || transport == "tls" {
            let spec = UpstreamTlsSpec {
                ca_path: cfg.ca_cert_path.clone(),
                insecure_skip_verify: cfg.ca_cert_path.is_none(),
                sni_override: None,
                client_cert_path: cfg.client_cert_path.clone(),
                client_key_path: cfg.client_key_path.clone(),
            };
            Some(UpstreamTlsConnector::build(&spec)?)
        } else {
            None
        };

        Ok(Self {
            endpoints: cfg.endpoints.clone(),
            transport,
            tls_connector,
            timeout: Duration::from_millis(cfg.timeout_ms.max(50)),
            rr_cursor: AtomicUsize::new(0),
        })
    }

    async fn call_endpoint(
        &self,
        endpoint: &str,
        req: &FcgenSignRequest,
    ) -> Result<FcgenSignResponse, CertAgentError> {
        let ep = endpoint.trim();
        if let Some(uds_path) = ep.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                let mut stream = tokio::net::UnixStream::connect(uds_path)
                    .await
                    .map_err(|e| {
                        CertAgentError::Unreachable(format!("UDS connect '{uds_path}' failed: {e}"))
                    })?;
                write_framed_json(&mut stream, req).await.map_err(|e| {
                    CertAgentError::Unreachable(format!("UDS write failed: {e}"))
                })?;
                let resp: FcgenSignResponse =
                    read_framed_json(&mut stream).await.map_err(|e| {
                        CertAgentError::Unreachable(format!("UDS read failed: {e}"))
                    })?;
                return Ok(resp);
            }
            #[cfg(not(unix))]
            {
                let _ = uds_path;
                return Err(CertAgentError::Unreachable(
                    "Unix domain sockets are not supported on this platform".into(),
                ));
            }
        }

        let addr = ep
            .strip_prefix("https://")
            .or_else(|| ep.strip_prefix("tls://"))
            .or_else(|| ep.strip_prefix("tcp://"))
            .unwrap_or(ep);

        let tcp = TcpStream::connect(addr).await.map_err(|e| {
            CertAgentError::Unreachable(format!("TCP connect '{addr}' failed: {e}"))
        })?;
        let _ = tcp.set_nodelay(true);

        if let Some(tls) = &self.tls_connector {
            let host_only = addr
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(addr)
                .trim_matches(|c| c == '[' || c == ']');
            let mut tls_stream = tls
                .connect_stream(tcp, Some(host_only), addr)
                .await
                .map_err(|e| {
                    CertAgentError::Unreachable(format!("mTLS connect '{addr}' failed: {e}"))
                })?;
            write_framed_json(&mut tls_stream, req)
                .await
                .map_err(|e| CertAgentError::Unreachable(format!("mTLS write failed: {e}")))?;
            let resp: FcgenSignResponse = read_framed_json(&mut tls_stream)
                .await
                .map_err(|e| CertAgentError::Unreachable(format!("mTLS read failed: {e}")))?;
            Ok(resp)
        } else if self.transport == "uds" {
            Err(CertAgentError::Unreachable(format!(
                "endpoint '{ep}' does not start with unix:// while transport='uds'"
            )))
        } else {
            let mut tcp = tcp;
            write_framed_json(&mut tcp, req)
                .await
                .map_err(|e| CertAgentError::Unreachable(format!("TCP write failed: {e}")))?;
            let resp: FcgenSignResponse = read_framed_json(&mut tcp)
                .await
                .map_err(|e| CertAgentError::Unreachable(format!("TCP read failed: {e}")))?;
            Ok(resp)
        }
    }
}

#[async_trait]
impl CertIssuer for RemoteFcgenIssuer {
    async fn issue_leaf(&self, host: &str) -> Result<IssuedLeafCert, CertAgentError> {
        let req = FcgenSignRequest {
            host: host.to_string(),
            ttl_secs: None,
        };
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let n = self.endpoints.len();
        let mut last_err = CertAgentError::Unreachable("no fcgen endpoints configured".into());

        for offset in 0..n {
            let ep = &self.endpoints[(start + offset) % n];
            let call_res = tokio::time::timeout(self.timeout, self.call_endpoint(ep, &req)).await;
            match call_res {
                Ok(Ok(resp)) => {
                    if !resp.ok {
                        let code = resp.error_code.as_deref().unwrap_or("");
                        let msg = resp
                            .error_msg
                            .unwrap_or_else(|| "remote fcgen rejected request".into());
                        if code == "EGR_MITM_CERT_DENIED" {
                            return Err(CertAgentError::Denied(msg));
                        }
                        return Err(CertAgentError::GenFailed(msg));
                    }
                    return decode_fcgen_response(resp);
                }
                Ok(Err(e)) => {
                    last_err = e;
                }
                Err(_) => {
                    last_err = CertAgentError::Timeout(format!(
                        "fcgen endpoint '{ep}' timed out after {}ms",
                        self.timeout.as_millis()
                    ));
                }
            }
        }
        Err(last_err)
    }
}

fn decode_fcgen_response(resp: FcgenSignResponse) -> Result<IssuedLeafCert, CertAgentError> {
    if resp.cert_chain_der_b64.is_empty() {
        return Err(CertAgentError::GenFailed(
            "fcgen response missing cert_chain_der_b64".into(),
        ));
    }
    let key_b64 = resp
        .leaf_key_pkcs8_der_b64
        .ok_or_else(|| CertAgentError::GenFailed("fcgen response missing leaf key".into()))?;

    let mut chain = Vec::with_capacity(resp.cert_chain_der_b64.len());
    for b64 in &resp.cert_chain_der_b64 {
        let der = BASE64
            .decode(b64)
            .map_err(|e| CertAgentError::GenFailed(format!("invalid cert base64: {e}")))?;
        chain.push(CertificateDer::from(der));
    }
    let key_der = BASE64
        .decode(key_b64)
        .map_err(|e| CertAgentError::GenFailed(format!("invalid key base64: {e}")))?;
    let signing_key =
        any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
            .map_err(|e| CertAgentError::GenFailed(format!("invalid leaf signing key: {e}")))?;

    let now_unix = Utc::now().timestamp();
    let ttl_secs = resp
        .not_after_unix
        .map(|exp| (exp - now_unix).max(30) as u64)
        .unwrap_or(3600);
    // Soft-expiry at 80% of certificate lifetime
    let cache_ttl = Duration::from_secs((ttl_secs * 4 / 5).max(30));

    Ok(IssuedLeafCert {
        certified_key: Arc::new(CertifiedKey::new(chain, signing_key)),
        expires_at: Instant::now() + cache_ttl,
    })
}

/// High-concurrency fake certificate agent with bounded TTL cache, negative cache & `Singleflight`.
pub struct CertAgent {
    mode: String,
    issuer: Arc<dyn CertIssuer>,
    cache: DashMap<String, IssuedLeafCert>,
    negative_cache: DashMap<String, Instant>,
    inflight: DashMap<String, Arc<Notify>>,
    cache_capacity: usize,
    negative_cache_ttl: Duration,
    passthrough_on_error: bool,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    singleflight_merged: AtomicU64,
    fetch_errors: AtomicU64,
}

impl CertAgent {
    pub fn from_config(
        cfg: &EgressCertAgentConfig,
        auto_tls: Option<Arc<AutoTlsRuntime>>,
    ) -> Result<Arc<Self>, ProxyError> {
        let mode = cfg.mode.trim().to_ascii_lowercase();
        let issuer: Arc<dyn CertIssuer> = if mode == "remote" {
            Arc::new(RemoteFcgenIssuer::from_config(cfg)?)
        } else {
            let rt = auto_tls.ok_or_else(|| {
                ProxyError::Config(
                    "in_process CertAgent requires AutoTlsRuntime to be initialized".into(),
                )
            })?;
            Arc::new(InProcessIssuer::from_auto_tls(rt))
        };

        Ok(Self::with_issuer(
            if mode == "remote" {
                "remote"
            } else {
                "in_process"
            },
            issuer,
            cfg.cache_capacity.max(16),
            Duration::from_secs(cfg.negative_cache_secs.max(1)),
            cfg.on_error.trim().eq_ignore_ascii_case("passthrough"),
        ))
    }

    pub fn with_issuer(
        mode: &str,
        issuer: Arc<dyn CertIssuer>,
        cache_capacity: usize,
        negative_cache_ttl: Duration,
        passthrough_on_error: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            mode: mode.to_string(),
            issuer,
            cache: DashMap::new(),
            negative_cache: DashMap::new(),
            inflight: DashMap::new(),
            cache_capacity: cache_capacity.max(16),
            negative_cache_ttl,
            passthrough_on_error,
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            singleflight_merged: AtomicU64::new(0),
            fetch_errors: AtomicU64::new(0),
        })
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn passthrough_on_error(&self) -> bool {
        self.passthrough_on_error
    }

    /// Asynchronously fetch (or mint via `Singleflight`) a leaf certificate for `host`.
    pub async fn fetch(&self, raw_host: &str) -> Result<Arc<CertifiedKey>, CertAgentError> {
        let host = raw_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let now = Instant::now();

        if let Some(entry) = self.cache.get(&host) {
            if entry.expires_at > now {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(&entry.certified_key));
            }
        }

        if let Some(neg_until) = self.negative_cache.get(&host) {
            if *neg_until > now {
                return Err(CertAgentError::Denied(format!(
                    "host '{host}' negatively cached as denied"
                )));
            }
        }

        // Singleflight: coalesce concurrent misses for the same host.
        let mut is_leader = false;
        let notify = self
            .inflight
            .entry(host.clone())
            .or_insert_with(|| {
                is_leader = true;
                Arc::new(Notify::new())
            })
            .clone();

        if !is_leader {
            self.singleflight_merged.fetch_add(1, Ordering::Relaxed);
            notify.notified().await;
            if let Some(entry) = self.cache.get(&host) {
                if entry.expires_at > Instant::now() {
                    return Ok(Arc::clone(&entry.certified_key));
                }
            }
            if let Some(neg_until) = self.negative_cache.get(&host) {
                if *neg_until > Instant::now() {
                    return Err(CertAgentError::Denied(format!(
                        "host '{host}' denied by fcgen"
                    )));
                }
            }
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        let result = self.issuer.issue_leaf(&host).await;

        match &result {
            Ok(issued) => {
                if self.cache.len() >= self.cache_capacity {
                    // Evict an arbitrary expired or existing entry to stay bounded.
                    if let Some(first_key) = self.cache.iter().next().map(|e| e.key().clone()) {
                        self.cache.remove(&first_key);
                    }
                }
                self.cache.insert(host.clone(), issued.clone());
            }
            Err(CertAgentError::Denied(_)) => {
                self.fetch_errors.fetch_add(1, Ordering::Relaxed);
                self.negative_cache
                    .insert(host.clone(), Instant::now() + self.negative_cache_ttl);
            }
            Err(_) => {
                self.fetch_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        if is_leader {
            self.inflight.remove(&host);
            notify.notify_waiters();
        }

        result.map(|i| i.certified_key)
    }

    pub fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
            self.singleflight_merged.load(Ordering::Relaxed),
            self.fetch_errors.load(Ordering::Relaxed),
        )
    }

    pub fn render_prometheus(&self) -> String {
        let (hits, misses, merged, errs) = self.stats();
        format!(
            "# HELP ferry_mitm_cert_cache_hits_total MITM leaf certificate cache hits\n\
             # TYPE ferry_mitm_cert_cache_hits_total counter\n\
             ferry_mitm_cert_cache_hits_total {hits}\n\
             # HELP ferry_mitm_cert_cache_misses_total MITM leaf certificate cache misses\n\
             # TYPE ferry_mitm_cert_cache_misses_total counter\n\
             ferry_mitm_cert_cache_misses_total {misses}\n\
             # HELP ferry_mitm_cert_singleflight_merged_total Concurrent MITM cert requests coalesced by singleflight\n\
             # TYPE ferry_mitm_cert_singleflight_merged_total counter\n\
             ferry_mitm_cert_singleflight_merged_total {merged}\n\
             # HELP ferry_mitm_cert_fetch_errors_total MITM cert agent fetch errors\n\
             # TYPE ferry_mitm_cert_fetch_errors_total counter\n\
             ferry_mitm_cert_fetch_errors_total {errs}\n"
        )
    }
}
