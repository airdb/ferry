//! Ingress Keyless SSL Remote Private-Key Signing Engine & Client (`ferry-tls::keyless` · RFC 22).
//!
//! Enables edge `ferry` POP nodes to terminate production HTTPS using ONLY public `.crt` chains
//! (zero private key on edge), delegating handshake transcript signing over mTLS/UDS to
//! core-zone `bin/ferry-keyless`.

use crate::connector::{UpstreamTlsConnector, UpstreamTlsSpec};
use crate::fake_cert_gen::{read_framed_json, write_framed_json};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use dashmap::DashMap;
use ferry_config::IngressKeylessConfig;
use ferry_core::ProxyError;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// RFC 8446 §4.4.3 TLS 1.3 Server CertificateVerify context string (64 spaces + label + NUL).
pub const TLS13_SERVER_CERT_VERIFY_PREFIX: &[u8] =
    b"                                                                TLS 1.3, server CertificateVerify\0";

/// Wire signing request sent from edge `ferry` to core-zone `bin/ferry-keyless`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeylessSignRequest {
    pub key_id: String,
    pub scheme: String,
    pub message_b64: String,
}

/// Wire signing response returned by `bin/ferry-keyless`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeylessSignResponse {
    pub ok: bool,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_msg: Option<String>,
    #[serde(default)]
    pub signature_b64: Option<String>,
}

pub fn scheme_to_str(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => "ecdsa_nistp256_sha256",
        SignatureScheme::ECDSA_NISTP384_SHA384 => "ecdsa_nistp384_sha384",
        SignatureScheme::ED25519 => "ed25519",
        SignatureScheme::RSA_PSS_SHA256 => "rsa_pss_sha256",
        SignatureScheme::RSA_PSS_SHA384 => "rsa_pss_sha384",
        SignatureScheme::RSA_PSS_SHA512 => "rsa_pss_sha512",
        SignatureScheme::RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256",
        SignatureScheme::RSA_PKCS1_SHA384 => "rsa_pkcs1_sha384",
        SignatureScheme::RSA_PKCS1_SHA512 => "rsa_pkcs1_sha512",
        _ => "unsupported",
    }
}

pub fn str_to_scheme(s: &str) -> Option<SignatureScheme> {
    match s.trim().to_ascii_lowercase().as_str() {
        "ecdsa_nistp256_sha256" => Some(SignatureScheme::ECDSA_NISTP256_SHA256),
        "ecdsa_nistp384_sha384" => Some(SignatureScheme::ECDSA_NISTP384_SHA384),
        "ed25519" => Some(SignatureScheme::ED25519),
        "rsa_pss_sha256" => Some(SignatureScheme::RSA_PSS_SHA256),
        "rsa_pss_sha384" => Some(SignatureScheme::RSA_PSS_SHA384),
        "rsa_pss_sha512" => Some(SignatureScheme::RSA_PSS_SHA512),
        "rsa_pkcs1_sha256" => Some(SignatureScheme::RSA_PKCS1_SHA256),
        "rsa_pkcs1_sha384" => Some(SignatureScheme::RSA_PKCS1_SHA384),
        "rsa_pkcs1_sha512" => Some(SignatureScheme::RSA_PKCS1_SHA512),
        _ => None,
    }
}

const MAX_IDLE_CONNS_PER_ENDPOINT: usize = 16;

enum KeylessStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Tcp(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl std::fmt::Debug for KeylessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => write!(f, "KeylessStream::Unix"),
            Self::Tcp(_) => write!(f, "KeylessStream::Tcp"),
            Self::Tls(_) => write!(f, "KeylessStream::Tls"),
        }
    }
}

impl KeylessStream {
    async fn exchange(&mut self, req: &KeylessSignRequest) -> Result<KeylessSignResponse, String> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                write_framed_json(s, req)
                    .await
                    .map_err(|e| format!("UDS write failed: {e}"))?;
                read_framed_json(s)
                    .await
                    .map_err(|e| format!("UDS read failed: {e}"))
            }
            Self::Tcp(s) => {
                write_framed_json(s, req)
                    .await
                    .map_err(|e| format!("TCP write failed: {e}"))?;
                read_framed_json(s)
                    .await
                    .map_err(|e| format!("TCP read failed: {e}"))
            }
            Self::Tls(s) => {
                write_framed_json(s, req)
                    .await
                    .map_err(|e| format!("mTLS write failed: {e}"))?;
                read_framed_json(s)
                    .await
                    .map_err(|e| format!("mTLS read failed: {e}"))
            }
        }
    }
}

/// Edge-side remote client communicating with `bin/ferry-keyless` over pooled mTLS TCP or UDS connections.
#[derive(Debug)]
pub struct KeylessClient {
    endpoints: Vec<String>,
    tls_connector: Option<UpstreamTlsConnector>,
    timeout: Duration,
    handshake_sem: Arc<Semaphore>,
    pool: DashMap<String, Vec<KeylessStream>>,
    rr_cursor: AtomicUsize,
    pool_reused: AtomicU64,
    sign_ok: AtomicU64,
    sign_timeout: AtomicU64,
    sign_denied: AtomicU64,
    sign_overloaded: AtomicU64,
    sign_error: AtomicU64,
}

impl KeylessClient {
    pub fn from_config(cfg: &IngressKeylessConfig) -> Result<Arc<Self>, ProxyError> {
        if cfg.endpoints.is_empty() {
            return Err(ProxyError::Config(
                "ingress.keyless requires at least one endpoint".into(),
            ));
        }
        let has_tls_opts = cfg.client_cert_path.is_some()
            || cfg.client_key_path.is_some()
            || cfg.ca_cert_path.is_some()
            || cfg
                .endpoints
                .iter()
                .any(|e| e.starts_with("https://") || e.starts_with("tls://"));

        let tls_connector = if has_tls_opts {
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

        Ok(Arc::new(Self {
            endpoints: cfg.endpoints.clone(),
            tls_connector,
            timeout: Duration::from_millis(cfg.timeout_ms.max(50)),
            handshake_sem: Arc::new(Semaphore::new(cfg.max_concurrent_handshakes.max(1))),
            pool: DashMap::new(),
            rr_cursor: AtomicUsize::new(0),
            pool_reused: AtomicU64::new(0),
            sign_ok: AtomicU64::new(0),
            sign_timeout: AtomicU64::new(0),
            sign_denied: AtomicU64::new(0),
            sign_overloaded: AtomicU64::new(0),
            sign_error: AtomicU64::new(0),
        }))
    }

    pub fn pool_reused_count(&self) -> u64 {
        self.pool_reused.load(Ordering::Relaxed)
    }

    fn pop_idle(&self, endpoint: &str) -> Option<KeylessStream> {
        let mut entry = self.pool.get_mut(endpoint)?;
        entry.pop()
    }

    fn return_idle(&self, endpoint: &str, stream: KeylessStream) {
        let mut entry = self.pool.entry(endpoint.to_string()).or_default();
        if entry.len() < MAX_IDLE_CONNS_PER_ENDPOINT {
            entry.push(stream);
        }
    }

    async fn dial_endpoint(&self, endpoint: &str) -> Result<KeylessStream, String> {
        let ep = endpoint.trim();
        if let Some(uds_path) = ep.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(uds_path)
                    .await
                    .map_err(|e| format!("UDS connect '{uds_path}' failed: {e}"))?;
                return Ok(KeylessStream::Unix(stream));
            }
            #[cfg(not(unix))]
            {
                let _ = uds_path;
                return Err("Unix domain sockets not supported on this platform".into());
            }
        }

        let addr = ep
            .strip_prefix("https://")
            .or_else(|| ep.strip_prefix("tls://"))
            .or_else(|| ep.strip_prefix("tcp://"))
            .unwrap_or(ep);

        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("TCP connect '{addr}' failed: {e}"))?;
        let _ = tcp.set_nodelay(true);

        if let Some(tls) = &self.tls_connector {
            let host_only = addr
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(addr)
                .trim_matches(|c| c == '[' || c == ']');
            let tls_stream = tls
                .connect_stream(tcp, Some(host_only), addr)
                .await
                .map_err(|e| format!("mTLS connect '{addr}' failed: {e}"))?;
            Ok(KeylessStream::Tls(tls_stream))
        } else {
            Ok(KeylessStream::Tcp(tcp))
        }
    }

    async fn call_endpoint(
        &self,
        endpoint: &str,
        req: &KeylessSignRequest,
    ) -> Result<KeylessSignResponse, String> {
        // Fast path: reuse an idle persistent connection (saves 2-3 RTTs of TCP+mTLS handshake).
        if let Some(mut pooled) = self.pop_idle(endpoint) {
            if let Ok(resp) = pooled.exchange(req).await {
                self.pool_reused.fetch_add(1, Ordering::Relaxed);
                self.return_idle(endpoint, pooled);
                return Ok(resp);
            }
            // Stale connection closed by peer -> fall through and dial a fresh stream once.
        }

        let mut fresh = self.dial_endpoint(endpoint).await?;
        let resp = fresh.exchange(req).await?;
        self.return_idle(endpoint, fresh);
        Ok(resp)
    }

    pub async fn sign_remote(
        &self,
        key_id: &str,
        scheme: SignatureScheme,
        message: &[u8],
    ) -> Result<Vec<u8>, rustls::Error> {
        let req = KeylessSignRequest {
            key_id: key_id.to_string(),
            scheme: scheme_to_str(scheme).to_string(),
            message_b64: BASE64.encode(message),
        };
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let n = self.endpoints.len();
        let mut last_err = "ING_TLS_KEYLESS_UNREACHABLE: no keyless endpoints".to_string();

        for offset in 0..n {
            let ep = &self.endpoints[(start + offset) % n];
            match tokio::time::timeout(self.timeout, self.call_endpoint(ep, &req)).await {
                Ok(Ok(resp)) => {
                    if !resp.ok {
                        let code = resp
                            .error_code
                            .unwrap_or_else(|| "ING_TLS_KEYLESS_DENIED".into());
                        let msg = resp
                            .error_msg
                            .unwrap_or_else(|| "remote keyless server rejected sign".into());
                        if code == "ING_TLS_KEYLESS_DENIED" {
                            self.sign_denied.fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.sign_error.fetch_add(1, Ordering::Relaxed);
                        }
                        return Err(rustls::Error::General(format!("{code}: {msg}")));
                    }
                    let sig_b64 = resp.signature_b64.ok_or_else(|| {
                        self.sign_error.fetch_add(1, Ordering::Relaxed);
                        rustls::Error::General("keyless response missing signature".into())
                    })?;
                    let sig = BASE64.decode(sig_b64).map_err(|e| {
                        self.sign_error.fetch_add(1, Ordering::Relaxed);
                        rustls::Error::General(format!("invalid signature base64: {e}"))
                    })?;
                    self.sign_ok.fetch_add(1, Ordering::Relaxed);
                    return Ok(sig);
                }
                Ok(Err(e)) => {
                    last_err = format!("ING_TLS_KEYLESS_UNREACHABLE: {e}");
                }
                Err(_) => {
                    self.sign_timeout.fetch_add(1, Ordering::Relaxed);
                    last_err = format!(
                        "ING_TLS_KEYLESS_TIMEOUT: endpoint '{ep}' timed out after {}ms",
                        self.timeout.as_millis()
                    );
                }
            }
        }
        self.sign_error.fetch_add(1, Ordering::Relaxed);
        Err(rustls::Error::General(last_err))
    }

    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP ferry_ingress_keyless_sign_total Edge Keyless SSL remote sign requests\n\
             # TYPE ferry_ingress_keyless_sign_total counter\n\
             ferry_ingress_keyless_sign_total{{result=\"ok\"}} {}\n\
             ferry_ingress_keyless_sign_total{{result=\"timeout\"}} {}\n\
             ferry_ingress_keyless_sign_total{{result=\"denied\"}} {}\n\
             ferry_ingress_keyless_sign_total{{result=\"overloaded\"}} {}\n\
             ferry_ingress_keyless_sign_total{{result=\"error\"}} {}\n\
             # HELP ferry_ingress_keyless_pool_reused_total Keyless SSL pooled connection reuses\n\
             # TYPE ferry_ingress_keyless_pool_reused_total counter\n\
             ferry_ingress_keyless_pool_reused_total {}\n",
            self.sign_ok.load(Ordering::Relaxed),
            self.sign_timeout.load(Ordering::Relaxed),
            self.sign_denied.load(Ordering::Relaxed),
            self.sign_overloaded.load(Ordering::Relaxed),
            self.sign_error.load(Ordering::Relaxed),
            self.pool_reused.load(Ordering::Relaxed),
        )
    }
}

/// `rustls::sign::SigningKey` implementation that holds NO private key on edge
/// and delegates signing to remote `bin/ferry-keyless`.
#[derive(Debug)]
pub struct KeylessSigningKey {
    key_id: String,
    algorithm: SignatureAlgorithm,
    supported_schemes: Vec<SignatureScheme>,
    client: Arc<KeylessClient>,
}

impl KeylessSigningKey {
    pub fn new(
        key_id: String,
        leaf_cert_der: &[u8],
        client: Arc<KeylessClient>,
    ) -> Self {
        let (algorithm, supported_schemes) = detect_key_algorithm_from_cert_der(leaf_cert_der);
        Self {
            key_id,
            algorithm,
            supported_schemes,
            client,
        }
    }
}

impl SigningKey for KeylessSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        for &scheme in &self.supported_schemes {
            if offered.contains(&scheme) {
                return Some(Box::new(KeylessSigner {
                    key_id: self.key_id.clone(),
                    scheme,
                    client: Arc::clone(&self.client),
                }));
            }
        }
        None
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

#[derive(Debug)]
struct KeylessSigner {
    key_id: String,
    scheme: SignatureScheme,
    client: Arc<KeylessClient>,
}

impl Signer for KeylessSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let _permit = self.client.handshake_sem.clone().try_acquire_owned().map_err(|_| {
            self.client.sign_overloaded.fetch_add(1, Ordering::Relaxed);
            rustls::Error::General(
                "ING_TLS_KEYLESS_OVERLOADED: max_concurrent_handshakes reached".into(),
            )
        })?;

        let client = Arc::clone(&self.client);
        let key_id = self.key_id.clone();
        let scheme = self.scheme;
        let msg = message.to_vec();

        // Bridge rustls's synchronous Signer::sign into async I/O without deadlocking Tokio.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| {
                    handle.block_on(async move { client.sign_remote(&key_id, scheme, &msg).await })
                })
            }
            _ => {
                // Single-threaded runtime (e.g. `#[tokio::test]`): isolate on a dedicated OS thread
                // with its own lightweight current-thread runtime so the caller's runtime keeps polling!
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| rustls::Error::General(format!("keyless rt build: {e}")))?;
                    rt.block_on(async move { client.sign_remote(&key_id, scheme, &msg).await })
                })
                .join()
                .map_err(|_| rustls::Error::General("keyless signer thread panicked".into()))?
            }
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// Build a `CertifiedKey` backed by a public `.crt` chain + remote `KeylessSigningKey` (zero private key on edge).
pub fn load_keyless_certified_key(
    cert_path: &str,
    key_id: &str,
    client: Arc<KeylessClient>,
) -> Result<CertifiedKey, ProxyError> {
    let cert_file = File::open(cert_path)
        .map_err(|e| ProxyError::Config(format!("failed opening keyless cert '{cert_path}': {e}")))?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ProxyError::Config(format!("invalid PEM cert '{cert_path}': {e}")))?;
    let first = cert_chain
        .first()
        .ok_or_else(|| ProxyError::Config(format!("empty PEM cert chain '{cert_path}'")))?;

    let signing_key = Arc::new(KeylessSigningKey::new(
        key_id.to_string(),
        first.as_ref(),
        client,
    ));
    Ok(CertifiedKey::new(cert_chain, signing_key))
}

fn detect_key_algorithm_from_cert_der(cert_der: &[u8]) -> (SignatureAlgorithm, Vec<SignatureScheme>) {
    // OID 1.2.840.10045.2.1 (id-ecPublicKey)
    const OID_EC: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    // OID 1.3.101.112 (id-Ed25519)
    const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    // OID 1.2.840.113549.1.1.1 (rsaEncryption)
    const OID_RSA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    // OID 1.3.132.0.34 (secp384r1)
    const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

    if cert_der.windows(OID_ED25519.len()).any(|w| w == OID_ED25519) {
        return (SignatureAlgorithm::ED25519, vec![SignatureScheme::ED25519]);
    }
    if cert_der.windows(OID_EC.len()).any(|w| w == OID_EC) {
        let schemes = if cert_der.windows(OID_P384.len()).any(|w| w == OID_P384) {
            vec![
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ]
        } else {
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
            ]
        };
        return (SignatureAlgorithm::ECDSA, schemes);
    }
    if cert_der.windows(OID_RSA.len()).any(|w| w == OID_RSA) {
        return (
            SignatureAlgorithm::RSA,
            vec![
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
            ],
        );
    }
    (
        SignatureAlgorithm::ECDSA,
        vec![SignatureScheme::ECDSA_NISTP256_SHA256],
    )
}

/// Core-zone Keyless SSL security guardrails (`Anti-Oracle`).
#[derive(Debug, Clone)]
pub struct KeylessSecurityPolicy {
    pub require_tls13_context_prefix: bool,
    pub allowed_schemes: Vec<SignatureScheme>,
}

impl Default for KeylessSecurityPolicy {
    fn default() -> Self {
        Self {
            require_tls13_context_prefix: true,
            allowed_schemes: vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
            ],
        }
    }
}

pub struct RegisteredKeyEntry {
    pub signing_key: Arc<dyn SigningKey>,
    pub allowed_clients: Vec<String>,
}

/// Core-zone Keyless signing engine used by `bin/ferry-keyless` (holds private keys + enforces Anti-Oracle ACLs).
pub struct KeylessServerEngine {
    keys: HashMap<String, RegisteredKeyEntry>,
    security: KeylessSecurityPolicy,
    sign_ok: AtomicU64,
    sign_denied: AtomicU64,
    sign_errors: AtomicU64,
}

impl KeylessServerEngine {
    pub fn new(security: KeylessSecurityPolicy) -> Self {
        Self {
            keys: HashMap::new(),
            security,
            sign_ok: AtomicU64::new(0),
            sign_denied: AtomicU64::new(0),
            sign_errors: AtomicU64::new(0),
        }
    }

    pub fn register_pem_key_file(
        &mut self,
        key_id: &str,
        key_path: &str,
        allowed_clients: Vec<String>,
    ) -> Result<(), ProxyError> {
        let key_file = File::open(key_path)
            .map_err(|e| ProxyError::Config(format!("open keyless private key '{key_path}': {e}")))?;
        let mut reader = BufReader::new(key_file);
        let priv_key = rustls_pemfile::private_key(&mut reader)
            .map_err(|e| ProxyError::Config(format!("parse keyless private key '{key_path}': {e}")))?
            .ok_or_else(|| {
                ProxyError::Config(format!("no private key found in '{key_path}'"))
            })?;
        let signing_key = any_supported_type(&priv_key)
            .map_err(|e| ProxyError::Config(format!("unsupported private key '{key_path}': {e}")))?;
        self.keys.insert(
            key_id.to_string(),
            RegisteredKeyEntry {
                signing_key,
                allowed_clients,
            },
        );
        Ok(())
    }

    pub fn register_signing_key(
        &mut self,
        key_id: &str,
        signing_key: Arc<dyn SigningKey>,
        allowed_clients: Vec<String>,
    ) {
        self.keys.insert(
            key_id.to_string(),
            RegisteredKeyEntry {
                signing_key,
                allowed_clients,
            },
        );
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Validate client ACL + Anti-Oracle rules and perform the private-key signature.
    pub fn handle_wire_request(
        &self,
        client_cn: Option<&str>,
        req: &KeylessSignRequest,
    ) -> KeylessSignResponse {
        let Some(entry) = self.keys.get(&req.key_id) else {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return KeylessSignResponse {
                ok: false,
                error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                error_msg: Some(format!("unknown key_id '{}'", req.key_id)),
                signature_b64: None,
            };
        };

        if !entry.allowed_clients.is_empty() {
            let allowed = client_cn
                .map(|cn| {
                    entry
                        .allowed_clients
                        .iter()
                        .any(|pat| wildcard_match(pat, cn))
                })
                .unwrap_or(false);
            if !allowed {
                self.sign_denied.fetch_add(1, Ordering::Relaxed);
                return KeylessSignResponse {
                    ok: false,
                    error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                    error_msg: Some(format!(
                        "client '{}' is not authorized for key_id '{}'",
                        client_cn.unwrap_or("<anonymous>"),
                        req.key_id
                    )),
                    signature_b64: None,
                };
            }
        }

        let Some(scheme) = str_to_scheme(&req.scheme) else {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return KeylessSignResponse {
                ok: false,
                error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                error_msg: Some(format!("unsupported signature scheme '{}'", req.scheme)),
                signature_b64: None,
            };
        };

        if !self.security.allowed_schemes.contains(&scheme) {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return KeylessSignResponse {
                ok: false,
                error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                error_msg: Some(format!("signature scheme '{}' is forbidden by policy", req.scheme)),
                signature_b64: None,
            };
        }

        let message = match BASE64.decode(&req.message_b64) {
            Ok(m) => m,
            Err(e) => {
                self.sign_errors.fetch_add(1, Ordering::Relaxed);
                return KeylessSignResponse {
                    ok: false,
                    error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                    error_msg: Some(format!("invalid message_b64: {e}")),
                    signature_b64: None,
                };
            }
        };

        // Anti-Oracle: enforce RFC 8446 TLS 1.3 Server CertificateVerify context prefix.
        if self.security.require_tls13_context_prefix
            && !message.starts_with(TLS13_SERVER_CERT_VERIFY_PREFIX)
        {
            self.sign_denied.fetch_add(1, Ordering::Relaxed);
            return KeylessSignResponse {
                ok: false,
                error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                error_msg: Some(
                    "anti-oracle: payload missing TLS 1.3 server CertificateVerify context prefix"
                        .into(),
                ),
                signature_b64: None,
            };
        }

        let Some(signer) = entry.signing_key.choose_scheme(&[scheme]) else {
            self.sign_errors.fetch_add(1, Ordering::Relaxed);
            return KeylessSignResponse {
                ok: false,
                error_code: Some("ING_TLS_KEYLESS_DENIED".into()),
                error_msg: Some(format!(
                    "key '{}' does not support scheme '{}'",
                    req.key_id, req.scheme
                )),
                signature_b64: None,
            };
        };

        match signer.sign(&message) {
            Ok(sig) => {
                self.sign_ok.fetch_add(1, Ordering::Relaxed);
                KeylessSignResponse {
                    ok: true,
                    error_code: None,
                    error_msg: None,
                    signature_b64: Some(BASE64.encode(sig)),
                }
            }
            Err(e) => {
                self.sign_errors.fetch_add(1, Ordering::Relaxed);
                KeylessSignResponse {
                    ok: false,
                    error_code: Some("ING_TLS_KEYLESS_ERROR".into()),
                    error_msg: Some(format!("signing failed: {e}")),
                    signature_b64: None,
                }
            }
        }
    }

    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP ferry_keyless_sign_requests_total Total signing requests handled by ferry-keyless\n\
             # TYPE ferry_keyless_sign_requests_total counter\n\
             ferry_keyless_sign_requests_total{{result=\"ok\"}} {}\n\
             ferry_keyless_sign_requests_total{{result=\"denied\"}} {}\n\
             ferry_keyless_sign_requests_total{{result=\"error\"}} {}\n",
            self.sign_ok.load(Ordering::Relaxed),
            self.sign_denied.load(Ordering::Relaxed),
            self.sign_errors.load(Ordering::Relaxed),
        )
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return text.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return text.ends_with(suffix);
    }
    pattern == text
}
