//! Inbound TLS Acceptor, Auto-TLS Runtime, Certificate Inventory & Inbound mTLS (`ferry-tls::acceptor`).

use crate::inspect::{inspect_der_cert, inspect_pem_file, render_cert_prometheus, CertMetadata};
use crate::keyless::{load_keyless_certified_key, KeylessClient};
use crate::keygen::{
    generate_self_signed_leaf, is_valid_sni_hostname, normalize_san_list, LocalRootCa,
};
use dashmap::DashMap;
use ferry_config::{CertificateConfig, IngressKeylessConfig, ListenerConfig, TlsAutoConfig};
use ferry_core::ProxyError;
use ferry_router::DomainMatcher;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Hard bound on dynamically minted SNI certificates to prevent random-SNI memory exhaustion.
pub const MAX_DYNAMIC_SNI_CACHE: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct AutoTlsStatus {
    pub enabled: bool,
    pub auto_mode: String,
    pub on_demand_sni: bool,
    pub ca_subject: Option<String>,
    pub ca_fingerprint_sha256: Option<String>,
    pub ca_persisted_path: Option<String>,
    pub default_sans: Vec<String>,
    pub cached_sni_count: usize,
    pub https_listeners: Vec<String>,
}

/// Verified client certificate identity extracted after an inbound mTLS handshake.
#[derive(Debug, Clone, Serialize)]
pub struct PeerCertIdentity {
    pub cn: Option<String>,
    pub fingerprint_sha256: String,
}

/// Unified certificate lifecycle inventory across static `[certificates.*]` and Auto-TLS.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TlsInventory {
    pub certificates: Vec<CertMetadata>,
}

impl TlsInventory {
    pub fn build(
        static_certs: &BTreeMap<String, CertificateConfig>,
        auto_tls: Option<&AutoTlsRuntime>,
    ) -> Self {
        let mut certificates = Vec::new();
        for (name, ccfg) in static_certs {
            if let Ok(meta) = inspect_pem_file(name, "static_pem", &ccfg.cert_path) {
                certificates.push(meta);
            }
        }
        if let Some(rt) = auto_tls {
            certificates.extend(rt.cert_metadata());
        }
        Self { certificates }
    }

    pub fn render_prometheus(&self) -> String {
        render_cert_prometheus(&self.certificates)
    }
}

/// Shared runtime state for Zero-Config TLS (`local_ca` or `self_signed`).
#[derive(Debug)]
pub struct AutoTlsRuntime {
    auto_mode: String,
    on_demand_sni: bool,
    root_ca: Option<Arc<LocalRootCa>>,
    default_cert: Arc<CertifiedKey>,
    default_leaf_der: Vec<u8>,
    default_san_matcher: DomainMatcher<()>,
    default_sans: Vec<String>,
    sni_cache: DashMap<String, Arc<CertifiedKey>>,
    https_listeners: Vec<String>,
}

impl AutoTlsRuntime {
    pub fn build(
        node_name: &str,
        tls_cfg: &TlsAutoConfig,
        collected_sans: &[String],
        https_listeners: Vec<String>,
    ) -> Result<Arc<Self>, ProxyError> {
        let mode = tls_cfg.auto_mode.trim().to_ascii_lowercase();
        let norm_sans = normalize_san_list(collected_sans);

        let (root_ca, default_cert, default_leaf_der, default_sans) = if mode == "self_signed" {
            let bundle = generate_self_signed_leaf(&norm_sans)?;
            (
                None,
                Arc::new(bundle.certified_key),
                bundle.cert_der,
                bundle.sans,
            )
        } else {
            let ca = Arc::new(LocalRootCa::load_or_create(
                node_name,
                tls_cfg.storage_dir.as_deref(),
            )?);
            let bundle = ca.issue_leaf(&norm_sans)?;
            (
                Some(ca),
                Arc::new(bundle.certified_key),
                bundle.cert_der,
                bundle.sans,
            )
        };

        let mut default_san_matcher = DomainMatcher::new();
        for s in &default_sans {
            default_san_matcher.insert(s, ());
        }

        Ok(Arc::new(Self {
            auto_mode: mode,
            on_demand_sni: tls_cfg.on_demand_sni,
            root_ca,
            default_cert,
            default_leaf_der,
            default_san_matcher,
            default_sans,
            sni_cache: DashMap::new(),
            https_listeners,
        }))
    }

    pub fn resolve_sni(&self, sni: Option<&str>) -> Arc<CertifiedKey> {
        if let (Some(raw_sni), Some(ca)) = (sni, &self.root_ca) {
            let norm = raw_sni.trim().to_ascii_lowercase();
            if self.default_san_matcher.lookup(&norm).is_some() {
                return Arc::clone(&self.default_cert);
            }
            if self.on_demand_sni && is_valid_sni_hostname(&norm) {
                if let Some(hit) = self.sni_cache.get(&norm) {
                    return Arc::clone(hit.value());
                }
                if self.sni_cache.len() < MAX_DYNAMIC_SNI_CACHE {
                    if let Ok(bundle) = ca.issue_leaf(std::slice::from_ref(&norm)) {
                        let ck = Arc::new(bundle.certified_key);
                        self.sni_cache.insert(norm, Arc::clone(&ck));
                        return ck;
                    }
                }
            }
        }
        Arc::clone(&self.default_cert)
    }

    /// Resolve or dynamically mint a leaf certificate for Egress Selective MITM,
    /// using `sni` when present or `fallback_host` (DNS hostname or IPv4/IPv6 literal) otherwise.
    pub fn resolve_mitm_cert(&self, sni: Option<&str>, fallback_host: &str) -> Arc<CertifiedKey> {
        let candidate = sni
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_host)
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if candidate.is_empty() {
            return Arc::clone(&self.default_cert);
        }
        if self.default_san_matcher.lookup(&candidate).is_some() {
            return Arc::clone(&self.default_cert);
        }
        if let Some(ca) = &self.root_ca {
            let valid_target = is_valid_sni_hostname(&candidate)
                || candidate.parse::<std::net::IpAddr>().is_ok();
            if valid_target {
                if let Some(hit) = self.sni_cache.get(&candidate) {
                    return Arc::clone(hit.value());
                }
                if self.sni_cache.len() < MAX_DYNAMIC_SNI_CACHE {
                    if let Ok(bundle) = ca.issue_leaf(std::slice::from_ref(&candidate)) {
                        let ck = Arc::new(bundle.certified_key);
                        self.sni_cache.insert(candidate, Arc::clone(&ck));
                        return ck;
                    }
                }
            }
        }
        Arc::clone(&self.default_cert)
    }

    pub fn ca_cert_pem(&self) -> Option<&str> {
        self.root_ca.as_ref().map(|ca| ca.cert_pem())
    }

    pub fn cert_metadata(&self) -> Vec<CertMetadata> {
        let mut list = Vec::with_capacity(2);
        if let Some(ca) = &self.root_ca {
            if let Ok(m) = inspect_der_cert("ferry_local_root_ca", "local_root_ca", ca.cert_der()) {
                list.push(m);
            }
        }
        if let Ok(m) = inspect_der_cert(
            "ferry_auto_default_leaf",
            "auto_default_leaf",
            &self.default_leaf_der,
        ) {
            list.push(m);
        }
        list
    }

    pub fn status(&self) -> AutoTlsStatus {
        AutoTlsStatus {
            enabled: true,
            auto_mode: self.auto_mode.clone(),
            on_demand_sni: self.on_demand_sni && self.root_ca.is_some(),
            ca_subject: self.root_ca.as_ref().map(|ca| ca.subject().to_string()),
            ca_fingerprint_sha256: self
                .root_ca
                .as_ref()
                .map(|ca| ca.fingerprint_sha256().to_string()),
            ca_persisted_path: self
                .root_ca
                .as_ref()
                .and_then(|ca| ca.persisted_cert_path())
                .map(|p| p.display().to_string()),
            default_sans: self.default_sans.clone(),
            cached_sni_count: self.sni_cache.len(),
            https_listeners: self.https_listeners.clone(),
        }
    }
}

#[derive(Debug)]
struct SniCertResolver {
    domains: DomainMatcher<Arc<CertifiedKey>>,
    default_cert: Option<Arc<CertifiedKey>>,
    reject_unknown_sni: bool,
    auto_tls: Option<Arc<AutoTlsRuntime>>,
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            if let Some(ck) = self.domains.lookup(sni) {
                return Some(Arc::clone(ck));
            }
        }
        if !self.reject_unknown_sni {
            if let Some(dc) = &self.default_cert {
                return Some(Arc::clone(dc));
            }
        }
        if let Some(auto) = &self.auto_tls {
            return Some(auto.resolve_sni(client_hello.server_name()));
        }
        if self.reject_unknown_sni {
            None
        } else {
            self.default_cert.clone()
        }
    }
}

/// Extract verified mTLS peer certificate CN & SHA-256 fingerprint from an established Rustls connection.
pub fn extract_peer_cert_identity(peer_certs: Option<&[CertificateDer<'_>]>) -> Option<PeerCertIdentity> {
    let first = peer_certs?.first()?;
    let meta = inspect_der_cert("mtls_peer", "mtls_client", first.as_ref()).ok()?;
    Some(PeerCertIdentity {
        cn: meta.subject_cn,
        fingerprint_sha256: meta.fingerprint_sha256,
    })
}

pub fn build_tls_acceptor(
    listener: &ListenerConfig,
    certs: &BTreeMap<String, CertificateConfig>,
) -> Result<TlsAcceptor, ProxyError> {
    build_tls_acceptor_with_auto(listener, certs, None)
}

pub fn build_tls_acceptor_with_auto(
    listener: &ListenerConfig,
    certs: &BTreeMap<String, CertificateConfig>,
    auto_tls: Option<Arc<AutoTlsRuntime>>,
) -> Result<TlsAcceptor, ProxyError> {
    build_tls_acceptor_with_keyless(listener, certs, auto_tls, None)
}

pub fn build_tls_acceptor_with_keyless(
    listener: &ListenerConfig,
    certs: &BTreeMap<String, CertificateConfig>,
    auto_tls: Option<Arc<AutoTlsRuntime>>,
    keyless_cfg: Option<&IngressKeylessConfig>,
) -> Result<TlsAcceptor, ProxyError> {
    let mut domains = DomainMatcher::new();
    let mut loaded_by_name = BTreeMap::new();
    let mut shared_keyless_client: Option<Arc<KeylessClient>> = None;

    for (name, c) in certs {
        let ck = if c.keyless {
            let client = match &shared_keyless_client {
                Some(cl) => Arc::clone(cl),
                None => {
                    let kcfg = keyless_cfg.ok_or_else(|| {
                        ProxyError::Config(format!(
                            "certificate '{name}' has keyless=true but [ingress.keyless] is not configured"
                        ))
                    })?;
                    let cl = KeylessClient::from_config(kcfg)?;
                    shared_keyless_client = Some(Arc::clone(&cl));
                    cl
                }
            };
            let key_id = c.key_id.as_deref().unwrap_or(name.as_str());
            Arc::new(load_keyless_certified_key(&c.cert_path, key_id, client)?)
        } else {
            Arc::new(load_certified_key(&c.cert_path, &c.key_path)?)
        };
        loaded_by_name.insert(name.clone(), Arc::clone(&ck));
        for d in &c.domains {
            domains.insert(d, Arc::clone(&ck));
        }
    }

    let default_cert = listener
        .default_cert
        .as_ref()
        .and_then(|n| loaded_by_name.get(n))
        .cloned();

    let resolver = Arc::new(SniCertResolver {
        domains,
        default_cert,
        reject_unknown_sni: listener.ssl_reject_handshake,
        auto_tls,
    });

    let tls13_only = matches!(
        listener
            .tls_min_version
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1.3") | Some("tls1.3")
    );
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let builder_with_vers = ServerConfig::builder_with_protocol_versions(versions);

    let client_auth_mode = listener
        .client_auth
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "none".into());

    let mut cfg = if matches!(client_auth_mode.as_str(), "optional" | "require") {
        let ca_path = listener.client_ca_path.as_deref().ok_or_else(|| {
            ProxyError::Config("inbound mTLS client_auth requires client_ca_path".into())
        })?;
        let client_roots = load_root_store_from_pem(ca_path)?;
        let verifier_builder = WebPkiClientVerifier::builder(Arc::new(client_roots));
        let verifier = if client_auth_mode == "optional" {
            verifier_builder.allow_unauthenticated().build()
        } else {
            verifier_builder.build()
        }
        .map_err(|e| ProxyError::Config(format!("failed building mTLS client verifier: {e}")))?;

        builder_with_vers
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver)
    } else {
        builder_with_vers
            .with_no_client_auth()
            .with_cert_resolver(resolver)
    };

    let mut alpn = Vec::new();
    for p in &listener.protocols {
        match p.trim().to_ascii_lowercase().as_str() {
            "http2" | "h2" => {
                if !alpn.iter().any(|x| x == b"h2") {
                    alpn.push(b"h2".to_vec());
                }
            }
            "http1" | "http/1.1" => {
                if !alpn.iter().any(|x| x == b"http/1.1") {
                    alpn.push(b"http/1.1".to_vec());
                }
            }
            _ => {}
        }
    }
    if alpn.is_empty() {
        alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    } else if alpn.len() == 2 && alpn[0] == b"http/1.1" && alpn[1] == b"h2" {
        alpn.swap(0, 1);
    }
    cfg.alpn_protocols = alpn;

    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[derive(Debug)]
struct MitmCertResolver {
    auto_tls: Arc<AutoTlsRuntime>,
    fallback_host: String,
}

impl ResolvesServerCert for MitmCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.auto_tls
                .resolve_mitm_cert(client_hello.server_name(), &self.fallback_host),
        )
    }
}

/// Build a dynamic client-facing `TlsAcceptor` for Egress Selective MITM (`h2` + `http/1.1`),
/// backed by the shared `AutoTlsRuntime` (`LocalRootCa`).
pub fn build_mitm_tls_acceptor(
    auto_tls: Arc<AutoTlsRuntime>,
    fallback_host: String,
) -> TlsAcceptor {
    let resolver = Arc::new(MitmCertResolver {
        auto_tls,
        fallback_host,
    });
    let mut cfg = ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

#[derive(Debug)]
struct StaticSingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StaticSingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Build a single-connection MITM `TlsAcceptor` from a leaf certificate pre-fetched
/// asynchronously via `CertAgent::fetch(sni).await` (RFC 21: zero blocking in `resolve()`).
pub fn build_mitm_tls_acceptor_for_cert(cert: Arc<CertifiedKey>) -> TlsAcceptor {
    let mut cfg = ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(StaticSingleCertResolver(cert)));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

pub(crate) fn load_certified_key(cert_path: &str, key_path: &str) -> Result<CertifiedKey, ProxyError> {
    let cert_file = File::open(cert_path)
        .map_err(|e| ProxyError::Config(format!("failed opening cert '{cert_path}': {e}")))?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ProxyError::Config(format!("invalid PEM cert '{cert_path}': {e}")))?;

    let key_file = File::open(key_path)
        .map_err(|e| ProxyError::Config(format!("failed opening key '{key_path}': {e}")))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| ProxyError::Config(format!("invalid PEM key '{key_path}': {e}")))?
        .ok_or_else(|| ProxyError::Config(format!("no private key found in '{key_path}'")))?;

    let signing_key = any_supported_type(&key)
        .map_err(|e| ProxyError::Config(format!("unsupported TLS key '{key_path}': {e}")))?;

    Ok(CertifiedKey::new(cert_chain, signing_key))
}

pub(crate) fn load_root_store_from_pem(ca_path: &str) -> Result<RootCertStore, ProxyError> {
    let f = File::open(ca_path)
        .map_err(|e| ProxyError::Config(format!("failed opening CA PEM '{ca_path}': {e}")))?;
    let mut reader = BufReader::new(f);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ProxyError::Config(format!("invalid CA PEM '{ca_path}': {e}")))?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(ProxyError::Config(format!(
            "no valid root certificates found in '{ca_path}'"
        )));
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::ClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    fn base_listener() -> ListenerConfig {
        ListenerConfig {
            addr: "127.0.0.1:8443".into(),
            protocols: vec!["http1".into(), "http2".into()],
            tls: true,
            auto_tls: Some(true),
            ssl_reject_handshake: true,
            default_cert: None,
            tls_min_version: None,
            client_ca_path: None,
            client_auth: None,
            proxy_protocol: false,
            max_conns: None,
            merge_slashes: true,
            slash_mode: None,
        }
    }

    #[tokio::test]
    async fn test_auto_tls_on_demand_sni_openssl_interop_and_inbound_mtls() {
        let dir = format!("/tmp/ferry-tls-mtls-test-{}", std::process::id());
        let _ = std::fs::create_dir_all(&dir);

        let tls_cfg = TlsAutoConfig {
            auto_mode: "local_ca".into(),
            storage_dir: Some(dir.clone()),
            on_demand_sni: true,
            extra_sans: vec!["api.example.com".into()],
        };
        let auto_rt = AutoTlsRuntime::build(
            "ferry-test-node",
            &tls_cfg,
            &["api.example.com".into()],
            vec!["https_8443".into()],
        )
        .unwrap();

        // Write client CA (reusing LocalRootCa) to test strict inbound mTLS (`client_auth = "require"`)!
        let client_ca = LocalRootCa::generate("mtls-client-ca").unwrap();
        let client_ca_file = format!("{dir}/client-ca.crt");
        std::fs::write(&client_ca_file, client_ca.cert_pem()).unwrap();

        let mut mtls_listener = base_listener();
        mtls_listener.tls_min_version = Some("1.3".into());
        mtls_listener.client_ca_path = Some(client_ca_file);
        mtls_listener.client_auth = Some("require".into());

        let acceptor = build_tls_acceptor_with_auto(
            &mtls_listener,
            &BTreeMap::new(),
            Some(Arc::clone(&auto_rt)),
        )
        .unwrap();

        let ca_pem = auto_rt.ca_cert_pem().unwrap().to_string();
        let mut ca_reader = std::io::BufReader::new(ca_pem.as_bytes());
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca_certs[0].clone()).unwrap();

        // A. Unauthenticated client (no client cert) MUST fail handshake when `client_auth = "require"`!
        let unauth_cli = TlsConnector::from(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        ));
        let (c_io, s_io) = tokio::io::duplex(16384);
        let acc_reject = acceptor.clone();
        let srv_reject = tokio::spawn(async move { acc_reject.accept(s_io).await });
        let _ = unauth_cli
            .connect(ServerName::try_from("unseen.dev.local".to_string()).unwrap(), c_io)
            .await;
        assert!(srv_reject.await.unwrap().is_err());

        // B. Authenticated mTLS client presenting `agent-007` certificate succeeds & exposes CN!
        let client_bundle = client_ca.issue_client_cert("agent-007").unwrap();
        let auth_cli = TlsConnector::from(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![CertificateDer::from(client_bundle.cert_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_bundle.key_pkcs8_der)),
                )
                .unwrap(),
        ));
        let (c_io2, s_io2) = tokio::io::duplex(16384);
        let acc_ok = acceptor.clone();
        let srv_ok = tokio::spawn(async move {
            let mut s = acc_ok.accept(s_io2).await.unwrap();
            let id = extract_peer_cert_identity(s.get_ref().1.peer_certificates()).unwrap();
            assert_eq!(id.cn.as_deref(), Some("agent-007"));
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(b"ok").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let mut c2 = auth_cli
            .connect(ServerName::try_from("unseen.dev.local".to_string()).unwrap(), c_io2)
            .await
            .unwrap();
        c2.write_all(b"hi").await.unwrap();
        let mut out = [0u8; 2];
        c2.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok");
        srv_ok.await.unwrap();
        assert_eq!(auto_rt.status().cached_sni_count, 1);

        // C. Verify OpenSSL interoperability if `/usr/bin/openssl` exists
        if std::path::Path::new("/usr/bin/openssl").exists() {
            let leaf = client_ca
                .issue_leaf(&["api.example.com".into(), "127.0.0.1".into()])
                .unwrap();
            let ca_p = format!("{dir}/ossl-ca.crt");
            let leaf_p = format!("{dir}/ossl-leaf.crt");
            std::fs::write(&ca_p, client_ca.cert_pem()).unwrap();
            std::fs::write(&leaf_p, &leaf.cert_pem).unwrap();
            let ossl = std::process::Command::new("/usr/bin/openssl")
                .args(["verify", "-CAfile", &ca_p, &leaf_p])
                .output()
                .unwrap();
            assert!(ossl.status.success());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
