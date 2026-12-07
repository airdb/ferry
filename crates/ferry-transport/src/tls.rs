use ferry_config::{CertificateConfig, ListenerConfig};
use ferry_core::ProxyError;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
struct SniCertResolver {
    exact: BTreeMap<String, Arc<CertifiedKey>>,
    wildcards: Vec<(String, Arc<CertifiedKey>)>,
    default_cert: Option<Arc<CertifiedKey>>,
    reject_unknown_sni: bool,
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let lower = sni.to_ascii_lowercase();
            if let Some(ck) = self.exact.get(&lower) {
                return Some(Arc::clone(ck));
            }
            for (suffix, ck) in &self.wildcards {
                if lower.ends_with(suffix.as_str()) && lower.len() > suffix.len() {
                    return Some(Arc::clone(ck));
                }
            }
        }
        if self.reject_unknown_sni {
            None
        } else {
            self.default_cert.clone()
        }
    }
}

pub fn build_tls_acceptor(
    listener: &ListenerConfig,
    certs: &BTreeMap<String, CertificateConfig>,
) -> Result<TlsAcceptor, ProxyError> {
    let mut exact = BTreeMap::new();
    let mut wildcards = Vec::new();
    let mut loaded_by_name = BTreeMap::new();

    for (name, c) in certs {
        let ck = Arc::new(load_certified_key(&c.cert_path, &c.key_path)?);
        loaded_by_name.insert(name.clone(), Arc::clone(&ck));
        for d in &c.domains {
            let lower = d.to_ascii_lowercase();
            if let Some(suffix) = lower.strip_prefix('*') {
                wildcards.push((suffix.to_string(), Arc::clone(&ck)));
            } else {
                exact.insert(lower, Arc::clone(&ck));
            }
        }
    }

    let default_cert = listener
        .default_cert
        .as_ref()
        .and_then(|n| loaded_by_name.get(n))
        .cloned();

    let resolver = Arc::new(SniCertResolver {
        exact,
        wildcards,
        default_cert,
        reject_unknown_sni: listener.ssl_reject_handshake,
    });

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn load_certified_key(cert_path: &str, key_path: &str) -> Result<CertifiedKey, ProxyError> {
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
