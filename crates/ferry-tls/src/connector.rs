//! Outbound HTTPS / WSS & mTLS Upstream Connector (`ferry-tls::connector`).
//!
//! Unlocks `scheme = "https"` on `UpstreamPool` (`ferry-upstream` / `ferry-ingress`) with:
//! - Custom CA PEM bundle (`tls_ca_path`) or automatic OS trust-store discovery
//!   (`/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`, `/etc/pki/tls/certs/ca-bundle.crt`)
//! - Optional `tls_insecure_skip_verify = true` for self-signed development backends
//! - Smart SNI derivation (`tls_sni` -> `host_override` -> target hostname)
//! - Optional outbound mutual TLS (`tls_client_cert_path` + `tls_client_key_path`)

use crate::acceptor::load_root_store_from_pem;
use ferry_core::ProxyError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Alpine / airdb/rustbox
    "/etc/ssl/cert.pem",                  // macOS / FreeBSD / OpenBSD
    "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / Rocky / CentOS / Fedora
    "/etc/ssl/ca-bundle.pem",             // openSUSE
];

#[derive(Debug, Clone, Default)]
pub struct UpstreamTlsSpec {
    pub sni_override: Option<String>,
    pub ca_path: Option<String>,
    pub insecure_skip_verify: bool,
    pub client_cert_path: Option<String>,
    pub client_key_path: Option<String>,
}

#[derive(Clone)]
pub struct UpstreamTlsConnector {
    connector: TlsConnector,
    sni_override: Option<String>,
}

impl std::fmt::Debug for UpstreamTlsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTlsConnector")
            .field("sni_override", &self.sni_override)
            .finish()
    }
}

impl UpstreamTlsConnector {
    pub fn build(spec: &UpstreamTlsSpec) -> Result<Self, ProxyError> {
        let client_auth = match (&spec.client_cert_path, &spec.client_key_path) {
            (Some(cpath), Some(kpath)) => Some(load_client_cert_and_key(cpath, kpath)?),
            (None, None) => None,
            _ => {
                return Err(ProxyError::Config(
                    "outbound mTLS requires both tls_client_cert_path and tls_client_key_path"
                        .into(),
                ))
            }
        };

        let mut cfg = if spec.insecure_skip_verify {
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let verifier = Arc::new(InsecureSkipVerifier(Arc::new(provider)));
            let builder = ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier);
            match client_auth {
                Some((chain, key)) => builder.with_client_auth_cert(chain, key).map_err(|e| {
                    ProxyError::Config(format!("invalid outbound mTLS client cert/key: {e}"))
                })?,
                None => builder.with_no_client_auth(),
            }
        } else {
            let roots = match spec.ca_path.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(custom_ca) => load_root_store_from_pem(custom_ca)?,
                None => load_system_root_store()?,
            };
            let builder = ClientConfig::builder().with_root_certificates(roots);
            match client_auth {
                Some((chain, key)) => builder.with_client_auth_cert(chain, key).map_err(|e| {
                    ProxyError::Config(format!("invalid outbound mTLS client cert/key: {e}"))
                })?,
                None => builder.with_no_client_auth(),
            }
        };

        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Self {
            connector: TlsConnector::from(Arc::new(cfg)),
            sni_override: spec
                .sni_override
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        })
    }

    /// Derive the effective TLS `ServerName` (`tls_sni` -> `host_override` -> `addr` host part).
    pub fn effective_sni<'a>(
        &'a self,
        host_override: Option<&'a str>,
        target_addr: &'a str,
    ) -> String {
        let raw = self
            .sni_override
            .as_deref()
            .or(host_override.filter(|s| !s.trim().is_empty()))
            .unwrap_or(target_addr);
        strip_port_from_authority(raw)
    }

    pub async fn connect_stream<S>(
        &self,
        stream: S,
        host_override: Option<&str>,
        target_addr: &str,
    ) -> Result<TlsStream<S>, ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let sni_str = self.effective_sni(host_override, target_addr);
        let server_name = ServerName::try_from(sni_str.clone()).map_err(|e| {
            ProxyError::UpstreamConnect {
                target: target_addr.to_string(),
                detail: format!("invalid TLS SNI '{sni_str}': {e}"),
            }
        })?;
        self.connector
            .connect(server_name, stream)
            .await
            .map_err(|e| ProxyError::UpstreamConnect {
                target: target_addr.to_string(),
                detail: format!("upstream TLS handshake failed (sni={sni_str}): {e}"),
            })
    }
}

fn strip_port_from_authority(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return v6.to_string();
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, _)) = trimmed.rsplit_once(':') {
            return host.to_string();
        }
    }
    trimmed.to_string()
}

fn load_system_root_store() -> Result<RootCertStore, ProxyError> {
    let mut roots = RootCertStore::empty();
    for path in SYSTEM_CA_BUNDLE_PATHS {
        if Path::new(path).exists() {
            if let Ok(f) = File::open(path) {
                let mut reader = BufReader::new(f);
                let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
                    .filter_map(|r| r.ok())
                    .collect();
                let (added, _) = roots.add_parsable_certificates(certs);
                if added > 0 {
                    return Ok(roots);
                }
            }
        }
    }
    Err(ProxyError::Config(
        "no system CA bundle found (checked /etc/ssl/certs/ca-certificates.crt, /etc/ssl/cert.pem); set tls_ca_path explicitly or tls_insecure_skip_verify = true".into(),
    ))
}

fn load_client_cert_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ProxyError> {
    let cf = File::open(cert_path)
        .map_err(|e| ProxyError::Config(format!("failed opening client cert '{cert_path}': {e}")))?;
    let mut creader = BufReader::new(cf);
    let chain = rustls_pemfile::certs(&mut creader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ProxyError::Config(format!("invalid client cert PEM '{cert_path}': {e}")))?;

    let kf = File::open(key_path)
        .map_err(|e| ProxyError::Config(format!("failed opening client key '{key_path}': {e}")))?;
    let mut kreader = BufReader::new(kf);
    let key = rustls_pemfile::private_key(&mut kreader)
        .map_err(|e| ProxyError::Config(format!("invalid client key PEM '{key_path}': {e}")))?
        .ok_or_else(|| ProxyError::Config(format!("no private key in '{key_path}'")))?;
    Ok((chain, key))
}

#[derive(Debug)]
struct InsecureSkipVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::LocalRootCa;
    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn test_upstream_tls_connector_custom_ca_and_insecure_skip_verify() {
        let dir = format!("/tmp/ferry-upstream-tls-test-{}", std::process::id());
        let _ = std::fs::create_dir_all(&dir);

        let ca = LocalRootCa::generate("upstream-ca").unwrap();
        let leaf = ca.issue_leaf(&["backend.internal".into()]).unwrap();
        let ca_path = format!("{dir}/backend-ca.crt");
        std::fs::write(&ca_path, ca.cert_pem()).unwrap();

        #[derive(Debug)]
        struct FixedCert(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for FixedCert {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }
        let srv_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(Arc::new(leaf.certified_key))));
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        // 1. Strict custom CA verification + SNI derivation from `host_override`
        let strict_conn = UpstreamTlsConnector::build(&UpstreamTlsSpec {
            sni_override: None,
            ca_path: Some(ca_path),
            insecure_skip_verify: false,
            client_cert_path: None,
            client_key_path: None,
        })
        .unwrap();

        let (c_io, s_io) = tokio::io::duplex(16384);
        let acc1 = acceptor.clone();
        let srv1 = tokio::spawn(async move {
            let mut s = acc1.accept(s_io).await.unwrap();
            assert_eq!(s.get_ref().1.server_name(), Some("backend.internal"));
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(b"pong").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let mut tls_c = strict_conn
            .connect_stream(c_io, Some("backend.internal"), "10.0.1.20:8443")
            .await
            .unwrap();
        tls_c.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        tls_c.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        srv1.await.unwrap();

        // 2. `insecure_skip_verify = true` connects cleanly even to untrusted self-signed backend
        let skip_conn = UpstreamTlsConnector::build(&UpstreamTlsSpec {
            sni_override: Some("backend.internal".into()),
            ca_path: None,
            insecure_skip_verify: true,
            client_cert_path: None,
            client_key_path: None,
        })
        .unwrap();
        let (c_io2, s_io2) = tokio::io::duplex(16384);
        let srv2 = tokio::spawn(async move {
            let mut s = acceptor.accept(s_io2).await.unwrap();
            s.write_all(b"ok").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let mut tls_c2 = skip_conn
            .connect_stream(c_io2, None, "10.0.1.20:8443")
            .await
            .unwrap();
        let mut out2 = [0u8; 2];
        tls_c2.read_exact(&mut out2).await.unwrap();
        assert_eq!(&out2, b"ok");
        srv2.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
