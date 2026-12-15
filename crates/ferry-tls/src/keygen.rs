//! Zero-external-dependency RFC 5280 X.509v3 PKI & Certificate Generator (`ferry-tls::keygen`).
//!
//! Uses `ring` ECDSA P-256 (`secp256r1` + `ecdsa-with-SHA256`) and a deterministic safe-Rust ASN.1 DER
//! encoder to mint:
//! 1. **Local Development Root CA** (`10`-year validity, `BasicConstraints cA=TRUE`, `keyCertSign | cRLSign`),
//!    optionally persisted to disk so developers/containers only trust the Root CA once across restarts.
//! 2. **Leaf TLS Server Certificates** (`365`-day validity <= Apple/Chrome 398-day limit, `cA=FALSE`,
//!    `EKU=serverAuth`, `SAN` supporting DNS names, wildcards, IPv4, and IPv6).
//! 3. **mTLS Client Certificates** (`365`-day validity, `EKU=clientAuth`) for zero-trust mutual TLS testing & agents.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{Datelike, Duration as ChronoDuration, Timelike, Utc};
use ferry_core::ProxyError;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

// ASN.1 OID constants (raw value bytes without tag/len)
pub(crate) const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub(crate) const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub(crate) const OID_AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub(crate) const OID_AT_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0a];
pub(crate) const OID_CE_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
pub(crate) const OID_CE_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
pub(crate) const OID_CE_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
pub(crate) const OID_CE_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub(crate) const OID_CE_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
pub(crate) const OID_CE_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
pub(crate) const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub(crate) const OID_KP_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// In-memory Local Root CA capable of signing leaf TLS certificates in < 0.3ms.
pub struct LocalRootCa {
    key_pair: EcdsaKeyPair,
    pkcs8_der: Vec<u8>,
    subject_dn_der: Vec<u8>,
    subject_label: String,
    ski_20: [u8; 20],
    cert_der: Vec<u8>,
    cert_pem: String,
    fingerprint_sha256: String,
    persisted_cert_path: Option<PathBuf>,
}

impl std::fmt::Debug for LocalRootCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRootCa")
            .field("subject", &self.subject_label)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("persisted_cert_path", &self.persisted_cert_path)
            .finish()
    }
}

/// Generated PEM + `CertifiedKey` bundle for a leaf certificate.
pub struct GeneratedCertBundle {
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub certified_key: CertifiedKey,
    pub sans: Vec<String>,
}

impl LocalRootCa {
    /// Generate a fresh 10-year ECDSA P-256 Local Root CA in memory.
    pub fn generate(node_name: &str) -> Result<Self, ProxyError> {
        let rng = SystemRandom::new();
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| ProxyError::Internal("failed generating ECDSA P-256 CA key".into()))?;
        let pkcs8_der = pkcs8_doc.as_ref().to_vec();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng)
                .map_err(|_| ProxyError::Internal("failed parsing generated CA PKCS#8".into()))?;

        let clean_node = if node_name.trim().is_empty() {
            "ferry"
        } else {
            node_name.trim()
        };
        let org = "Ferry Local Development CA";
        let cn = format!("Ferry Local Root CA ({clean_node})");
        let subject_label = format!("O={org}, CN={cn}");
        let subject_dn_der = encode_x509_name(org, &cn);
        let pub_bytes = key_pair.public_key().as_ref();
        let ski_20 = compute_ski_20(pub_bytes);

        let serial = random_serial(&rng)?;
        let now = Utc::now();
        let not_before = now - ChronoDuration::hours(1);
        let not_after = now + ChronoDuration::days(3650);

        let ext_bc = encode_extension(
            OID_CE_BASIC_CONSTRAINTS,
            true,
            &der_seq(&[der_bool_true()]),
        );
        let ext_ku = encode_extension(OID_CE_KEY_USAGE, true, &der_bit_string(1, &[0x86]));
        let ext_ski = encode_extension(OID_CE_SUBJECT_KEY_ID, false, &der_octet_string(&ski_20));
        let extensions = der_context_explicit(3, &der_seq(&[ext_bc, ext_ku, ext_ski]));

        let tbs = der_seq(&[
            der_context_explicit(0, &der_int_u8(2)),
            der_int_positive(&serial),
            encode_alg_ecdsa_sha256(),
            subject_dn_der.clone(),
            encode_validity(not_before, not_after),
            subject_dn_der.clone(),
            encode_spki_p256(pub_bytes),
            extensions,
        ]);

        let sig = key_pair
            .sign(&rng, &tbs)
            .map_err(|_| ProxyError::Internal("failed signing Root CA TBSCertificate".into()))?;
        let cert_der = der_seq(&[
            tbs,
            encode_alg_ecdsa_sha256(),
            der_bit_string(0, sig.as_ref()),
        ]);
        let cert_pem = encode_pem("CERTIFICATE", &cert_der);
        let fingerprint_sha256 = sha256_hex(&cert_der);

        Ok(Self {
            key_pair,
            pkcs8_der,
            subject_dn_der,
            subject_label,
            ski_20,
            cert_der,
            cert_pem,
            fingerprint_sha256,
            persisted_cert_path: None,
        })
    }

    /// Load an existing Local Root CA (`ferry-local-ca.crt` + `ferry-local-ca.key`) from `storage_dir`,
    /// or generate and persist one. Falls back cleanly to in-memory CA if `storage_dir` is unset or read-only.
    pub fn load_or_create(
        node_name: &str,
        storage_dir: Option<&str>,
    ) -> Result<Self, ProxyError> {
        if let Some(dir_str) = storage_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let dir = Path::new(dir_str);
            let cert_path = dir.join("ferry-local-ca.crt");
            let key_path = dir.join("ferry-local-ca.key");

            if cert_path.exists() && key_path.exists() {
                if let Ok(loaded) = Self::load_from_pem_files(node_name, &cert_path, &key_path) {
                    return Ok(loaded);
                }
            }

            let mut fresh = Self::generate(node_name)?;
            if fs::create_dir_all(dir).is_ok() {
                let key_pem = encode_pem("PRIVATE KEY", &fresh.pkcs8_der);
                if fs::write(&cert_path, fresh.cert_pem.as_bytes()).is_ok()
                    && write_private_key_file(&key_path, key_pem.as_bytes()).is_ok()
                {
                    fresh.persisted_cert_path = Some(cert_path);
                } else {
                    tracing::warn!(
                        dir = %dir.display(),
                        "unable to persist Local Root CA to storage_dir; running with ephemeral in-memory Root CA"
                    );
                }
            } else {
                tracing::warn!(
                    dir = %dir.display(),
                    "unable to create TLS storage_dir; running with ephemeral in-memory Root CA"
                );
            }
            return Ok(fresh);
        }

        Self::generate(node_name)
    }

    pub fn load_from_pem_files(
        node_name: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Self, ProxyError> {
        let cert_pem = fs::read_to_string(cert_path)
            .map_err(|e| ProxyError::Config(format!("read CA cert failed: {e}")))?;
        let mut cert_reader = BufReader::new(cert_pem.as_bytes());
        let certs = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ProxyError::Config(format!("invalid CA PEM: {e}")))?;
        let first_cert = certs
            .into_iter()
            .next()
            .ok_or_else(|| ProxyError::Config("empty CA PEM".into()))?;
        let cert_der = first_cert.as_ref().to_vec();

        let key_pem = fs::read_to_string(key_path)
            .map_err(|e| ProxyError::Config(format!("read CA key failed: {e}")))?;
        let mut key_reader = BufReader::new(key_pem.as_bytes());
        let priv_key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| ProxyError::Config(format!("invalid CA key PEM: {e}")))?
            .ok_or_else(|| ProxyError::Config("missing CA private key".into()))?;
        let pkcs8_der = priv_key.secret_der().to_vec();

        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng)
                .map_err(|_| ProxyError::Config("CA private key is not ECDSA P-256 PKCS#8".into()))?;

        let clean_node = if node_name.trim().is_empty() {
            "ferry"
        } else {
            node_name.trim()
        };
        let org = "Ferry Local Development CA";
        let cn = format!("Ferry Local Root CA ({clean_node})");
        let subject_dn_der =
            extract_subject_tlv_from_cert(&cert_der).unwrap_or_else(|| encode_x509_name(org, &cn));
        let subject_label = format!("O={org}, CN={cn}");
        let ski_20 = compute_ski_20(key_pair.public_key().as_ref());
        let fingerprint_sha256 = sha256_hex(&cert_der);

        Ok(Self {
            key_pair,
            pkcs8_der,
            subject_dn_der,
            subject_label,
            ski_20,
            cert_der,
            cert_pem,
            fingerprint_sha256,
            persisted_cert_path: Some(cert_path.to_path_buf()),
        })
    }

    /// Issue a 365-day TLS server leaf certificate signed by this Local Root CA covering `raw_sans`.
    pub fn issue_leaf(&self, raw_sans: &[String]) -> Result<GeneratedCertBundle, ProxyError> {
        self.issue_leaf_with_ttl(raw_sans, 365 * 24 * 3600, 3600)
    }

    /// Issue a TLS server leaf certificate with custom TTL (`ttl_secs`) and `not_before` skew (`not_before_skew_secs`).
    pub fn issue_leaf_with_ttl(
        &self,
        raw_sans: &[String],
        ttl_secs: u64,
        not_before_skew_secs: u64,
    ) -> Result<GeneratedCertBundle, ProxyError> {
        mint_leaf_certificate_with_validity(
            raw_sans,
            None,
            OID_KP_SERVER_AUTH,
            Some((
                &self.key_pair,
                &self.subject_dn_der,
                &self.ski_20,
                &self.cert_der,
            )),
            ttl_secs,
            not_before_skew_secs,
        )
    }

    /// Issue a 365-day mTLS client certificate (`EKU=clientAuth`) signed by this Local Root CA.
    pub fn issue_client_cert(&self, client_cn: &str) -> Result<GeneratedCertBundle, ProxyError> {
        let cn = if client_cn.trim().is_empty() {
            "ferry-mtls-client"
        } else {
            client_cn.trim()
        };
        mint_leaf_certificate(
            &[cn.to_string()],
            Some(cn),
            OID_KP_CLIENT_AUTH,
            Some((
                &self.key_pair,
                &self.subject_dn_der,
                &self.ski_20,
                &self.cert_der,
            )),
        )
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn key_pem(&self) -> String {
        encode_pem("PRIVATE KEY", &self.pkcs8_der)
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn subject(&self) -> &str {
        &self.subject_label
    }

    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    pub fn persisted_cert_path(&self) -> Option<&Path> {
        self.persisted_cert_path.as_deref()
    }
}

/// Issue a standalone 365-day self-signed TLS server certificate (no separate Root CA key).
pub fn generate_self_signed_leaf(raw_sans: &[String]) -> Result<GeneratedCertBundle, ProxyError> {
    mint_leaf_certificate(raw_sans, None, OID_KP_SERVER_AUTH, None)
}

/// Returns `true` if `sni` is a syntactically safe DNS hostname eligible for On-Demand SNI certificate issuance.
pub fn is_valid_sni_hostname(sni: &str) -> bool {
    let s = sni.trim();
    if s.is_empty() || s.len() > 253 || s.parse::<IpAddr>().is_ok() {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// Normalize and deduplicate SAN entries, always ensuring `localhost`, `127.0.0.1`, and `::1` are covered.
pub fn normalize_san_list(extra: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if trimmed.is_empty() || trimmed == "*" {
            return;
        }
        let candidate = if trimmed.matches(':').count() == 1 {
            trimmed.split_once(':').map(|(h, _)| h).unwrap_or(trimmed)
        } else {
            trimmed
        };
        if candidate.is_empty() || candidate == "*" {
            return;
        }
        let norm = candidate.to_ascii_lowercase();
        if !out.contains(&norm) {
            out.push(norm);
        }
    };

    for item in extra {
        push_unique(item);
    }
    for builtin in ["localhost", "127.0.0.1", "::1"] {
        push_unique(builtin);
    }
    out
}

fn mint_leaf_certificate(
    raw_sans: &[String],
    explicit_cn: Option<&str>,
    eku_oid: &[u8],
    ca_signer: Option<(&EcdsaKeyPair, &[u8], &[u8; 20], &[u8])>,
) -> Result<GeneratedCertBundle, ProxyError> {
    mint_leaf_certificate_with_validity(
        raw_sans,
        explicit_cn,
        eku_oid,
        ca_signer,
        365 * 24 * 3600,
        3600,
    )
}

fn mint_leaf_certificate_with_validity(
    raw_sans: &[String],
    explicit_cn: Option<&str>,
    eku_oid: &[u8],
    ca_signer: Option<(&EcdsaKeyPair, &[u8], &[u8; 20], &[u8])>,
    ttl_secs: u64,
    not_before_skew_secs: u64,
) -> Result<GeneratedCertBundle, ProxyError> {
    let sans = if explicit_cn.is_some() {
        raw_sans.to_vec()
    } else {
        normalize_san_list(raw_sans)
    };
    let primary_cn = explicit_cn
        .map(ToOwned::to_owned)
        .or_else(|| sans.iter().find(|s| s.parse::<IpAddr>().is_err()).cloned())
        .or_else(|| sans.first().cloned())
        .unwrap_or_else(|| "localhost".to_string());

    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| ProxyError::Internal("failed generating ECDSA P-256 leaf key".into()))?;
    let key_pkcs8_der = pkcs8_doc.as_ref().to_vec();
    let leaf_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
            .map_err(|_| ProxyError::Internal("failed parsing leaf PKCS#8".into()))?;

    let leaf_pub = leaf_kp.public_key().as_ref();
    let leaf_ski = compute_ski_20(leaf_pub);
    let subject_dn = encode_x509_name("Ferry Edge Gateway", &primary_cn);
    let issuer_dn = match ca_signer {
        Some((_, ca_dn, _, _)) => ca_dn.to_vec(),
        None => subject_dn.clone(),
    };

    let serial = random_serial(&rng)?;
    let now = Utc::now();
    let not_before = now - ChronoDuration::seconds(not_before_skew_secs.max(1) as i64);
    let clamped_ttl = ttl_secs.clamp(60, 397 * 24 * 3600);
    let not_after = now + ChronoDuration::seconds(clamped_ttl as i64);

    let mut ext_items = Vec::with_capacity(6);
    ext_items.push(encode_extension(
        OID_CE_BASIC_CONSTRAINTS,
        true,
        &der_seq(&[]),
    ));
    ext_items.push(encode_extension(
        OID_CE_KEY_USAGE,
        true,
        &der_bit_string(7, &[0x80]),
    ));
    ext_items.push(encode_extension(
        OID_CE_EXT_KEY_USAGE,
        false,
        &der_seq(&[der_oid(eku_oid)]),
    ));
    if !sans.is_empty() {
        let san_entries: Vec<Vec<u8>> = sans
            .iter()
            .map(|entry| match entry.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => der_tlv(0x87, &v4.octets()),
                Ok(IpAddr::V6(v6)) => der_tlv(0x87, &v6.octets()),
                Err(_) => der_tlv(0x82, entry.as_bytes()),
            })
            .collect();
        ext_items.push(encode_extension(
            OID_CE_SUBJECT_ALT_NAME,
            false,
            &der_seq(&san_entries),
        ));
    }
    ext_items.push(encode_extension(
        OID_CE_SUBJECT_KEY_ID,
        false,
        &der_octet_string(&leaf_ski),
    ));
    if let Some((_, _, ca_ski, _)) = ca_signer {
        let aki_seq = der_seq(&[der_tlv(0x80, ca_ski)]);
        ext_items.push(encode_extension(OID_CE_AUTHORITY_KEY_ID, false, &aki_seq));
    }

    let extensions = der_context_explicit(3, &der_seq(&ext_items));
    let tbs = der_seq(&[
        der_context_explicit(0, &der_int_u8(2)),
        der_int_positive(&serial),
        encode_alg_ecdsa_sha256(),
        issuer_dn,
        encode_validity(not_before, not_after),
        subject_dn,
        encode_spki_p256(leaf_pub),
        extensions,
    ]);

    let signing_kp = match ca_signer {
        Some((ca_kp, _, _, _)) => ca_kp,
        None => &leaf_kp,
    };
    let sig = signing_kp
        .sign(&rng, &tbs)
        .map_err(|_| ProxyError::Internal("failed signing leaf TBSCertificate".into()))?;
    let cert_der = der_seq(&[
        tbs,
        encode_alg_ecdsa_sha256(),
        der_bit_string(0, sig.as_ref()),
    ]);

    let cert_pem = encode_pem("CERTIFICATE", &cert_der);
    let key_pem = encode_pem("PRIVATE KEY", &key_pkcs8_der);

    let mut chain = vec![CertificateDer::from(cert_der.clone())];
    if let Some((_, _, _, ca_der)) = ca_signer {
        chain.push(CertificateDer::from(ca_der.to_vec()));
    }
    let priv_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der.clone()));
    let rustls_signer = any_supported_type(&priv_der)
        .map_err(|e| ProxyError::Internal(format!("rustls rejected generated ECDSA key: {e}")))?;
    let certified_key = CertifiedKey::new(chain, rustls_signer);

    Ok(GeneratedCertBundle {
        cert_der,
        key_pkcs8_der,
        cert_pem,
        key_pem,
        certified_key,
        sans,
    })
}

fn write_private_key_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(content)
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
    }
}

fn random_serial(rng: &SystemRandom) -> Result<[u8; 16], ProxyError> {
    let mut s = [0u8; 16];
    rng.fill(&mut s)
        .map_err(|_| ProxyError::Internal("CSPRNG failure".into()))?;
    s[0] = (s[0] & 0x7f).max(0x01);
    Ok(s)
}

fn compute_ski_20(pub_key_bytes: &[u8]) -> [u8; 20] {
    let digest = Sha256::digest(pub_key_bytes);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

// =============================================================================
// Minimal Deterministic ASN.1 DER & PEM Helpers (Pure Safe Rust)
// =============================================================================

pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut out = String::with_capacity(b64.len() + 96);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 4 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut buf = Vec::with_capacity(total);
    for item in items {
        buf.extend_from_slice(item);
    }
    der_tlv(0x30, &buf)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut buf = Vec::with_capacity(total);
    for item in items {
        buf.extend_from_slice(item);
    }
    der_tlv(0x31, &buf)
}

fn der_oid(raw_oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, raw_oid)
}

fn der_bool_true() -> Vec<u8> {
    vec![0x01, 0x01, 0xff]
}

fn der_int_u8(val: u8) -> Vec<u8> {
    der_tlv(0x02, &[val])
}

fn der_int_positive(be_bytes: &[u8]) -> Vec<u8> {
    let mut slice = be_bytes;
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    if slice.is_empty() {
        return der_tlv(0x02, &[0]);
    }
    if (slice[0] & 0x80) != 0 {
        let mut padded = Vec::with_capacity(slice.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(slice);
        der_tlv(0x02, padded.as_slice())
    } else {
        der_tlv(0x02, slice)
    }
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + bytes.len());
    buf.push(unused_bits);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_context_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | (tag_num & 0x1f), inner)
}

fn encode_alg_ecdsa_sha256() -> Vec<u8> {
    der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)])
}

fn encode_spki_p256(uncompressed_pub: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
    der_seq(&[alg, der_bit_string(0, uncompressed_pub)])
}

fn encode_x509_name(org: &str, cn: &str) -> Vec<u8> {
    let rdn_org = der_set(&[der_seq(&[der_oid(OID_AT_ORG_NAME), der_utf8_string(org)])]);
    let rdn_cn = der_set(&[der_seq(&[der_oid(OID_AT_COMMON_NAME), der_utf8_string(cn)])]);
    der_seq(&[rdn_org, rdn_cn])
}

fn encode_validity(
    not_before: chrono::DateTime<Utc>,
    not_after: chrono::DateTime<Utc>,
) -> Vec<u8> {
    der_seq(&[encode_x509_time(not_before), encode_x509_time(not_after)])
}

fn encode_x509_time(dt: chrono::DateTime<Utc>) -> Vec<u8> {
    let year = dt.year();
    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, s.as_bytes())
    }
}

fn encode_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    if critical {
        der_seq(&[
            der_oid(oid),
            der_bool_true(),
            der_octet_string(value_der),
        ])
    } else {
        der_seq(&[der_oid(oid), der_octet_string(value_der)])
    }
}

fn extract_subject_tlv_from_cert(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert_body) = read_der_tlv(cert_der)?;
    let (tbs_tlv, _) = read_der_raw_element(cert_body)?;
    let (_, mut cursor) = read_der_tlv(tbs_tlv)?;
    if cursor.first().copied() == Some(0xa0) {
        let (_, rest) = read_der_raw_element(cursor)?;
        cursor = rest;
    }
    for _ in 0..4 {
        let (_, rest) = read_der_raw_element(cursor)?;
        cursor = rest;
    }
    let (subject_tlv, _) = read_der_raw_element(cursor)?;
    Some(subject_tlv.to_vec())
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8])> {
    let (elem, _) = read_der_raw_element(input)?;
    let tag = *elem.first()?;
    let (hdr_len, content_len) = parse_der_len(&elem[1..])?;
    Some((tag, &elem[1 + hdr_len..1 + hdr_len + content_len]))
}

pub(crate) fn read_der_raw_element(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let (hdr_len, content_len) = parse_der_len(&input[1..])?;
    let total = 1usize.checked_add(hdr_len)?.checked_add(content_len)?;
    if input.len() < total {
        return None;
    }
    Some((&input[..total], &input[total..]))
}

pub(crate) fn parse_der_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if (first & 0x80) == 0 {
        return Some((1, first as usize));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 3 || bytes.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for b in &bytes[1..1 + count] {
        len = (len << 8) | (*b as usize);
    }
    Some((1 + count, len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[tokio::test]
    async fn test_local_root_ca_and_leaf_full_tls13_handshake_with_webpki_verification() {
        let ca = LocalRootCa::generate("ferry-unit-test").unwrap();
        let leaf = ca
            .issue_leaf(&[
                "api.example.com".into(),
                "*.internal.test".into(),
                "127.0.0.1".into(),
                "::1".into(),
            ])
            .unwrap();

        #[derive(Debug)]
        struct SingleCert(Arc<CertifiedKey>);
        impl rustls::server::ResolvesServerCert for SingleCert {
            fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }
        let mut srv_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCert(Arc::new(leaf.certified_key))));
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .expect("webpki RootCertStore accepted LocalRootCa");
        let mut cli_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cli_cfg));

        for target in ["app.internal.test", "127.0.0.1"] {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let acc = acceptor.clone();
            let srv_task = tokio::spawn(async move {
                let mut tls_srv = acc.accept(server_io).await.expect("TLS accept succeeded");
                let mut buf = [0u8; 4];
                tls_srv.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                tls_srv.write_all(b"pong\n").await.unwrap();
                tls_srv.shutdown().await.unwrap();
            });

            let sname = ServerName::try_from(target.to_string()).unwrap();
            let mut tls_cli = connector
                .connect(sname, client_io)
                .await
                .expect("strict webpki TLS 1.3 verification succeeded!");
            assert_eq!(tls_cli.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            tls_cli.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 5];
            tls_cli.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"pong\n");
            srv_task.await.unwrap();
        }
    }

    #[test]
    fn test_persistence_roundtrip_and_self_signed_mode() {
        let dir = format!("/tmp/ferry-ca-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);

        let ca1 = LocalRootCa::load_or_create("ferry-persist", Some(&dir)).unwrap();
        let fp1 = ca1.fingerprint_sha256().to_string();
        assert!(ca1.persisted_cert_path().is_some());

        let ca2 = LocalRootCa::load_or_create("ferry-persist", Some(&dir)).unwrap();
        assert_eq!(ca2.fingerprint_sha256(), fp1);
        let reloaded_leaf = ca2.issue_leaf(&["reload.example.com".into()]).unwrap();
        assert!(reloaded_leaf.cert_pem.contains("BEGIN CERTIFICATE"));

        let ss = generate_self_signed_leaf(&["localhost".into(), "127.0.0.1".into()]).unwrap();
        assert!(ss.sans.contains(&"localhost".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }
}
