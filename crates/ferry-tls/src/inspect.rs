//! Pure safe-Rust X.509v3 DER/PEM Certificate Metadata & Expiry Inspector (`ferry-tls::inspect`).
//!
//! Zero external `x509-parser` or `openssl` dependencies: parses both static PEM files on disk and
//! in-memory generated DER certificates to extract CN, Issuer, Serial, SANs (DNS + IPv4/IPv6),
//! `is_ca`, `not_before`/`not_after`, `days_remaining`, and Prometheus `ferry_tls_cert_*` gauges.

use crate::keygen::{
    read_der_raw_element, read_der_tlv, sha256_hex, OID_AT_COMMON_NAME, OID_AT_ORG_NAME,
    OID_CE_BASIC_CONSTRAINTS, OID_CE_SUBJECT_ALT_NAME,
};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use ferry_core::ProxyError;
use serde::Serialize;
use std::fs;
use std::io::BufReader;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Certificates with `<= 14` days remaining are flagged as `expiring_soon = true`.
pub const EXPIRING_SOON_DAYS: i64 = 14;

#[derive(Debug, Clone, Serialize)]
pub struct CertMetadata {
    pub name: String,
    pub source: String,
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    pub serial_hex: String,
    pub not_before_utc: String,
    pub not_after_utc: String,
    pub expires_epoch_secs: i64,
    pub days_remaining: i64,
    pub expired: bool,
    pub expiring_soon: bool,
    pub is_ca: bool,
    pub sans: Vec<String>,
    pub fingerprint_sha256: String,
}

pub fn inspect_pem_file(
    name: &str,
    source: &str,
    path: impl AsRef<Path>,
) -> Result<CertMetadata, ProxyError> {
    let p = path.as_ref();
    let bytes = fs::read(p)
        .map_err(|e| ProxyError::Config(format!("failed reading certificate '{}': {e}", p.display())))?;
    inspect_pem_bytes(name, source, &bytes)
}

pub fn inspect_pem_bytes(
    name: &str,
    source: &str,
    pem_or_der: &[u8],
) -> Result<CertMetadata, ProxyError> {
    if pem_or_der.first().copied() == Some(0x30) {
        return inspect_der_cert(name, source, pem_or_der);
    }
    let mut reader = BufReader::new(pem_or_der);
    let first = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| ProxyError::Config(format!("no PEM certificate found in '{name}'")))?
        .map_err(|e| ProxyError::Config(format!("invalid PEM certificate '{name}': {e}")))?;
    inspect_der_cert(name, source, first.as_ref())
}

pub fn inspect_der_cert(
    name: &str,
    source: &str,
    cert_der: &[u8],
) -> Result<CertMetadata, ProxyError> {
    let fingerprint_sha256 = sha256_hex(cert_der);
    let (outer_tag, cert_body) = read_der_tlv(cert_der)
        .ok_or_else(|| ProxyError::Config(format!("malformed X.509 DER outer envelope '{name}'")))?;
    if outer_tag != 0x30 {
        return Err(ProxyError::Config(format!(
            "invalid X.509 DER outer tag 0x{outer_tag:02x} in '{name}'"
        )));
    }
    let (tbs_elem, _) = read_der_raw_element(cert_body)
        .ok_or_else(|| ProxyError::Config(format!("missing TBSCertificate in '{name}'")))?;
    let (tbs_tag, mut cursor) = read_der_tlv(tbs_elem)
        .ok_or_else(|| ProxyError::Config(format!("malformed TBSCertificate in '{name}'")))?;
    if tbs_tag != 0x30 {
        return Err(ProxyError::Config(format!(
            "invalid TBSCertificate tag 0x{tbs_tag:02x} in '{name}'"
        )));
    }

    // 1. Optional [0] EXPLICIT Version
    if cursor.first().copied() == Some(0xa0) {
        let (_, rest) = read_der_raw_element(cursor)
            .ok_or_else(|| ProxyError::Config("malformed X.509 version".into()))?;
        cursor = rest;
    }

    // 2. serialNumber (INTEGER)
    let (serial_elem, rest) = read_der_raw_element(cursor)
        .ok_or_else(|| ProxyError::Config("missing X.509 serialNumber".into()))?;
    cursor = rest;
    let (_, mut serial_bytes) = read_der_tlv(serial_elem)
        .ok_or_else(|| ProxyError::Config("malformed X.509 serialNumber".into()))?;
    if serial_bytes.len() > 1 && serial_bytes[0] == 0x00 {
        serial_bytes = &serial_bytes[1..];
    }
    let serial_hex = to_hex(serial_bytes);

    // 3. signature AlgorithmIdentifier
    let (_, rest) = read_der_raw_element(cursor)
        .ok_or_else(|| ProxyError::Config("missing X.509 signature algorithm".into()))?;
    cursor = rest;

    // 4. issuer Name
    let (issuer_elem, rest) = read_der_raw_element(cursor)
        .ok_or_else(|| ProxyError::Config("missing X.509 issuer".into()))?;
    cursor = rest;
    let issuer_cn = extract_cn_from_name(issuer_elem);

    // 5. validity (SEQUENCE { notBefore, notAfter })
    let (val_elem, rest) = read_der_raw_element(cursor)
        .ok_or_else(|| ProxyError::Config("missing X.509 validity".into()))?;
    cursor = rest;
    let (_, val_body) =
        read_der_tlv(val_elem).ok_or_else(|| ProxyError::Config("malformed X.509 validity".into()))?;
    let (nb_elem, val_rest) = read_der_raw_element(val_body)
        .ok_or_else(|| ProxyError::Config("missing X.509 notBefore".into()))?;
    let (na_elem, _) = read_der_raw_element(val_rest)
        .ok_or_else(|| ProxyError::Config("missing X.509 notAfter".into()))?;
    let not_before = parse_x509_time_tlv(nb_elem)
        .ok_or_else(|| ProxyError::Config("invalid X.509 notBefore timestamp".into()))?;
    let not_after = parse_x509_time_tlv(na_elem)
        .ok_or_else(|| ProxyError::Config("invalid X.509 notAfter timestamp".into()))?;

    // 6. subject Name
    let (subject_elem, rest) = read_der_raw_element(cursor)
        .ok_or_else(|| ProxyError::Config("missing X.509 subject".into()))?;
    cursor = rest;
    let subject_cn = extract_cn_from_name(subject_elem);

    // 7. subjectPublicKeyInfo
    let (_, mut tail) = read_der_raw_element(cursor)
        .ok_or_else(|| ProxyError::Config("missing X.509 subjectPublicKeyInfo".into()))?;

    // 8. Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3] EXPLICIT (0xa3)
    let mut is_ca = false;
    let mut sans = Vec::new();
    while !tail.is_empty() {
        let Some((elem, next_tail)) = read_der_raw_element(tail) else {
            break;
        };
        tail = next_tail;
        if elem.first().copied() == Some(0xa3) {
            if let Some((_, ext_outer_body)) = read_der_tlv(elem) {
                if let Some((0x30, mut ext_seq)) = read_der_tlv(ext_outer_body) {
                    while !ext_seq.is_empty() {
                        let Some((ext_item, rem)) = read_der_raw_element(ext_seq) else {
                            break;
                        };
                        ext_seq = rem;
                        parse_single_extension(ext_item, &mut is_ca, &mut sans);
                    }
                }
            }
        }
    }

    let now = Utc::now();
    let expires_epoch_secs = not_after.timestamp();
    let secs_diff = expires_epoch_secs - now.timestamp();
    let days_remaining = secs_diff.div_euclid(86_400);
    let expired = now > not_after;
    let expiring_soon = days_remaining <= EXPIRING_SOON_DAYS;

    Ok(CertMetadata {
        name: name.to_string(),
        source: source.to_string(),
        subject_cn,
        issuer_cn,
        serial_hex,
        not_before_utc: not_before.to_rfc3339(),
        not_after_utc: not_after.to_rfc3339(),
        expires_epoch_secs,
        days_remaining,
        expired,
        expiring_soon,
        is_ca,
        sans,
        fingerprint_sha256,
    })
}

/// Renders Prometheus expiration gauges for all tracked certificates (`ferry_tls_cert_*`).
pub fn render_cert_prometheus(certs: &[CertMetadata]) -> String {
    let mut out = String::with_capacity(certs.len() * 192 + 256);
    out.push_str("# HELP ferry_tls_cert_expiry_timestamp_seconds Unix epoch timestamp when the TLS certificate expires\n");
    out.push_str("# TYPE ferry_tls_cert_expiry_timestamp_seconds gauge\n");
    for c in certs {
        let safe_name = sanitize_prom_label(&c.name);
        let safe_src = sanitize_prom_label(&c.source);
        out.push_str(&format!(
            "ferry_tls_cert_expiry_timestamp_seconds{{cert=\"{safe_name}\",source=\"{safe_src}\"}} {}\n",
            c.expires_epoch_secs
        ));
    }
    out.push_str("# HELP ferry_tls_cert_days_remaining Whole days remaining until TLS certificate expiration\n");
    out.push_str("# TYPE ferry_tls_cert_days_remaining gauge\n");
    for c in certs {
        let safe_name = sanitize_prom_label(&c.name);
        let safe_src = sanitize_prom_label(&c.source);
        out.push_str(&format!(
            "ferry_tls_cert_days_remaining{{cert=\"{safe_name}\",source=\"{safe_src}\"}} {}\n",
            c.days_remaining
        ));
    }
    let expiring_count = certs.iter().filter(|c| c.expiring_soon || c.expired).count();
    out.push_str("# HELP ferry_tls_certs_expiring_soon Number of TLS certificates expiring within 14 days or already expired\n");
    out.push_str("# TYPE ferry_tls_certs_expiring_soon gauge\n");
    out.push_str(&format!("ferry_tls_certs_expiring_soon {expiring_count}\n"));
    out
}

fn sanitize_prom_label(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '"' || c == '\\' || c == '\n' || c == '\r' {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn extract_cn_from_name(name_elem: &[u8]) -> Option<String> {
    let (0x30, mut rdn_seq) = read_der_tlv(name_elem)? else {
        return None;
    };
    let mut org_fallback: Option<String> = None;
    while !rdn_seq.is_empty() {
        let (rdn_set, rem) = read_der_raw_element(rdn_seq)?;
        rdn_seq = rem;
        let (0x31, mut set_body) = read_der_tlv(rdn_set)? else {
            continue;
        };
        while !set_body.is_empty() {
            let (attr_tv, rem_set) = read_der_raw_element(set_body)?;
            set_body = rem_set;
            let Some((0x30, attr_body)) = read_der_tlv(attr_tv) else {
                continue;
            };
            let Some((oid_elem, val_rest)) = read_der_raw_element(attr_body) else {
                continue;
            };
            let Some((0x06, oid_bytes)) = read_der_tlv(oid_elem) else {
                continue;
            };
            let Some((val_elem, _)) = read_der_raw_element(val_rest) else {
                continue;
            };
            let Some((_, val_bytes)) = read_der_tlv(val_elem) else {
                continue;
            };
            let text = String::from_utf8_lossy(val_bytes).trim().to_string();
            if oid_bytes == OID_AT_COMMON_NAME && !text.is_empty() {
                return Some(text);
            }
            if oid_bytes == OID_AT_ORG_NAME && !text.is_empty() && org_fallback.is_none() {
                org_fallback = Some(text);
            }
        }
    }
    org_fallback
}

fn parse_single_extension(ext_elem: &[u8], is_ca: &mut bool, sans: &mut Vec<String>) {
    let Some((0x30, body)) = read_der_tlv(ext_elem) else {
        return;
    };
    let Some((oid_elem, mut rest)) = read_der_raw_element(body) else {
        return;
    };
    let Some((0x06, oid_bytes)) = read_der_tlv(oid_elem) else {
        return;
    };
    // Optional critical BOOLEAN (tag 0x01)
    if rest.first().copied() == Some(0x01) {
        let Some((_, after_bool)) = read_der_raw_element(rest) else {
            return;
        };
        rest = after_bool;
    }
    let Some((oct_elem, _)) = read_der_raw_element(rest) else {
        return;
    };
    let Some((0x04, ext_val)) = read_der_tlv(oct_elem) else {
        return;
    };

    if oid_bytes == OID_CE_BASIC_CONSTRAINTS {
        if let Some((0x30, bc_body)) = read_der_tlv(ext_val) {
            if let Some((first_field, _)) = read_der_raw_element(bc_body) {
                if let Some((0x01, bool_val)) = read_der_tlv(first_field) {
                    if bool_val.first().copied().unwrap_or(0) != 0 {
                        *is_ca = true;
                    }
                }
            }
        }
    } else if oid_bytes == OID_CE_SUBJECT_ALT_NAME {
        if let Some((0x30, mut san_seq)) = read_der_tlv(ext_val) {
            while !san_seq.is_empty() {
                let Some((gn_elem, rem)) = read_der_raw_element(san_seq) else {
                    break;
                };
                san_seq = rem;
                let Some((gn_tag, gn_val)) = read_der_tlv(gn_elem) else {
                    continue;
                };
                match gn_tag {
                    0x82 => {
                        let dns = String::from_utf8_lossy(gn_val).trim().to_string();
                        if !dns.is_empty() {
                            sans.push(dns);
                        }
                    }
                    0x87 if gn_val.len() == 4 => {
                        let ip = Ipv4Addr::new(gn_val[0], gn_val[1], gn_val[2], gn_val[3]);
                        sans.push(ip.to_string());
                    }
                    0x87 if gn_val.len() == 16 => {
                        if let Ok(octets) = <[u8; 16]>::try_from(gn_val) {
                            let ip = Ipv6Addr::from(octets);
                            sans.push(ip.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn parse_x509_time_tlv(elem: &[u8]) -> Option<DateTime<Utc>> {
    let (tag, bytes) = read_der_tlv(elem)?;
    let s = std::str::from_utf8(bytes).ok()?.trim_end_matches('Z');
    match tag {
        // UTCTime: YYMMDDHHMM[SS]Z
        0x17 if s.len() >= 10 => {
            let yy: i32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month: u32 = s[2..4].parse().ok()?;
            let day: u32 = s[4..6].parse().ok()?;
            let hour: u32 = s[6..8].parse().ok()?;
            let min: u32 = s[8..10].parse().ok()?;
            let sec: u32 = if s.len() >= 12 { s[10..12].parse().ok()? } else { 0 };
            let nd = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
            Some(Utc.from_utc_datetime(&nd))
        }
        // GeneralizedTime: YYYYMMDDHHMM[SS]Z
        0x18 if s.len() >= 12 => {
            let year: i32 = s[0..4].parse().ok()?;
            let month: u32 = s[4..6].parse().ok()?;
            let day: u32 = s[6..8].parse().ok()?;
            let hour: u32 = s[8..10].parse().ok()?;
            let min: u32 = s[10..12].parse().ok()?;
            let sec: u32 = if s.len() >= 14 { s[12..14].parse().ok()? } else { 0 };
            let nd = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
            Some(Utc.from_utc_datetime(&nd))
        }
        _ => None,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::LocalRootCa;

    #[test]
    fn test_inspect_root_ca_and_leaf_metadata_sans_and_prometheus() {
        let ca = LocalRootCa::generate("inspect-node").unwrap();
        let ca_meta = inspect_pem_bytes("local_root_ca", "local_root_ca", ca.cert_pem().as_bytes()).unwrap();
        assert!(ca_meta.is_ca);
        assert_eq!(
            ca_meta.subject_cn.as_deref(),
            Some("Ferry Local Root CA (inspect-node)")
        );
        assert!(ca_meta.days_remaining >= 3649);
        assert!(!ca_meta.expired);
        assert!(!ca_meta.expiring_soon);

        let leaf = ca
            .issue_leaf(&[
                "api.example.com".into(),
                "*.example.com".into(),
                "127.0.0.1".into(),
                "::1".into(),
            ])
            .unwrap();
        let leaf_meta =
            inspect_pem_bytes("default_leaf", "auto_default_leaf", leaf.cert_pem.as_bytes())
                .unwrap();
        assert!(!leaf_meta.is_ca);
        assert_eq!(leaf_meta.subject_cn.as_deref(), Some("api.example.com"));
        assert_eq!(
            leaf_meta.issuer_cn.as_deref(),
            Some("Ferry Local Root CA (inspect-node)")
        );
        assert!((364..=365).contains(&leaf_meta.days_remaining));
        assert!(leaf_meta.sans.contains(&"api.example.com".to_string()));
        assert!(leaf_meta.sans.contains(&"*.example.com".to_string()));
        assert!(leaf_meta.sans.contains(&"127.0.0.1".to_string()));
        assert!(leaf_meta.sans.contains(&"::1".to_string()));

        let prom = render_cert_prometheus(&[ca_meta, leaf_meta]);
        assert!(prom.contains("ferry_tls_cert_days_remaining{cert=\"default_leaf\""));
        assert!(prom.contains("ferry_tls_certs_expiring_soon 0"));
    }
}
