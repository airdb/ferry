use crate::md5::{md5_hex, sha256_hex12};
use serde::{Deserialize, Serialize};

/// Returns true if `val` is an RFC 8701 TLS GREASE value (`0x0a0a`, `0x1a1a`, ..., `0xfafa`).
#[inline]
pub fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsFingerprint {
    pub ja4: String,
    pub ja3: String,
    pub ja3_raw: String,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub tls_version_label: String,
    pub cipher_count: usize,
    pub extension_count: usize,
    pub has_grease: bool,
}

/// Safe zero-panic binary parser extracting `JA3` and `JA4` directly from raw TLS Record(s)
/// carrying a `ClientHello` handshake message (`0x16` -> `0x01`).
///
/// Works identically on:
/// - Ingress HTTPS listeners before `tokio_rustls::TlsAcceptor`
/// - Egress `HTTPS CONNECT` tunnels (`:3128`) without MITM decryption!
/// - L4 TCP TLS passthrough streams
pub fn parse_tls_client_hello(buf: &[u8]) -> Option<TlsFingerprint> {
    if buf.len() < 9 || buf[0] != 0x16 {
        return None;
    }

    // Reassemble handshake payload across one or more TLS records (capped at 16KB)
    let mut hs_payload = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= buf.len() && buf[pos] == 0x16 && hs_payload.len() < 16384 {
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        pos += 5;
        let avail = (buf.len() - pos).min(rec_len);
        hs_payload.extend_from_slice(&buf[pos..pos + avail]);
        pos += avail;
        if avail < rec_len {
            break;
        }
    }

    // Handshake header: msg_type (1B == 0x01 ClientHello) + length (3B)
    if hs_payload.len() < 42 || hs_payload[0] != 0x01 {
        return None;
    }
    let ch_len = ((hs_payload[1] as usize) << 16)
        | ((hs_payload[2] as usize) << 8)
        | (hs_payload[3] as usize);
    let body = hs_payload.get(4..4 + ch_len)?;
    if body.len() < 38 {
        return None;
    }

    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    // Skip 32-byte ClientRandom
    let mut idx = 34usize;

    // Session ID
    let sid_len = *body.get(idx)? as usize;
    idx += 1 + sid_len;

    // Cipher Suites
    let cs_bytes_len = read_u16_be(body, idx)? as usize;
    idx += 2;
    if cs_bytes_len % 2 != 0 || idx + cs_bytes_len > body.len() {
        return None;
    }
    let mut ciphers = Vec::with_capacity(cs_bytes_len / 2);
    let mut has_grease = false;
    for chunk in body[idx..idx + cs_bytes_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease(cs) {
            has_grease = true;
        } else {
            ciphers.push(cs);
        }
    }
    idx += cs_bytes_len;

    // Compression Methods
    let comp_len = *body.get(idx)? as usize;
    idx += 1 + comp_len;

    let mut exts = Vec::new();
    let mut groups = Vec::new();
    let mut ec_point_formats = Vec::new();
    let mut sig_algs = Vec::new();
    let mut sni: Option<String> = None;
    let mut first_alpn: Option<String> = None;
    let mut max_supported_version: Option<u16> = None;

    if idx + 2 <= body.len() {
        let exts_len = read_u16_be(body, idx)? as usize;
        idx += 2;
        let exts_end = (idx + exts_len).min(body.len());
        while idx + 4 <= exts_end {
            let ext_id = u16::from_be_bytes([body[idx], body[idx + 1]]);
            let ext_len = u16::from_be_bytes([body[idx + 2], body[idx + 3]]) as usize;
            idx += 4;
            if idx + ext_len > exts_end {
                break;
            }
            let ext_data = &body[idx..idx + ext_len];
            idx += ext_len;

            if is_grease(ext_id) {
                has_grease = true;
                continue;
            }
            exts.push(ext_id);

            match ext_id {
                // 0x0000: server_name (SNI)
                0x0000 => {
                    if ext_data.len() >= 5 {
                        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let mut p = 2usize;
                        let end = (2 + list_len).min(ext_data.len());
                        while p + 3 <= end {
                            let name_type = ext_data[p];
                            let name_len =
                                u16::from_be_bytes([ext_data[p + 1], ext_data[p + 2]]) as usize;
                            p += 3;
                            if p + name_len > end {
                                break;
                            }
                            if name_type == 0 {
                                if let Ok(host_s) = std::str::from_utf8(&ext_data[p..p + name_len])
                                {
                                    if !host_s.is_empty() {
                                        sni = Some(host_s.to_ascii_lowercase());
                                        break;
                                    }
                                }
                            }
                            p += name_len;
                        }
                    }
                }
                // 0x000a: supported_groups (elliptic curves)
                0x000a => {
                    if ext_data.len() >= 2 {
                        let glen = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let slice = &ext_data[2..(2 + glen).min(ext_data.len())];
                        for chunk in slice.chunks_exact(2) {
                            let g = u16::from_be_bytes([chunk[0], chunk[1]]);
                            if is_grease(g) {
                                has_grease = true;
                            } else {
                                groups.push(g);
                            }
                        }
                    }
                }
                // 0x000b: ec_point_formats
                0x000b => {
                    if !ext_data.is_empty() {
                        let flen = ext_data[0] as usize;
                        for &fmt in &ext_data[1..(1 + flen).min(ext_data.len())] {
                            ec_point_formats.push(fmt);
                        }
                    }
                }
                // 0x000d: signature_algorithms
                0x000d => {
                    if ext_data.len() >= 2 {
                        let slen = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let slice = &ext_data[2..(2 + slen).min(ext_data.len())];
                        for chunk in slice.chunks_exact(2) {
                            let sa = u16::from_be_bytes([chunk[0], chunk[1]]);
                            if !is_grease(sa) {
                                sig_algs.push(sa);
                            }
                        }
                    }
                }
                // 0x0010: ALPN
                0x0010 => {
                    if ext_data.len() >= 3 {
                        let proto_len = ext_data[2] as usize;
                        if 3 + proto_len <= ext_data.len() {
                            if let Ok(p) = std::str::from_utf8(&ext_data[3..3 + proto_len]) {
                                if !p.is_empty() {
                                    first_alpn = Some(p.to_string());
                                }
                            }
                        }
                    }
                }
                // 0x002b: supported_versions
                0x002b => {
                    if !ext_data.is_empty() {
                        let vlen = ext_data[0] as usize;
                        let slice = &ext_data[1..(1 + vlen).min(ext_data.len())];
                        for chunk in slice.chunks_exact(2) {
                            let v = u16::from_be_bytes([chunk[0], chunk[1]]);
                            if is_grease(v) {
                                has_grease = true;
                            } else if max_supported_version.is_none_or(|cur| v > cur) {
                                max_supported_version = Some(v);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 1. Build classic JA3 string & 32-char MD5
    let ja3_raw = format!(
        "{},{},{},{},{}",
        legacy_version,
        join_dec_u16(&ciphers),
        join_dec_u16(&exts),
        join_dec_u16(&groups),
        join_dec_u8(&ec_point_formats),
    );
    let ja3 = md5_hex(ja3_raw.as_bytes());

    // 2. Build FoxIO JA4 string (`{a}_{b}_{c}`)
    let eff_ver = max_supported_version.unwrap_or(legacy_version);
    let (ver_code, ver_label) = match eff_ver {
        0x0304 => ("13", "TLSv1.3"),
        0x0303 => ("12", "TLSv1.2"),
        0x0302 => ("11", "TLSv1.1"),
        0x0301 => ("10", "TLSv1.0"),
        0x0300 => ("s3", "SSLv3"),
        _ => ("00", "unknown"),
    };
    let sni_char = if sni.is_some() { 'd' } else { 'i' };
    let cipher_cnt = ciphers.len().min(99);
    let ext_cnt = exts.len().min(99);
    let alpn_code = match first_alpn.as_deref() {
        Some(a) if !a.is_empty() => {
            let bytes = a.as_bytes();
            let first = sanitize_alpn_char(bytes[0]);
            let last = sanitize_alpn_char(bytes[bytes.len() - 1]);
            format!("{first}{last}")
        }
        _ => "00".to_string(),
    };
    let ja4_a = format!("t{ver_code}{sni_char}{cipher_cnt:02}{ext_cnt:02}{alpn_code}");

    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let ja4_b = sha256_hex12(&join_hex_u16(&sorted_ciphers));

    // Per FoxIO JA4 spec: sort extensions excluding SNI (0x0000) and ALPN (0x0010),
    // and append '_' + raw-order signature_algorithms when signature_algorithms are present.
    let mut filtered_exts: Vec<u16> = exts
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    filtered_exts.sort_unstable();
    let ext_hex = join_hex_u16(&filtered_exts);
    let ja4_c_raw = if sig_algs.is_empty() {
        ext_hex
    } else if ext_hex.is_empty() {
        join_hex_u16(&sig_algs)
    } else {
        format!("{}_{}", ext_hex, join_hex_u16(&sig_algs))
    };
    let ja4_c = sha256_hex12(&ja4_c_raw);
    let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");

    Some(TlsFingerprint {
        ja4,
        ja3,
        ja3_raw,
        sni,
        alpn: first_alpn,
        tls_version_label: ver_label.to_string(),
        cipher_count: ciphers.len(),
        extension_count: exts.len(),
        has_grease,
    })
}

fn sanitize_alpn_char(b: u8) -> char {
    let c = b as char;
    if c.is_ascii_alphanumeric() {
        c.to_ascii_lowercase()
    } else {
        '0'
    }
}

fn read_u16_be(buf: &[u8], idx: usize) -> Option<u16> {
    let hi = *buf.get(idx)?;
    let lo = *buf.get(idx + 1)?;
    Some(u16::from_be_bytes([hi, lo]))
}

fn join_dec_u16(items: &[u16]) -> String {
    items
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn join_dec_u8(items: &[u8]) -> String {
    items
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn join_hex_u16(items: &[u16]) -> String {
    items
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Helper to build synthetic TLS `ClientHello` records for unit and integration testing.
pub fn build_synthetic_client_hello(
    sni: Option<&str>,
    alpn: Option<&str>,
    include_grease: bool,
    ciphers: &[u16],
    extra_exts_order: &[u16],
) -> Vec<u8> {
    let mut ch = Vec::new();
    // legacy_version = TLS 1.2 (0x0303)
    ch.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    ch.extend_from_slice(&[0x42u8; 32]);
    // session_id length = 0
    ch.push(0x00);

    // cipher suites
    let mut all_cs = Vec::new();
    if include_grease {
        all_cs.push(0x1a1au16);
    }
    all_cs.extend_from_slice(ciphers);
    ch.extend_from_slice(&((all_cs.len() * 2) as u16).to_be_bytes());
    for cs in all_cs {
        ch.extend_from_slice(&cs.to_be_bytes());
    }

    // compression methods = [0x00]
    ch.extend_from_slice(&[0x01, 0x00]);

    // extensions
    let mut exts_buf = Vec::new();
    if include_grease {
        exts_buf.extend_from_slice(&0x2a2au16.to_be_bytes());
        exts_buf.extend_from_slice(&0u16.to_be_bytes());
    }
    if let Some(host) = sni {
        let hb = host.as_bytes();
        let list_len = (3 + hb.len()) as u16;
        let ext_len = 2 + list_len;
        exts_buf.extend_from_slice(&0x0000u16.to_be_bytes());
        exts_buf.extend_from_slice(&ext_len.to_be_bytes());
        exts_buf.extend_from_slice(&list_len.to_be_bytes());
        exts_buf.push(0x00);
        exts_buf.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        exts_buf.extend_from_slice(hb);
    }
    if let Some(proto) = alpn {
        let pb = proto.as_bytes();
        let list_len = (1 + pb.len()) as u16;
        let ext_len = 2 + list_len;
        exts_buf.extend_from_slice(&0x0010u16.to_be_bytes());
        exts_buf.extend_from_slice(&ext_len.to_be_bytes());
        exts_buf.extend_from_slice(&list_len.to_be_bytes());
        exts_buf.push(pb.len() as u8);
        exts_buf.extend_from_slice(pb);
    }
    // supported_versions (TLS 1.3 = 0x0304, TLS 1.2 = 0x0303)
    exts_buf.extend_from_slice(&0x002bu16.to_be_bytes());
    exts_buf.extend_from_slice(&5u16.to_be_bytes());
    exts_buf.push(4);
    exts_buf.extend_from_slice(&0x0304u16.to_be_bytes());
    exts_buf.extend_from_slice(&0x0303u16.to_be_bytes());

    // signature_algorithms (0x000d)
    exts_buf.extend_from_slice(&0x000du16.to_be_bytes());
    exts_buf.extend_from_slice(&6u16.to_be_bytes());
    exts_buf.extend_from_slice(&4u16.to_be_bytes());
    exts_buf.extend_from_slice(&0x0403u16.to_be_bytes());
    exts_buf.extend_from_slice(&0x0804u16.to_be_bytes());

    // extra extensions in caller-specified order (to test Chrome extension shuffling!)
    for &eid in extra_exts_order {
        exts_buf.extend_from_slice(&eid.to_be_bytes());
        if eid == 0x000a {
            // supported_groups: x25519 (0x001d), secp256r1 (0x0017)
            exts_buf.extend_from_slice(&6u16.to_be_bytes());
            exts_buf.extend_from_slice(&4u16.to_be_bytes());
            exts_buf.extend_from_slice(&0x001du16.to_be_bytes());
            exts_buf.extend_from_slice(&0x0017u16.to_be_bytes());
        } else {
            exts_buf.extend_from_slice(&0u16.to_be_bytes());
        }
    }

    ch.extend_from_slice(&(exts_buf.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts_buf);

    // Wrap in Handshake (0x01) + TLS Record (0x16 0x03 0x01)
    let mut hs = Vec::with_capacity(4 + ch.len());
    hs.push(0x01);
    let ch_len = ch.len();
    hs.push(((ch_len >> 16) & 0xff) as u8);
    hs.push(((ch_len >> 8) & 0xff) as u8);
    hs.push((ch_len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ja4_immune_to_chrome_extension_randomization_while_ja3_changes() {
        let ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f];
        let pkt1 = build_synthetic_client_hello(
            Some("api.example.com"),
            Some("h2"),
            true,
            &ciphers,
            &[0x000a, 0x0017, 0x0023, 0x0033, 0xff01],
        );
        // Same browser, shuffled extension order!
        let pkt2 = build_synthetic_client_hello(
            Some("api.example.com"),
            Some("h2"),
            true,
            &ciphers,
            &[0xff01, 0x0033, 0x000a, 0x0023, 0x0017],
        );

        let fp1 = parse_tls_client_hello(&pkt1).unwrap();
        let fp2 = parse_tls_client_hello(&pkt2).unwrap();

        assert!(fp1.has_grease);
        assert_eq!(fp1.sni.as_deref(), Some("api.example.com"));
        assert_eq!(fp1.alpn.as_deref(), Some("h2"));
        assert!(fp1.ja4.starts_with("t13d0509h2_"), "got: {}", fp1.ja4);

        // JA3 changes when extension order is randomized, whereas JA4 stays 100% identical!
        assert_ne!(fp1.ja3, fp2.ja3);
        assert_eq!(fp1.ja4, fp2.ja4);
    }

    #[test]
    fn test_direct_ip_tls_sets_ja4_i_flag() {
        let pkt = build_synthetic_client_hello(None, Some("http/1.1"), false, &[0x1301], &[0x000a]);
        let fp = parse_tls_client_hello(&pkt).unwrap();
        assert!(fp.sni.is_none());
        assert!(!fp.has_grease);
        assert!(fp.ja4.starts_with("t13i0104h1_"), "got: {}", fp.ja4);
    }
}
