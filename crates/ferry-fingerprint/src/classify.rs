use crate::http_fp::compute_ja4h;
use crate::tls::TlsFingerprint;
use ferry_core::FingerprintInfo;
use http::{header, HeaderMap, HeaderName, HeaderValue, Version};
use std::collections::HashMap;

/// Classify device/client family, compute `JA4H`, and run cross-layer spoofing checks
/// (`ua_tls_mismatch`, `sec_ch_mismatch`, `domain_fronting`, `direct_ip_tls`).
pub fn evaluate_client_fingerprint(
    tls_fp: Option<&TlsFingerprint>,
    tls_sni: Option<&str>,
    method: &str,
    version: Version,
    host: &str,
    is_tls: bool,
    headers: &HeaderMap,
    known_ja4: &HashMap<String, String>,
) -> FingerprintInfo {
    let ja4h = compute_ja4h(method, version, headers);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ua_lower = ua.to_ascii_lowercase();

    let (mut family, mut device) = classify_from_ua(&ua_lower);

    // Custom known_ja4 dictionary override (e.g. verified internal SDK or known C2 beacon!)
    if let Some(tfp) = tls_fp {
        if let Some(custom_label) = known_ja4.get(&tfp.ja4) {
            family = custom_label.clone();
            if custom_label.contains("bot") || custom_label.contains("beacon") {
                device = "bot".to_string();
            }
        }
    }

    let mut anomalies = Vec::new();
    let mut ua_mismatch = false;
    let mut domain_fronting = false;
    let mut direct_ip_tls = false;
    let mut tls_has_grease = false;

    let claims_modern_browser = matches!(
        family.as_str(),
        "chrome" | "firefox" | "safari" | "edge"
    );

    if let Some(tfp) = tls_fp {
        tls_has_grease = tfp.has_grease;
        if tfp.sni.is_none() {
            direct_ip_tls = true;
            anomalies.push("direct_ip_tls".to_string());
        }

        // Cross-Layer Check 1: UA claims Chrome/Safari/Edge/Firefox, but TLS ClientHello lacks
        // browser signals (Chrome/Edge/Safari always emit RFC 8701 GREASE; Firefox/Chrome/Safari/Edge
        // always negotiate ALPN and send >= 6 extensions).
        let claims_grease_browser = matches!(family.as_str(), "chrome" | "edge" | "safari");
        let looks_like_script_tls = (!tfp.has_grease && claims_grease_browser)
            || (tfp.alpn.is_none() && claims_modern_browser)
            || (tfp.extension_count < 6 && claims_modern_browser);
        if looks_like_script_tls {
            ua_mismatch = true;
            anomalies.push("ua_tls_mismatch".to_string());
        }
    }

    // Cross-Layer Check 2: Client-Hints & Sec-Fetch consistency on HTTPS browser requests
    let is_ws_upgrade = headers
        .get(header::UPGRADE)
        .is_some();
    if is_tls && !is_ws_upgrade && matches!(family.as_str(), "chrome" | "edge") {
        let sec_ch_ua = headers
            .get("sec-ch-ua")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let has_sec_fetch = headers.contains_key("sec-fetch-mode")
            || headers.contains_key("sec-fetch-site");

        let ch_brand_conflict = !sec_ch_ua.is_empty()
            && !sec_ch_ua.contains("chromium")
            && !sec_ch_ua.contains("chrome")
            && !sec_ch_ua.contains("edge");
        if ch_brand_conflict || (!has_sec_fetch && sec_ch_ua.is_empty() && has_high_chromium_ver(&ua_lower)) {
            ua_mismatch = true;
            anomalies.push("sec_ch_mismatch".to_string());
        }
    }

    // Cross-Layer Check 3: Domain Fronting (`TLS SNI != HTTP Host`)
    let effective_sni = tls_sni.or_else(|| tls_fp.and_then(|f| f.sni.as_deref()));
    let host_no_port = strip_host_port(host);
    if is_tls {
        if let Some(sni_host) = effective_sni.filter(|s| !s.is_empty()) {
            if !host_no_port.is_empty() && !sni_host.eq_ignore_ascii_case(host_no_port) {
                domain_fronting = true;
                anomalies.push("domain_fronting".to_string());
            }
        }
    }

    FingerprintInfo {
        ja4: tls_fp.map(|f| f.ja4.clone()),
        ja3: tls_fp.map(|f| f.ja3.clone()),
        ja4h: Some(ja4h),
        client_family: family,
        device_type: device,
        tls_has_grease,
        direct_ip_tls,
        ua_mismatch,
        domain_fronting,
        anomalies,
    }
}

/// Always strip any untrusted client-supplied `X-Ferry-Fp-*` headers to prevent spoofing,
/// and optionally inject gateway-verified fingerprint headers for upstream services.
pub fn sanitize_and_inject_fp_headers(
    headers: &mut HeaderMap,
    fp: &FingerprintInfo,
    inject: bool,
) {
    const FP_HDRS: [&str; 6] = [
        "x-ferry-fp-ja4",
        "x-ferry-fp-ja3",
        "x-ferry-fp-ja4h",
        "x-ferry-fp-family",
        "x-ferry-fp-device",
        "x-ferry-fp-anomaly",
    ];
    for h in FP_HDRS {
        headers.remove(h);
    }
    if !inject {
        return;
    }
    if let Some(ja4) = &fp.ja4 {
        if let Ok(v) = HeaderValue::from_str(ja4) {
            headers.insert(HeaderName::from_static("x-ferry-fp-ja4"), v);
        }
    }
    if let Some(ja3) = &fp.ja3 {
        if let Ok(v) = HeaderValue::from_str(ja3) {
            headers.insert(HeaderName::from_static("x-ferry-fp-ja3"), v);
        }
    }
    if let Some(ja4h) = &fp.ja4h {
        if let Ok(v) = HeaderValue::from_str(ja4h) {
            headers.insert(HeaderName::from_static("x-ferry-fp-ja4h"), v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&fp.client_family) {
        headers.insert(HeaderName::from_static("x-ferry-fp-family"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&fp.device_type) {
        headers.insert(HeaderName::from_static("x-ferry-fp-device"), v);
    }
    if !fp.anomalies.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&fp.anomalies.join(",")) {
            headers.insert(HeaderName::from_static("x-ferry-fp-anomaly"), v);
        }
    }
}

fn classify_from_ua(ua_lower: &str) -> (String, String) {
    if ua_lower.is_empty() {
        return ("unknown".into(), "unknown".into());
    }
    let is_mobile = ua_lower.contains("mobile")
        || ua_lower.contains("android")
        || ua_lower.contains("iphone")
        || ua_lower.contains("ipad");
    let browser_dev = if is_mobile { "mobile" } else { "browser" };

    if ua_lower.contains("curl/") {
        ("curl".into(), "cli".into())
    } else if ua_lower.contains("python-requests")
        || ua_lower.contains("python-httpx")
        || ua_lower.contains("aiohttp")
        || ua_lower.contains("urllib")
    {
        ("python".into(), "sdk".into())
    } else if ua_lower.contains("go-http-client") {
        ("go".into(), "sdk".into())
    } else if ua_lower.contains("reqwest") || ua_lower.contains("hyper/") {
        ("rust".into(), "sdk".into())
    } else if ua_lower.contains("okhttp") || ua_lower.contains("apache-httpclient") || ua_lower.contains("java/") {
        ("java".into(), "sdk".into())
    } else if ua_lower.contains("node-fetch") || ua_lower.contains("undici") || ua_lower.contains("axios/") {
        ("node".into(), "sdk".into())
    } else if ua_lower.contains("headlesschrome")
        || ua_lower.contains("phantomjs")
        || ua_lower.contains("puppeteer")
        || ua_lower.contains("playwright")
        || ua_lower.contains("scrapy")
        || ua_lower.contains("sqlmap")
        || ua_lower.contains("zgrab")
    {
        ("bot".into(), "bot".into())
    } else if ua_lower.contains("edg/") || ua_lower.contains("edga/") || ua_lower.contains("edgios/") {
        ("edge".into(), browser_dev.into())
    } else if ua_lower.contains("chrome/") || ua_lower.contains("crios/") {
        ("chrome".into(), browser_dev.into())
    } else if ua_lower.contains("firefox/") || ua_lower.contains("fxios/") {
        ("firefox".into(), browser_dev.into())
    } else if ua_lower.contains("safari/") && ua_lower.contains("version/") {
        ("safari".into(), browser_dev.into())
    } else {
        ("unknown".into(), "unknown".into())
    }
}

fn has_high_chromium_ver(ua_lower: &str) -> bool {
    for prefix in ["chrome/", "edg/"] {
        if let Some(pos) = ua_lower.find(prefix) {
            let rest = &ua_lower[pos + prefix.len()..];
            let major_s: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(major) = major_s.parse::<u32>() {
                if major >= 100 {
                    return true;
                }
            }
        }
    }
    false
}

fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &trimmed[..=end + 1];
        }
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h,
        _ => trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{build_synthetic_client_hello, parse_tls_client_hello};

    #[test]
    fn test_detects_python_scraper_spoofing_chrome_ua_and_domain_fronting() {
        // Script TLS ClientHello: NO GREASE, NO h2 ALPN, SNI = "cdn.public.com"
        let script_hello = build_synthetic_client_hello(
            Some("cdn.public.com"),
            None,
            false,
            &[0x1301, 0x1302],
            &[0x000a],
        );
        let tls_fp = parse_tls_client_hello(&script_hello).unwrap();

        // Spoofed HTTP request claiming Chrome 131 AND trying Domain Fronting to "internal-admin.corp"!
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            ),
        );
        hdrs.insert(header::HOST, HeaderValue::from_static("internal-admin.corp:8443"));
        // Also tries forging X-Ferry-Fp-Family!
        hdrs.insert("x-ferry-fp-family", HeaderValue::from_static("trusted-internal"));

        let fp = evaluate_client_fingerprint(
            Some(&tls_fp),
            tls_fp.sni.as_deref(),
            "GET",
            Version::HTTP_11,
            "internal-admin.corp:8443",
            true,
            &hdrs,
            &HashMap::new(),
        );

        assert_eq!(fp.client_family, "chrome");
        assert!(fp.ua_mismatch);
        assert!(fp.domain_fronting);
        assert!(fp.anomalies.contains(&"ua_tls_mismatch".to_string()));
        assert!(fp.anomalies.contains(&"sec_ch_mismatch".to_string()));
        assert!(fp.anomalies.contains(&"domain_fronting".to_string()));

        // Verify forged header is sanitized and replaced with real gateway telemetry!
        sanitize_and_inject_fp_headers(&mut hdrs, &fp, true);
        assert_eq!(hdrs.get("x-ferry-fp-family").unwrap(), "chrome");
        assert!(hdrs
            .get("x-ferry-fp-anomaly")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ua_tls_mismatch"));
    }
}
