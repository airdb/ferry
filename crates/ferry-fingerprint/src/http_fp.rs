use crate::md5::sha256_hex12;
use http::{header, HeaderMap, Version};

/// Compute FoxIO `JA4H` HTTP client fingerprint (`{a}_{b}_{c}`):
/// - `a`: `{method_2}{ver_2}{cookie:c|n}{referer:r|n}{hdr_cnt:02}{lang_4}`
/// - `b`: `sha256_12` of lowercased request header names in **wire arrival order** (excluding `Cookie` & `Referer`)
/// - `c`: `sha256_12` of sorted `Cookie` parameter names (`000000000000` when no cookies are sent)
pub fn compute_ja4h(method: &str, version: Version, headers: &HeaderMap) -> String {
    let mut m_chars = method.chars().map(|c| c.to_ascii_lowercase());
    let m1 = m_chars.next().unwrap_or('x');
    let m2 = m_chars.next().unwrap_or('x');

    let ver = match version {
        Version::HTTP_3 => "30",
        Version::HTTP_2 => "20",
        Version::HTTP_11 => "11",
        Version::HTTP_10 => "10",
        _ => "11",
    };

    let has_cookie = headers.contains_key(header::COOKIE);
    let has_referer = headers.contains_key(header::REFERER);
    let c_flag = if has_cookie { 'c' } else { 'n' };
    let r_flag = if has_referer { 'r' } else { 'n' };

    let lang = extract_lang4(headers);

    let mut ordered_hdrs = Vec::with_capacity(headers.len());
    for (name, _) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        // Exclude proxy-injected internal ferry headers and Cookie/Referer per JA4H spec
        if matches!(lower.as_str(), "cookie" | "referer") || lower.starts_with("x-ferry-") {
            continue;
        }
        ordered_hdrs.push(lower);
    }

    let hdr_cnt = ordered_hdrs.len().min(99);
    let ja4h_a = format!("{m1}{m2}{ver}{c_flag}{r_flag}{hdr_cnt:02}{lang}");
    let ja4h_b = sha256_hex12(&ordered_hdrs.join(","));

    let mut cookie_names = Vec::new();
    for val in headers.get_all(header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for pair in raw.split(';') {
                let trimmed = pair.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let cname = trimmed
                    .split_once('=')
                    .map(|(k, _)| k.trim())
                    .unwrap_or(trimmed);
                if !cname.is_empty() {
                    cookie_names.push(cname.to_string());
                }
            }
        }
    }
    cookie_names.sort_unstable();
    cookie_names.dedup();
    let ja4h_c = sha256_hex12(&cookie_names.join(","));

    format!("{ja4h_a}_{ja4h_b}_{ja4h_c}")
}

fn extract_lang4(headers: &HeaderMap) -> String {
    let Some(raw) = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
    else {
        return "0000".to_string();
    };
    let primary = raw.split(',').next().unwrap_or("").split(';').next().unwrap_or("");
    let mut out = String::with_capacity(4);
    for ch in primary.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            if out.len() == 4 {
                break;
            }
        }
    }
    while out.len() < 4 {
        out.push('0');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_ja4h_distinguishes_header_ordering_and_cookies() {
        let mut chrome_hdrs = HeaderMap::new();
        chrome_hdrs.insert("host", HeaderValue::from_static("api.example.com"));
        chrome_hdrs.insert("sec-ch-ua", HeaderValue::from_static("\"Chromium\";v=\"131\""));
        chrome_hdrs.insert("user-agent", HeaderValue::from_static("Mozilla/5.0 Chrome/131.0"));
        chrome_hdrs.insert("accept", HeaderValue::from_static("*/*"));
        chrome_hdrs.insert("accept-language", HeaderValue::from_static("zh-CN,zh;q=0.9"));
        chrome_hdrs.insert("cookie", HeaderValue::from_static("sid=123; theme=dark"));

        // Scraper spoofing same User-Agent & Accept-Language, but different header insertion order!
        let mut scraper_hdrs = HeaderMap::new();
        scraper_hdrs.insert("user-agent", HeaderValue::from_static("Mozilla/5.0 Chrome/131.0"));
        scraper_hdrs.insert("accept-language", HeaderValue::from_static("zh-CN,zh;q=0.9"));
        scraper_hdrs.insert("accept", HeaderValue::from_static("*/*"));
        scraper_hdrs.insert("host", HeaderValue::from_static("api.example.com"));

        let fp_chrome = compute_ja4h("GET", Version::HTTP_11, &chrome_hdrs);
        let fp_scraper = compute_ja4h("GET", Version::HTTP_11, &scraper_hdrs);

        assert!(fp_chrome.starts_with("ge11cn05zhcn_"), "got: {fp_chrome}");
        assert!(!fp_chrome.ends_with("_000000000000"));
        assert!(fp_scraper.starts_with("ge11nn04zhcn_"), "got: {fp_scraper}");
        assert!(fp_scraper.ends_with("_000000000000"));
        assert_ne!(fp_chrome, fp_scraper);
    }
}
