use ferry_core::IpSource;
use ferry_router::CidrMatcher;
use http::HeaderMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Extract real client IP respecting tenant-isolated trusted_proxies (O(32/128) via CidrMatcher).
pub fn resolve_client_ip(
    direct_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &CidrMatcher<()>,
    custom_header: Option<&str>,
) -> (IpAddr, IpSource) {
    let is_trusted = |ip: IpAddr| trusted_proxies.contains(ip);

    if !is_trusted(direct_ip) {
        return (direct_ip, IpSource::Direct);
    }

    if let Some(hdr_name) = custom_header {
        if let Some(val) = headers.get(hdr_name).and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = IpAddr::from_str(val.trim()) {
                return (ip, IpSource::CustomHeader);
            }
        }
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        // Walk right-to-left skipping trusted proxies
        let ips: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|part| IpAddr::from_str(part.trim()).ok())
            .collect();
        for ip in ips.into_iter().rev() {
            if !is_trusted(ip) {
                return (ip, IpSource::XForwardedFor);
            }
        }
    }

    (direct_ip, IpSource::Direct)
}

/// Parse optional HAProxy PROXY Protocol v1 header (`PROXY TCP4 src dst sport dport\r\n`).
/// Returns the restored source IP if present, leaving non-PROXY traffic untouched via peek.
pub async fn parse_proxy_protocol_v1(stream: &mut TcpStream) -> Option<SocketAddr> {
    let mut peek_buf = [0u8; 108];
    let n = stream.peek(&mut peek_buf).await.ok()?;
    let slice = &peek_buf[..n];
    if !slice.starts_with(b"PROXY ") {
        return None;
    }
    let crlf_pos = slice.windows(2).position(|w| w == b"\r\n")?;
    let line_len = crlf_pos + 2;
    let mut consumed = vec![0u8; line_len];
    stream.read_exact(&mut consumed).await.ok()?;

    let line = std::str::from_utf8(&consumed[..crlf_pos]).ok()?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 6 {
        let src_ip = IpAddr::from_str(parts[2]).ok()?;
        let src_port = parts[4].parse::<u16>().ok()?;
        return Some(SocketAddr::new(src_ip, src_port));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_trusted_proxy_xff_right_to_left() {
        let mut trusted = CidrMatcher::new();
        trusted.insert(ipnet::IpNet::from_str("10.0.0.0/8").unwrap(), ());
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9, 10.0.1.5"),
        );

        let (ip, src) = resolve_client_ip(
            IpAddr::from_str("10.0.0.1").unwrap(),
            &hdrs,
            &trusted,
            None,
        );
        assert_eq!(ip, IpAddr::from_str("203.0.113.9").unwrap());
        assert_eq!(src, IpSource::XForwardedFor);

        // Untrusted direct peer cannot spoof XFF
        let (ip2, src2) = resolve_client_ip(
            IpAddr::from_str("198.51.100.7").unwrap(),
            &hdrs,
            &trusted,
            None,
        );
        assert_eq!(ip2, IpAddr::from_str("198.51.100.7").unwrap());
        assert_eq!(src2, IpSource::Direct);
    }
}
