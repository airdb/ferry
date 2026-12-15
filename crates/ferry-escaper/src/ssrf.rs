use crate::resolver::EgressDnsResolver;
use ferry_core::ProxyError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Returns true if `ip` is loopback, private (RFC1918 / ULA), CGNAT, link-local / cloud metadata
/// (`169.254.169.254`), unspecified, broadcast, or multicast.
pub fn is_private_or_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_v4(mapped);
            }
            is_private_v6(v6)
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()                      // 127.0.0.0/8
        || ip.is_private()                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()             // 169.254.0.0/16 (AWS/GCP/Aliyun metadata!)
        || ip.is_unspecified()            // 0.0.0.0/8
        || ip.is_broadcast()              // 255.255.255.255
        || ip.is_multicast()              // 224.0.0.0/4
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_loopback()                      // ::1
        || ip.is_unspecified()            // ::
        || ip.is_multicast()              // ff00::/8
        || (segs[0] & 0xfe00) == 0xfc00   // fc00::/7 Unique Local (ULA)
        || (segs[0] & 0xffc0) == 0xfe80   // fe80::/10 Link-Local
}

#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub chosen: SocketAddr,
    pub all_ips: Vec<IpAddr>,
    pub dns_source: String,
    pub dns_cache_hit: Option<bool>,
}

#[derive(Debug)]
pub struct SsrfResolveError {
    pub error: ProxyError,
    pub resolved_ips: Vec<IpAddr>,
    pub blocked_ip: Option<IpAddr>,
}

/// Resolve `host:port` via DNS and enforce anti-SSRF check against EVERY resolved IP
/// before dialing, preventing both direct-IP SSRF and DNS-rebinding bypasses.
pub async fn resolve_and_verify_target(
    host: &str,
    port: u16,
    block_private_ips: bool,
) -> Result<SocketAddr, ProxyError> {
    resolve_and_verify_target_detailed(host, port, block_private_ips)
        .await
        .map(|r| r.chosen)
        .map_err(|e| e.error)
}

/// Detailed DNS + Anti-SSRF check returning all resolved IPs and any blocked private/metadata IP for FlightRecorder traces.
/// Read active system DNS nameservers from `/etc/resolv.conf` (zero-overhead: only called on DNS error path).
pub fn active_system_dns_servers() -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    parse_resolv_conf_nameservers(&raw)
}

fn parse_resolv_conf_nameservers(raw: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip) = parts.next() {
                let clean = ip.trim_end_matches(|c| c == '#' || c == ';');
                if !clean.is_empty() && !servers.iter().any(|s| s == clean) {
                    servers.push(clean.to_string());
                    if servers.len() >= 4 {
                        break;
                    }
                }
            }
        }
    }
    servers
}

fn format_dns_servers_tag() -> String {
    let servers = active_system_dns_servers();
    if servers.is_empty() {
        "dns=system".to_string()
    } else if servers.len() > 2 {
        format!("dns={},{},+{}", servers[0], servers[1], servers.len() - 2)
    } else {
        format!("dns={}", servers.join(","))
    }
}

fn compact_os_dns_err(err: &std::io::Error) -> String {
    let raw = err.to_string();
    raw.strip_prefix("failed to lookup address information: ")
        .unwrap_or(&raw)
        .to_string()
}

pub async fn resolve_and_verify_target_detailed(
    host: &str,
    port: u16,
    block_private_ips: bool,
) -> Result<ResolvedTarget, SsrfResolveError> {
    resolve_and_verify_target_with_resolver(host, port, block_private_ips, None).await
}

pub async fn resolve_and_verify_target_with_resolver(
    host: &str,
    port: u16,
    block_private_ips: bool,
    resolver: Option<&EgressDnsResolver>,
) -> Result<ResolvedTarget, SsrfResolveError> {
    let clean_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if block_private_ips && is_private_or_metadata_ip(ip) {
            return Err(SsrfResolveError {
                error: ProxyError::Forbidden(format!(
                    "anti-SSRF blocked private/metadata target IP {ip}"
                )),
                resolved_ips: vec![ip],
                blocked_ip: Some(ip),
            });
        }
        return Ok(ResolvedTarget {
            chosen: SocketAddr::new(ip, port),
            all_ips: vec![ip],
            dns_source: "literal".into(),
            dns_cache_hit: None,
        });
    }

    let (addrs, dns_source, dns_cache_hit): (Vec<SocketAddr>, String, Option<bool>) =
        if let Some(custom) = resolver {
            let (ips, cache_hit) =
                custom
                    .resolve_ips_with_cache_status(clean_host)
                    .await
                    .map_err(|e| {
                        let tag = custom.diagnostic_tag();
                        SsrfResolveError {
                            error: ProxyError::UpstreamConnect {
                                target: format!("{host}:{port}"),
                                detail: format!("{tag}; {e}"),
                            },
                            resolved_ips: vec![],
                            blocked_ip: None,
                        }
                    })?;
            let src = format!("{}({})", custom.name(), custom.strategy().as_str());
            (
                ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect(),
                src,
                Some(cache_hit),
            )
        } else {
            let list = tokio::net::lookup_host((clean_host, port))
                .await
                .map_err(|e| {
                    let tag = format_dns_servers_tag();
                    let short_err = compact_os_dns_err(&e);
                    SsrfResolveError {
                        error: ProxyError::UpstreamConnect {
                            target: format!("{host}:{port}"),
                            detail: format!("{tag}; {short_err}"),
                        },
                        resolved_ips: vec![],
                        blocked_ip: None,
                    }
                })?
                .collect();
            (list, "system".into(), None)
        };

    if addrs.is_empty() {
        let tag = resolver
            .map(EgressDnsResolver::diagnostic_tag)
            .unwrap_or_else(format_dns_servers_tag);
        return Err(SsrfResolveError {
            error: ProxyError::UpstreamConnect {
                target: format!("{host}:{port}"),
                detail: format!("{tag}; no addresses"),
            },
            resolved_ips: vec![],
            blocked_ip: None,
        });
    }

    let all_ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    if block_private_ips {
        for addr in &addrs {
            if is_private_or_metadata_ip(addr.ip()) {
                return Err(SsrfResolveError {
                    error: ProxyError::Forbidden(format!(
                        "anti-SSRF blocked resolved private/metadata IP {} for host '{}'",
                        addr.ip(),
                        host
                    )),
                    resolved_ips: all_ips,
                    blocked_ip: Some(addr.ip()),
                });
            }
        }
    }

    Ok(ResolvedTarget {
        chosen: addrs[0],
        all_ips,
        dns_source,
        dns_cache_hit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssrf_private_and_metadata_detection() {
        assert!(is_private_or_metadata_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("10.0.1.5".parse().unwrap()));
        assert!(is_private_or_metadata_ip("172.16.0.1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("169.254.169.254".parse().unwrap()));
        assert!(is_private_or_metadata_ip("100.64.0.1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("::1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("fe80::1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("fc00::1".parse().unwrap()));
        assert!(is_private_or_metadata_ip("::ffff:127.0.0.1".parse().unwrap()));

        // Public IPs allowed
        assert!(!is_private_or_metadata_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_metadata_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_or_metadata_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn test_parse_resolv_conf_nameservers() {
        let sample = "\
# Docker embedded DNS
search localdomain
nameserver 127.0.0.11
nameserver 8.8.8.8 # fallback
nameserver 127.0.0.11
; commented nameserver 1.1.1.1
nameserver 2606:4700:4700::1111
";
        assert_eq!(
            parse_resolv_conf_nameservers(sample),
            vec!["127.0.0.11", "8.8.8.8", "2606:4700:4700::1111"]
        );
    }
}
