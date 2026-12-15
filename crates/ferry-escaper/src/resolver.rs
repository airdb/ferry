//! Pure-Rust Zero-Dependency RFC 1035 Outbound DNS Resolver (`ferry-escaper::resolver`).
//!
//! Backs `[egress.resolver.<name>]` / `[egress.resolvers.<name>]` so each `EgressEscaper`
//! (NIC `bind_ip`) can use its own dedicated upstream DNS servers (e.g. `1.1.1.1:53`, `8.8.8.8:53`,
//! or internal corporate DNS) with bounded TTL caching and automatic TCP fallback on truncation.

use dashmap::DashMap;
use ferry_config::EgressResolverConfig;
use ferry_core::ProxyError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;
const MAX_DNS_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsIpStrategy {
    PreferIpv4,
    PreferIpv6,
    DualStack,
    Ipv4Only,
    Ipv6Only,
}

impl DnsIpStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PreferIpv4 => "prefer_ipv4",
            Self::PreferIpv6 => "prefer_ipv6",
            Self::DualStack => "dualstack",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prefer_ipv4" | "" => Ok(Self::PreferIpv4),
            "prefer_ipv6" => Ok(Self::PreferIpv6),
            "dualstack" => Ok(Self::DualStack),
            "ipv4_only" => Ok(Self::Ipv4Only),
            "ipv6_only" => Ok(Self::Ipv6Only),
            other => Err(ProxyError::Config(format!(
                "unsupported DNS strategy '{other}' (expected prefer_ipv4|prefer_ipv6|dualstack|ipv4_only|ipv6_only)"
            ))),
        }
    }
}

#[derive(Debug)]
pub struct EgressDnsResolver {
    name: String,
    servers: Vec<SocketAddr>,
    timeout: Duration,
    fallback_cache_ttl: Duration,
    strategy: DnsIpStrategy,
    cache: DashMap<String, CachedDnsEntry>,
    tx_seq: AtomicU16,
}

impl EgressDnsResolver {
    pub fn from_config(name: &str, cfg: &EgressResolverConfig) -> Result<Self, ProxyError> {
        if cfg.servers.is_empty() {
            return Err(ProxyError::Config(format!(
                "egress resolver '{name}' requires at least one DNS server"
            )));
        }
        let mut servers = Vec::with_capacity(cfg.servers.len());
        for raw in &cfg.servers {
            servers.push(parse_dns_server_addr(raw).map_err(|e| {
                ProxyError::Config(format!("egress resolver '{name}' invalid server '{raw}': {e}"))
            })?);
        }
        let strategy = DnsIpStrategy::parse(&cfg.strategy)?;
        Ok(Self {
            name: name.to_string(),
            servers,
            timeout: Duration::from_millis(cfg.timeout_ms.max(100)),
            fallback_cache_ttl: Duration::from_secs(cfg.cache_ttl_secs.max(1)),
            strategy,
            cache: DashMap::new(),
            tx_seq: AtomicU16::new(0x1337),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn strategy(&self) -> DnsIpStrategy {
        self.strategy
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// Compact diagnostic string embedded in `EGR_DNS_FAILED` / `Proxy-Status` details.
    pub fn diagnostic_tag(&self) -> String {
        let csv = self
            .servers
            .iter()
            .take(2)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        if self.servers.len() > 2 {
            format!("dns={}({csv},+{})", self.name, self.servers.len() - 2)
        } else {
            format!("dns={}({csv})", self.name)
        }
    }

    /// Resolve `host` to a non-empty list of IPv4/IPv6 addresses using the configured upstream DNS servers.
    pub async fn resolve_ips(&self, raw_host: &str) -> Result<Vec<IpAddr>, String> {
        self.resolve_ips_with_cache_status(raw_host)
            .await
            .map(|(ips, _)| ips)
    }

    /// Resolve `host` and also report whether the result was served from the in-memory TTL cache (`true = HIT`).
    pub async fn resolve_ips_with_cache_status(
        &self,
        raw_host: &str,
    ) -> Result<(Vec<IpAddr>, bool), String> {
        let host = raw_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err("empty hostname".into());
        }
        let now = Instant::now();
        if let Some(entry) = self.cache.get(&host) {
            if entry.expires_at > now {
                return Ok((entry.ips.clone(), true));
            }
        }

        let mut resolved = Vec::new();
        let mut min_ttl: Option<u32> = None;
        let mut last_err: Option<String> = None;

        let mut absorb = |res: Result<(Vec<IpAddr>, Option<u32>), String>| -> bool {
            match res {
                Ok((ips, ttl)) => {
                    if let Some(t) = ttl {
                        min_ttl = Some(min_ttl.map_or(t, |cur| cur.min(t)));
                    }
                    for ip in ips {
                        if !resolved.contains(&ip) {
                            resolved.push(ip);
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
            !resolved.is_empty()
        };

        match self.strategy {
            DnsIpStrategy::Ipv4Only => {
                absorb(self.query_qtype_with_failover(&host, QTYPE_A).await);
            }
            DnsIpStrategy::Ipv6Only => {
                absorb(self.query_qtype_with_failover(&host, QTYPE_AAAA).await);
            }
            DnsIpStrategy::PreferIpv4 => {
                if !absorb(self.query_qtype_with_failover(&host, QTYPE_A).await) {
                    absorb(self.query_qtype_with_failover(&host, QTYPE_AAAA).await);
                }
            }
            DnsIpStrategy::PreferIpv6 => {
                if !absorb(self.query_qtype_with_failover(&host, QTYPE_AAAA).await) {
                    absorb(self.query_qtype_with_failover(&host, QTYPE_A).await);
                }
            }
            DnsIpStrategy::DualStack => {
                let (res_v4, res_v6) = tokio::join!(
                    self.query_qtype_with_failover(&host, QTYPE_A),
                    self.query_qtype_with_failover(&host, QTYPE_AAAA),
                );
                absorb(res_v4);
                absorb(res_v6);
            }
        }

        if resolved.is_empty() {
            return Err(last_err.unwrap_or_else(|| "no A/AAAA records returned".into()));
        }

        let ttl_secs = min_ttl
            .map(|t| (t as u64).clamp(1, 3600))
            .unwrap_or_else(|| self.fallback_cache_ttl.as_secs())
            .max(1);

        if self.cache.len() >= MAX_DNS_CACHE_ENTRIES {
            if let Some(first_k) = self.cache.iter().next().map(|e| e.key().clone()) {
                self.cache.remove(&first_k);
            }
        }
        self.cache.insert(
            host,
            CachedDnsEntry {
                ips: resolved.clone(),
                expires_at: Instant::now() + Duration::from_secs(ttl_secs),
            },
        );
        Ok((resolved, false))
    }

    async fn query_qtype_with_failover(
        &self,
        host: &str,
        qtype: u16,
    ) -> Result<(Vec<IpAddr>, Option<u32>), String> {
        let mut last_err = "no upstream DNS servers".to_string();
        for &server in &self.servers {
            let tx_id = self.tx_seq.fetch_add(1, Ordering::Relaxed);
            let packet = build_dns_query(tx_id, host, qtype)?;
            match tokio::time::timeout(self.timeout, query_single_server(server, tx_id, &packet))
                .await
            {
                Ok(Ok(parsed)) => {
                    if parsed.rcode != 0 {
                        let rcode_str = rcode_name(parsed.rcode);
                        // NXDOMAIN is authoritative: no need to keep retrying secondary servers.
                        if parsed.rcode == 3 {
                            return Err(format!("DNS {rcode_str} for '{host}'"));
                        }
                        last_err = format!("DNS {rcode_str} from {server}");
                        continue;
                    }
                    return Ok((parsed.ips, parsed.min_ttl));
                }
                Ok(Err(e)) => {
                    last_err = format!("DNS query to {server} failed: {e}");
                }
                Err(_) => {
                    last_err = format!(
                        "DNS query to {server} timed out after {}ms",
                        self.timeout.as_millis()
                    );
                }
            }
        }
        Err(last_err)
    }
}

pub fn parse_dns_server_addr(raw: &str) -> Result<SocketAddr, String> {
    let s = raw.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let clean_ip = s.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_ip.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err("expected IPv4/IPv6 address or ip:port".into())
}

struct ParsedDnsResponse {
    rcode: u8,
    truncated: bool,
    ips: Vec<IpAddr>,
    min_ttl: Option<u32>,
}

async fn query_single_server(
    server: SocketAddr,
    tx_id: u16,
    query: &[u8],
) -> Result<ParsedDnsResponse, String> {
    let bind_addr: SocketAddr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("udp connect: {e}"))?;
    sock.send(query)
        .await
        .map_err(|e| format!("udp send: {e}"))?;

    let mut buf = [0u8; 4096];
    let n = sock
        .recv(&mut buf)
        .await
        .map_err(|e| format!("udp recv: {e}"))?;
    let parsed = parse_dns_response(tx_id, &buf[..n])?;
    if !parsed.truncated {
        return Ok(parsed);
    }

    // RFC 1035 §4.2.2: fallback to TCP when TC (truncation) bit is set.
    let mut tcp = TcpStream::connect(server)
        .await
        .map_err(|e| format!("tcp fallback connect: {e}"))?;
    let len_be = (query.len() as u16).to_be_bytes();
    tcp.write_all(&len_be)
        .await
        .map_err(|e| format!("tcp write len: {e}"))?;
    tcp.write_all(query)
        .await
        .map_err(|e| format!("tcp write query: {e}"))?;
    let mut resp_len_buf = [0u8; 2];
    tcp.read_exact(&mut resp_len_buf)
        .await
        .map_err(|e| format!("tcp read len: {e}"))?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    let mut tcp_buf = vec![0u8; resp_len];
    tcp.read_exact(&mut tcp_buf)
        .await
        .map_err(|e| format!("tcp read body: {e}"))?;
    parse_dns_response(tx_id, &tcp_buf)
}

fn build_dns_query(tx_id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 (Recursion Desired)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{host}'"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(pkt)
}

fn parse_dns_response(expected_tx_id: u16, pkt: &[u8]) -> Result<ParsedDnsResponse, String> {
    if pkt.len() < 12 {
        return Err("DNS response shorter than 12-byte header".into());
    }
    let rx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if rx_id != expected_tx_id {
        return Err(format!("DNS txid mismatch: expected {expected_tx_id}, got {rx_id}"));
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated DNS question section".into());
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err("truncated DNS answer header".into());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            return Err("truncated DNS answer rdata".into());
        }
        if rclass == QCLASS_IN {
            if rtype == QTYPE_A && rdlength == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                ));
                ips.push(ip);
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            } else if rtype == QTYPE_AAAA && rdlength == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
        }
        pos += rdlength;
    }

    Ok(ParsedDnsResponse {
        rcode,
        truncated,
        ips,
        min_ttl,
    })
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0u8;
    loop {
        if pos >= pkt.len() {
            return Err("unexpected EOF while parsing DNS name".into());
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 2 > pkt.len() {
                return Err("truncated DNS compression pointer".into());
            }
            return Ok(pos + 2);
        }
        jumps += 1;
        if jumps > 127 {
            return Err("DNS name label limit exceeded".into());
        }
        pos += 1 + len as usize;
    }
}

fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "DNS_ERR",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssrf::resolve_and_verify_target_with_resolver;

    fn build_mock_a_response(query: &[u8], ip: [u8; 4], rcode: u8) -> Vec<u8> {
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[0..2]); // TXID
        let flags: u16 = 0x8180 | (rcode as u16 & 0x000f); // QR=1, RD=1, RA=1
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        let ancount: u16 = if rcode == 0 { 1 } else { 0 };
        resp.extend_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        resp.extend_from_slice(&query[12..]); // Echo question section verbatim
        if rcode == 0 {
            resp.extend_from_slice(&[0xc0, 0x0c]); // Compressed pointer to QNAME at offset 12
            resp.extend_from_slice(&QTYPE_A.to_be_bytes());
            resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
            resp.extend_from_slice(&120u32.to_be_bytes()); // TTL = 120s
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
            resp.extend_from_slice(&ip);
        }
        resp
    }

    #[tokio::test]
    async fn test_custom_udp_resolver_a_record_cache_and_nxdomain_diagnostics() {
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = mock_dns.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await else {
                    break;
                };
                let q = &buf[..n];
                // Inspect first label length + bytes to distinguish `aid.run` vs `nx.aid.run`
                let is_nx = q.len() > 15 && &q[13..15] == b"nx";
                let resp = if is_nx {
                    build_mock_a_response(q, [0, 0, 0, 0], 3) // NXDOMAIN
                } else {
                    build_mock_a_response(q, [66, 241, 124, 10], 0)
                };
                let _ = mock_dns.send_to(&resp, peer).await;
            }
        });

        let rcfg = EgressResolverConfig {
            servers: vec![dns_addr.to_string()],
            timeout_ms: 1500,
            cache_ttl_secs: 60,
            strategy: "prefer_ipv4".into(),
        };
        let resolver = EgressDnsResolver::from_config("public_dns", &rcfg).unwrap();

        // 1. Successful resolution via custom DNS server + Anti-SSRF check (first = MISS, second = HIT)
        let resolved =
            resolve_and_verify_target_with_resolver("aid.run", 443, true, Some(&resolver))
                .await
                .unwrap();
        assert_eq!(resolved.chosen, "66.241.124.10:443".parse().unwrap());
        assert_eq!(resolved.dns_cache_hit, Some(false));
        let resolved_cached =
            resolve_and_verify_target_with_resolver("aid.run", 443, true, Some(&resolver))
                .await
                .unwrap();
        assert_eq!(resolved_cached.dns_cache_hit, Some(true));

        // 2. NXDOMAIN error includes compact resolver name AND configured DNS server address
        let err = resolve_and_verify_target_with_resolver("nx.aid.run", 443, true, Some(&resolver))
            .await
            .unwrap_err();
        let msg = err.error.to_string();
        assert!(msg.contains("dns=public_dns("), "got: {msg}");
        assert!(msg.contains(&dns_addr.to_string()), "got: {msg}");
        assert!(msg.contains("NXDOMAIN"), "got: {msg}");

        srv_task.abort();
    }
}
