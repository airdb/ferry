//! Ferry Egress Escaper & Resolver domain (inspired by VEY/G3 Escaper + Resolver):
//! - `Direct` outbound with optional NIC source `bind_ip` + named `EgressDnsResolver`
//! - `ProxyChain` multi-hop HTTP CONNECT parent proxy chaining
//! - `Deny` explicit policy block
//! - Pure-Rust RFC 1035 `[egress.resolver.*]` DNS resolver + Anti-SSRF private/metadata IP filter

pub mod escaper;
pub mod resolver;
pub mod ssrf;

pub use escaper::{ConnectTraceMeta, EgressEscaper, EscaperDialError, EscaperDialOutcome};
pub use resolver::{parse_dns_server_addr, DnsIpStrategy, EgressDnsResolver};
pub use ssrf::{
    active_system_dns_servers, is_private_or_metadata_ip, resolve_and_verify_target,
    resolve_and_verify_target_detailed, resolve_and_verify_target_with_resolver, ResolvedTarget,
    SsrfResolveError,
};
