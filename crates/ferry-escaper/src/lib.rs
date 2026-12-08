//! Ferry Egress Escaper domain (inspired by VEY/G3 Escaper):
//! - `Direct` outbound with optional source `bind_ip` (multi-IP egress pool)
//! - `ProxyChain` multi-hop HTTP CONNECT parent proxy chaining
//! - `Deny` explicit policy block
//! - Anti-SSRF DNS resolution & private/metadata IP filter

pub mod escaper;
pub mod ssrf;

pub use escaper::{ConnectTraceMeta, EgressEscaper, EscaperDialError, EscaperDialOutcome};
pub use ssrf::{
    is_private_or_metadata_ip, resolve_and_verify_target, resolve_and_verify_target_detailed,
    ResolvedTarget, SsrfResolveError,
};
