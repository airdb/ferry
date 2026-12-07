//! Ferry WAF Engine:
//! - Tier 1 (Fast Path): O(1) temporary IP ban cache with automatic TTL expiry
//! - Tier 2 (OWASP CRS Semantic Rules): SQLi, XSS, Path Traversal/LFI, RCE, Scanner/Sensitive Probe
//!   with anomaly scoring (CRS v4 semantics) and zero-ReDoS linear-time regex
//! - Actions: `block` (403), `log_only` (shadow observation), `challenge` (JS cookie challenge)
//! - Privilege-separated `FirewallClient` over Unix Domain Socket (`/run/ferry/fw.sock`) to `ferry-fw`

pub mod engine;
pub mod fw_client;
pub mod rules;

pub use engine::{WafAction, WafDecision, WafEngine, WafMode, WafSpec};
pub use fw_client::{BanEntry, FirewallClient};
pub use rules::{RuleCategory, RuleHit, WafRule};
