//! Ferry Router: pure-generic, zero-I/O, high-performance indexing and explainable routing engine.
//!
//! Shared across Ingress (`ferry-ingress`), Egress (`ferry-egress`), TLS SNI (`ferry-transport`),
//! and IP ACL / Trusted Proxy resolution (`ferry-plugin`):
//! - `DomainMatcher<T>`: reversed-label suffix Trie for exact, `*.domain.com`, and `*` domains (`O(labels)`)
//! - `PathRouter<T>`: segment/prefix Trie for exact and longest-prefix path matching (`O(path_len)`)
//! - `CidrMatcher<T>`: IPv4/IPv6 binary Radix Trie with Longest Prefix Match (`O(32)` / `O(128)`)
//! - `MatchTrace` / `TraceStep`: structured match explainability for simulators and diagnostics

pub mod cidr;
pub mod domain;
pub mod geo;
pub mod path;
pub mod trace;

pub use cidr::CidrMatcher;
pub use domain::DomainMatcher;
pub use geo::{country_to_region, GeoResolver};
pub use path::PathRouter;
pub use trace::{MatchOutcome, TraceStep};
