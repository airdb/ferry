//! Ferry Multi-Layer Passive Traffic & Device Fingerprinting Engine (`ferry-fingerprint`):
//! - **TLS `ClientHello` (`JA3` + `JA4`)**: zero-copy pre-TLS byte inspection (`PrefixedStream`)
//!   that extracts full raw cipher suites, extensions, GREASE, curves, signature algorithms, SNI, and ALPN
//!   for both Ingress HTTPS listeners and Egress `HTTPS CONNECT` tunnels (zero MITM decryption!).
//! - **HTTP Client Stack (`JA4H`)**: wire-ordered HTTP header & cookie-name fingerprinting resilient
//!   to IP rotation and spoofed `User-Agent` strings.
//! - **Device Classification & Cross-Layer Spoof Detection**: flags `ua_tls_mismatch` (script TLS stack
//!   claiming Chrome/Safari UA), `sec_ch_mismatch`, `domain_fronting` (`TLS SNI != HTTP Host`), and `direct_ip_tls`.

pub mod classify;
pub mod http_fp;
pub mod md5;
pub mod peeker;
pub mod stats;
pub mod tls;

pub use classify::{evaluate_client_fingerprint, sanitize_and_inject_fp_headers};
pub use http_fp::compute_ja4h;
pub use md5::{md5_hex, sha256_hex12};
pub use peeker::{peek_tls_client_hello, PrefixedStream};
pub use stats::{FingerprintStatsSnapshot, FpStatsHub, TopFingerprintEntry};
pub use tls::{build_synthetic_client_hello, is_grease, parse_tls_client_hello, TlsFingerprint};
