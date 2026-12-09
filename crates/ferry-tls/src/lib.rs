//! Ferry Unified TLS, Local PKI, Certificate Lifecycle & mTLS Engine (`crates/ferry-tls`):
//! - **`keygen`**: zero-external-dependency pure-Rust RFC 5280 X.509v3 `LocalRootCa` & leaf certificate generator (`ring` ECDSA P-256).
//! - **`inspect`**: pure-Rust X.509 DER/PEM metadata & expiration countdown parser + Prometheus `ferry_tls_cert_*` metrics.
//! - **`acceptor`**: inbound Rustls dynamic `SniCertResolver`, `AutoTlsRuntime` (bounded 256-entry On-Demand SNI), `tls_min_version` (`1.2`/`1.3`), and inbound mTLS client certificate verification.
//! - **`connector`**: outbound `UpstreamTlsConnector` enabling `scheme = "https"` upstream pools, custom/system CA bundles, SNI derivation, and outbound mTLS.

pub mod acceptor;
pub mod connector;
pub mod inspect;
pub mod keygen;

pub use acceptor::{
    build_mitm_tls_acceptor, build_tls_acceptor, build_tls_acceptor_with_auto,
    extract_peer_cert_identity, AutoTlsRuntime, AutoTlsStatus, PeerCertIdentity, TlsInventory,
    MAX_DYNAMIC_SNI_CACHE,
};
pub use connector::{UpstreamTlsConnector, UpstreamTlsSpec};
pub use inspect::{
    inspect_der_cert, inspect_pem_bytes, inspect_pem_file, render_cert_prometheus, CertMetadata,
    EXPIRING_SOON_DAYS,
};
pub use keygen::{
    generate_self_signed_leaf, is_valid_sni_hostname, normalize_san_list, GeneratedCertBundle,
    LocalRootCa,
};
