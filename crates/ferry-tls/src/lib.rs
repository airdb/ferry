//! Ferry Unified TLS, Local PKI, Certificate Lifecycle, Keyless SSL & Fake Cert Agent (`crates/ferry-tls`):
//! - **`keygen`**: zero-external-dependency pure-Rust RFC 5280 X.509v3 `LocalRootCa` & leaf certificate generator (`ring` ECDSA P-256).
//! - **`fake_cert_gen`**: pure-Rust fake leaf generator, signing guardrails, and framed wire protocol (RFC 21).
//! - **`cert_agent`**: dual-mode async `CertIssuer` (`in_process` / `remote` `ferry-fcgen`) with bounded TTL cache & `Singleflight` (RFC 21).
//! - **`keyless`**: Ingress Keyless SSL `KeylessSigningKey`, mTLS/UDS client, and `KeylessServerEngine` with Anti-Oracle guardrails (RFC 22).
//! - **`inspect`**: pure-Rust X.509 DER/PEM metadata & expiration countdown parser + Prometheus `ferry_tls_cert_*` metrics.
//! - **`acceptor`**: inbound Rustls dynamic `SniCertResolver`, `AutoTlsRuntime`, Keyless SSL support, `tls_min_version`, and inbound mTLS.
//! - **`connector`**: outbound `UpstreamTlsConnector` enabling `scheme = "https"` upstream pools, custom/system CA bundles, SNI derivation, and outbound mTLS.

pub mod acceptor;
pub mod cert_agent;
pub mod connector;
pub mod fake_cert_gen;
pub mod inspect;
pub mod keyless;
pub mod keygen;

pub use acceptor::{
    build_mitm_tls_acceptor, build_mitm_tls_acceptor_for_cert, build_tls_acceptor,
    build_tls_acceptor_with_auto, build_tls_acceptor_with_keyless, extract_peer_cert_identity,
    AutoTlsRuntime, AutoTlsStatus, PeerCertIdentity, TlsInventory, MAX_DYNAMIC_SNI_CACHE,
};
pub use cert_agent::{
    CertAgent, CertAgentError, CertIssuer, InProcessIssuer, IssuedLeafCert, RemoteFcgenIssuer,
};
pub use connector::{UpstreamTlsConnector, UpstreamTlsSpec};
pub use fake_cert_gen::{
    read_framed_json, write_framed_json, FakeCertGenerator, FakeCertPolicy, FcgenError,
    FcgenIssuedBundle, FcgenSignRequest, FcgenSignResponse, MAX_WIRE_FRAME_BYTES,
};
pub use inspect::{
    inspect_der_cert, inspect_pem_bytes, inspect_pem_file, render_cert_prometheus, CertMetadata,
    EXPIRING_SOON_DAYS,
};
pub use keyless::{
    load_keyless_certified_key, scheme_to_str, str_to_scheme, KeylessClient, KeylessSecurityPolicy,
    KeylessServerEngine, KeylessSignRequest, KeylessSignResponse, KeylessSigningKey,
    TLS13_SERVER_CERT_VERIFY_PREFIX,
};
pub use keygen::{
    generate_self_signed_leaf, is_valid_sni_hostname, normalize_san_list, GeneratedCertBundle,
    LocalRootCa,
};
