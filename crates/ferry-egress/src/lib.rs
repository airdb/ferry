//! Ferry Egress Domain: HTTP CONNECT & forward proxy server, Proxy-Authorization,
//! target domain/port ACLs & Condition DSL policy engine, delegating outbound dialing
//! and anti-SSRF enforcement to `ferry-escaper`.

pub mod mitm;
pub mod policy;
pub mod server;

pub use ferry_escaper::{is_private_or_metadata_ip, resolve_and_verify_target, EgressEscaper};
pub use mitm::{CompiledEgressMitm, MitmDecision};
pub use policy::{
    CompiledEgressListener, CompiledEgressPolicy, CompiledEgressSnapshot, EgressSimulateRequest,
    EgressSimulateResult,
};
pub use server::EgressServer;
