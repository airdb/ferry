//! Ferry Unified Runtime Orchestrator:
//! Assembles `ferry-ingress` (Ingress + `ferry-upstream`), `ferry-egress` (Egress + `ferry-escaper`),
//! dual-domain `ArcSwap` hot reload, and the embedded Admin Dashboard & Prometheus `/metrics` server.

pub mod admin;
pub mod engine;
pub mod rbac;

pub use engine::FerryEngine;
pub use rbac::{AdminPrincipal, AdminRbac, AdminRole, AuthVerdict};
pub use ferry_egress::{CompiledEgressSnapshot, EgressServer};
pub use ferry_ingress::{
    CompiledIngressSnapshot, CompiledIngressSnapshot as CompiledSnapshot, IngressServer,
    SimulateRequest, SimulateResult,
};
