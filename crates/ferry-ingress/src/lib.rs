//! Ferry Ingress Domain (symmetric to `ferry-egress`):
//! - Reverse proxy / CDN / API Gateway runtime built on top of `ferry-upstream`
//! - Multi-tenant (Host/VIP) isolation, fast route matching + Condition DSL
//! - Ordered `HttpPlugin` pipeline, buffered vs streaming (SSE) mode, async mirror, custom fallback
//! - Zero-downtime `ArcSwap` snapshot hot reload & active upstream health checkers

pub mod server;
pub mod snapshot;

pub use ferry_upstream::{SelectedPeer, StaticFsUpstream, Upstream, UpstreamPool};
pub use server::IngressServer;
pub use snapshot::{
    CompiledIngressSnapshot, CompiledRoute, CompiledTenant, SimulateRequest, SimulateResult,
};
