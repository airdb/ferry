//! Ferry Compliance Audit & Egress Telemetry Module (`ferry-audit`):
//! - **Ingress Upstream Audit**: triggered automatically whenever Ingress traffic enters an
//!   `Upstream::Pool` (supports PII/Header redaction, SHA-256 tamper-evident hash chain,
//!   and optional external RFC 3507 ICAP `REQMOD` inspection with `fail_open`/`fail_closed`).
//! - **Egress Departure Accounting**: triggered automatically whenever Egress traffic leaves
//!   via `ferry-escaper`, aggregating real-time per-destination, per-escaper, per-user, and
//!   per-country request & byte statistics plus tamper-evident departure logs.

pub mod chain;
pub mod dlp;
pub mod engine;
pub mod icap;

pub use chain::{AuditRecord, AuditSink};
pub use dlp::{DlpFinding, DlpMode, DlpScanOutcome, DlpScanner, DlpSpec};
pub use engine::{
    AuditDecision, AuditEngine, AuditSpec, AuditStats, DimensionStat, FailMode,
};
pub use icap::{IcapClient, IcapConfig, IcapVerdict};
