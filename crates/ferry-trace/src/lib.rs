//! Ferry Observability, Multi-Hop Tracing & Flight Recorder Engine (`ferry-trace`):
//! - **`FlightRecorder`**: bounded in-memory ring buffer with dual `request_id` / `trace_id` indexing
//!   and zero-lock fast path for healthy 2xx/3xx requests.
//! - **`TraceContext` & `XRayVerifier`**: W3C `traceparent` child-span derivation, `X-Ferry-Hop` / `X-Ferry-Via`
//!   loop detection (`508 Loop Detected`), and trusted-CIDR / HMAC-SHA256 `X-Ferry-Trace` X-Ray guard.
//! - **Open Standard Headers**: multi-hop appendable RFC 9209 `Proxy-Status` and W3C `Server-Timing`.

pub mod context;
pub mod headers;
pub mod recorder;

pub use context::{
    parse_plain_xray_level, sign_xray_token, sign_xray_token_with_level, TraceContext,
    XRayVerifier, DEFAULT_MAX_HOPS, DEFAULT_XRAY_CLOCK_SKEW_SECS,
};
pub use headers::{
    format_match_steps_compact, format_proxy_status, format_proxy_status_scoped,
    format_server_timing, format_server_timing_with_desc, redact_header_map, rfc9209_error_token,
    sanitize_header_val, ProxyStatusMode,
};
pub use recorder::{
    convert_trace_steps, DomainTraceDetail, FlightRecorder, MatchStepRecord, ReasonCountRow,
    RequestTimeline, RequestTrace, StageOutcome, StageSpan, TapFilter, TapSubscription,
    UpstreamAttemptRecord, DEFAULT_FLIGHT_RECORDER_MAX_ENTRIES, DEFAULT_SLOW_THRESHOLD_MS,
};
