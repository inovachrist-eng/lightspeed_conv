#![allow(unused_imports)]
//! Dual-stream structured local logging and network telemetry.
//!
//! Two independent JSONL streams with versioned schemas (`schema_version: 1`):
//! - `logs/application/` — system info, process resource snapshots, lifecycle events.
//! - `logs/network/` — per-session route tests, RTT percentiles (min/avg/median/P90/P95/max),
//!   jitter, packet loss, route switches, and before/after comparisons.

pub mod app_metrics;
pub mod net_telemetry;
pub mod rotation;

pub use app_metrics::{AppEventKind, AppLogger, ResourceSnapshot, SystemInfo};
pub use net_telemetry::{
    export_logs_bundle, BeforeAfterComparison, ExportSummary, NetTelemetryLogger, NetworkEventKind,
    NetworkTelemetryRecord, RouteStatusLabel, RttSummary,
};
pub use rotation::{
    generate_session_id, sanitize_secret_text, utc_timestamp_rfc3339, RotatingJsonlWriter,
    SCHEMA_VERSION,
};
