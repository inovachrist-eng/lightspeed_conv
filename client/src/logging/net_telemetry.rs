//! Stream 2: Structured network telemetry (`logs/network/`) and export helper.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::rotation::{utc_timestamp_rfc3339, RotatingJsonlWriter, SCHEMA_VERSION};

/// Aggregated RTT distribution in milliseconds.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RttSummary {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub median_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
}

impl RttSummary {
    /// Compute min, avg, median, P90, P95 and max from RTT samples in microseconds.
    pub fn from_samples_us(samples_us: &[u64]) -> Option<Self> {
        if samples_us.is_empty() {
            return None;
        }
        let mut sorted: Vec<f64> = samples_us.iter().map(|&us| us as f64 / 1000.0).collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let sum: f64 = sorted.iter().sum();
        let avg_ms = sum / sorted.len() as f64;
        Some(Self {
            min_ms: sorted[0],
            avg_ms,
            median_ms: percentile(&sorted, 50.0),
            p90_ms: percentile(&sorted, 90.0),
            p95_ms: percentile(&sorted, 95.0),
            max_ms: *sorted.last().unwrap_or(&0.0),
        })
    }
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Before/after comparison between direct and relayed paths.
#[derive(Debug, Clone, Serialize)]
pub struct BeforeAfterComparison {
    pub direct_rtt_ms: f64,
    pub optimized_rtt_ms: f64,
    pub direct_jitter_ms: f64,
    pub optimized_jitter_ms: f64,
    pub direct_loss_pct: f64,
    pub optimized_loss_pct: f64,
    pub verified_improvement: bool,
}

/// Network telemetry event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEventKind {
    RouteTest,
    ConnectFailure,
    RouteSwitch,
    Disconnect,
    BeforeAfterComparison,
}

/// Qualitative route status label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteStatusLabel {
    Optimal,
    Stable,
    Degraded,
    Unstable,
    Unreachable,
}

/// Versioned JSONL record for `logs/network/`.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkTelemetryRecord {
    pub schema_version: u32,
    pub timestamp: String,
    pub session_id: String,
    pub event: NetworkEventKind,
    pub destination: String,
    pub server_tested: String,
    pub route_used: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt: Option<RttSummary>,
    pub jitter_ms: f64,
    pub packet_loss_percent: f64,
    pub test_duration_ms: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_time_ms: Option<u64>,
    pub route_status: RouteStatusLabel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<BeforeAfterComparison>,
}

/// Dedicated logger for network telemetry (`logs/network/`).
pub struct NetTelemetryLogger {
    session_id: String,
    enabled: bool,
    writer: RotatingJsonlWriter,
}

impl NetTelemetryLogger {
    pub fn new(
        base_dir: impl Into<PathBuf>,
        session_id: String,
        enabled: bool,
        max_file_bytes: u64,
        max_files: usize,
    ) -> Self {
        let dir = base_dir.into().join("network");
        Self {
            session_id,
            enabled,
            writer: RotatingJsonlWriter::new(dir, "net", max_file_bytes, max_files),
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn record(&self, mut record: NetworkTelemetryRecord) {
        if !self.enabled {
            return;
        }
        record.schema_version = SCHEMA_VERSION;
        if record.timestamp.is_empty() {
            record.timestamp = utc_timestamp_rfc3339();
        }
        if record.session_id.is_empty() {
            record.session_id = self.session_id.clone();
        }
        if let Ok(line) = serde_json::to_string(&record) {
            let _ = self.writer.write_line(&line);
        }
    }
}

/// Summary returned by [`export_logs_bundle`].
#[derive(Debug, Clone, Serialize)]
pub struct ExportSummary {
    pub app_records: usize,
    pub network_records: usize,
    pub output_path: String,
}

/// Export all JSONL records from `logs/application/` and `logs/network/` into one
/// structured JSON bundle for offline comparative analysis.
pub fn export_logs_bundle(logs_root: &Path, output_json: &Path) -> anyhow::Result<ExportSummary> {
    let app_records = read_jsonl_dir(&logs_root.join("application"))?;
    let network_records = read_jsonl_dir(&logs_root.join("network"))?;

    let bundle = serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "exported_at": utc_timestamp_rfc3339(),
        "application_events": app_records,
        "network_events": network_records,
    });

    if let Some(parent) = output_json.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_json, serde_json::to_string_pretty(&bundle)?)?;

    Ok(ExportSummary {
        app_records: bundle["application_events"]
            .as_array()
            .map_or(0, std::vec::Vec::len),
        network_records: bundle["network_events"]
            .as_array()
            .map_or(0, std::vec::Vec::len),
        output_path: output_json.display().to_string(),
    })
}

fn read_jsonl_dir(dir: &Path) -> anyhow::Result<Vec<serde_json::Value>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
            let content = fs::read_to_string(&path)?;
            for line in content.lines() {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                    records.push(val);
                }
            }
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::rotation::generate_session_id;

    #[test]
    fn rtt_summary_computes_percentiles() {
        let samples = [20_000, 30_000, 40_000, 50_000, 100_000];
        let s = RttSummary::from_samples_us(&samples).unwrap();
        assert!((s.min_ms - 20.0).abs() < 0.01);
        assert!((s.median_ms - 40.0).abs() < 0.01);
        assert!((s.max_ms - 100.0).abs() < 0.01);
        assert!(s.p95_ms >= s.p90_ms);
    }

    #[test]
    fn net_logger_writes_and_exports_bundle() {
        let tmp = std::env::temp_dir().join(format!("ls-net-{}", generate_session_id()));
        let sid = generate_session_id();
        let logger = NetTelemetryLogger::new(&tmp, sid.clone(), true, 1024 * 64, 3);
        logger.record(NetworkTelemetryRecord {
            schema_version: SCHEMA_VERSION,
            timestamp: String::new(),
            session_id: String::new(),
            event: NetworkEventKind::RouteTest,
            destination: "fortnite_eu".into(),
            server_tested: "52.94.17.10:9001".into(),
            route_used: "relay-fra-1".into(),
            protocol: "UDP".into(),
            rtt: RttSummary::from_samples_us(&[25_000, 35_000, 42_000, 73_000, 85_000]),
            jitter_ms: 8.0,
            packet_loss_percent: 2.5,
            test_duration_ms: 1200,
            packets_sent: 20,
            packets_received: 19,
            connect_time_ms: Some(45),
            route_status: RouteStatusLabel::Unstable,
            comparison: None,
        });

        let out = tmp.join("export.json");
        let summary = export_logs_bundle(&tmp, &out).unwrap();
        assert_eq!(summary.network_records, 1);
        assert!(out.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
