//! Stream 1: Application & system resource logging (`logs/application/`).

use std::path::PathBuf;
use std::time::Instant;

use serde::Serialize;

use super::rotation::{
    sanitize_secret_text, utc_timestamp_rfc3339, RotatingJsonlWriter, SCHEMA_VERSION,
};
use crate::app::lifecycle::{BUILD_COMMIT, BUILD_VERSION};

/// Static host & application identity.
#[derive(Debug, Clone, Serialize)]
pub struct SystemInfo {
    pub os: String,
    pub arch: String,
    pub app_version: String,
    pub build_commit: String,
    pub pid: u32,
}

impl SystemInfo {
    pub fn collect() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            app_version: BUILD_VERSION.to_string(),
            build_commit: BUILD_COMMIT.to_string(),
            pid: std::process::id(),
        }
    }
}

/// Lightweight resource snapshot (opt-out capable, zero heavy external crates).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ResourceSnapshot {
    pub uptime_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_kb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_count: Option<u32>,
}

/// Closed set of application lifecycle events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEventKind {
    AppStart,
    AppStop,
    Connect,
    Disconnect,
    ConfigChange,
    RouteSelect,
    ServerSwitch,
    OperationError,
    OperationLatency,
    ResourceSample,
}

#[derive(Debug, Serialize)]
struct AppLogRecord<'a> {
    schema_version: u32,
    timestamp: String,
    session_id: &'a str,
    event: AppEventKind,
    system: &'a SystemInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<ResourceSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

/// Dedicated logger for application lifecycle and host resource metrics.
pub struct AppLogger {
    session_id: String,
    started_at: Instant,
    system: SystemInfo,
    enabled: bool,
    collect_resources: bool,
    writer: RotatingJsonlWriter,
}

impl AppLogger {
    pub fn new(
        base_dir: impl Into<PathBuf>,
        session_id: String,
        enabled: bool,
        collect_resources: bool,
        max_file_bytes: u64,
        max_files: usize,
    ) -> Self {
        let dir = base_dir.into().join("application");
        Self {
            session_id,
            started_at: Instant::now(),
            system: SystemInfo::collect(),
            enabled,
            collect_resources,
            writer: RotatingJsonlWriter::new(dir, "app", max_file_bytes, max_files),
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Record one structured application event. Secrets in `detail` are redacted.
    pub fn record(&self, event: AppEventKind, detail: Option<&str>, duration_ms: Option<u64>) {
        if !self.enabled {
            return;
        }
        let resources = if self.collect_resources {
            Some(ResourceSnapshot {
                uptime_secs: self.started_at.elapsed().as_secs(),
                rss_kb: collect_process_rss_kb(),
                thread_count: None,
            })
        } else {
            None
        };
        let record = AppLogRecord {
            schema_version: SCHEMA_VERSION,
            timestamp: utc_timestamp_rfc3339(),
            session_id: &self.session_id,
            event,
            system: &self.system,
            resources,
            duration_ms,
            detail: detail.map(sanitize_secret_text),
        };
        if let Ok(line) = serde_json::to_string(&record) {
            let _ = self.writer.write_line(&line);
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_process_rss_kb() -> Option<u64> {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmemcounters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut counters = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters as *mut ProcessMemoryCounters,
            counters.cb,
        )
    };
    if ok != 0 {
        Some((counters.working_set_size / 1024) as u64)
    } else {
        None
    }
}

#[cfg(not(target_os = "windows"))]
fn collect_process_rss_kb() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::rotation::generate_session_id;

    #[test]
    fn writes_sanitized_app_log_record() {
        let tmp = std::env::temp_dir().join(format!("ls-app-{}", generate_session_id()));
        let sid = generate_session_id();
        let logger = AppLogger::new(&tmp, sid.clone(), true, true, 1024 * 64, 3);
        logger.record(
            AppEventKind::AppStart,
            Some("started with token=supersecret"),
            Some(12),
        );

        let app_dir = tmp.join("application");
        let entries: Vec<_> = std::fs::read_dir(&app_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);
        let content = std::fs::read_to_string(entries[0].path()).unwrap();
        assert!(content.contains(&sid));
        assert!(content.contains("\"schema_version\":1"));
        assert!(content.contains("token=[REDACTED]"));
        assert!(!content.contains("supersecret"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
