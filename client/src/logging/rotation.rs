//! Rotating JSONL writer, session UUID generation, timestamps, and secret redaction.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::Rng;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Version of the structured JSONL schema.
pub const SCHEMA_VERSION: u32 = 1;

/// Default maximum size of a single JSONL log file before rotation (5 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Default maximum number of rotated JSONL files retained per stream.
pub const DEFAULT_MAX_FILES: usize = 10;

/// Generate a random RFC 4122 UUID v4 session identifier without external UUID crates.
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 1
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Current UTC timestamp formatted as RFC 3339 (e.g. `2026-12-17T10:00:00Z`).
pub fn utc_timestamp_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Current UTC date `YYYY-MM-DD` for daily file naming.
pub fn utc_date_stamp() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    )
}

/// Redact sensitive key-value patterns (`token=`, `password=`, `secret=`, `authorization:`)
/// so credentials can never leak into local logs.
pub fn sanitize_secret_text(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let markers = ["token=", "password=", "secret=", "authorization:"];
    let mut result = input.to_string();
    for marker in markers {
        if let Some(idx) = lower.find(marker) {
            let value_start = idx + marker.len();
            if value_start <= result.len() {
                let tail = &result[value_start..];
                let end_rel = tail
                    .find(|c: char| c.is_whitespace() || c == '&' || c == ';' || c == ',')
                    .unwrap_or(tail.len());
                let mut redacted = String::with_capacity(result.len());
                redacted.push_str(&result[..value_start]);
                redacted.push_str("[REDACTED]");
                redacted.push_str(&result[value_start + end_rel..]);
                result = redacted;
            }
        }
    }
    result
}

/// Bounded, auto-rotating JSONL file writer.
#[derive(Debug, Clone)]
pub struct RotatingJsonlWriter {
    dir: PathBuf,
    prefix: String,
    max_bytes: u64,
    max_files: usize,
}

impl RotatingJsonlWriter {
    pub fn new(
        dir: impl Into<PathBuf>,
        prefix: impl Into<String>,
        max_bytes: u64,
        max_files: usize,
    ) -> Self {
        Self {
            dir: dir.into(),
            prefix: prefix.into(),
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn active_path(&self) -> PathBuf {
        self.dir
            .join(format!("{}-{}.jsonl", self.prefix, utc_date_stamp()))
    }

    /// Append one JSON line, rotating first if the active file would exceed `max_bytes`.
    pub fn write_line(&self, line: &str) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let path = self.active_path();
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len().saturating_add(line.len() as u64 + 1) > self.max_bytes {
                self.rotate(&path)?;
            }
        }
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        writeln!(file, "{line}")?;
        self.prune_old_files()?;
        Ok(())
    }

    fn rotate(&self, active: &Path) -> std::io::Result<()> {
        let ts = OffsetDateTime::now_utc().unix_timestamp_nanos();
        let rotated = self
            .dir
            .join(format!("{}-{}-{ts}.jsonl", self.prefix, utc_date_stamp()));
        fs::rename(active, rotated)?;
        Ok(())
    }

    fn prune_old_files(&self) -> std::io::Result<()> {
        let mut files: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(&self.prefix) && name.ends_with(".jsonl") {
                    let modified = entry
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    files.push((modified, path));
                }
            }
        }
        if files.len() <= self.max_files {
            return Ok(());
        }
        files.sort_by_key(|(mtime, _)| *mtime);
        let to_remove = files.len() - self.max_files;
        for (_, path) in files.into_iter().take(to_remove) {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_is_uuid_v4_format() {
        let id = generate_session_id();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
    }

    #[test]
    fn sanitize_redacts_secrets() {
        let s = sanitize_secret_text("connect proxy=1.2.3.4 token=abc123xyz&mode=fast");
        assert!(s.contains("token=[REDACTED]"));
        assert!(!s.contains("abc123xyz"));
    }

    #[test]
    fn writer_rotates_and_prunes_files() {
        let tmp = std::env::temp_dir().join(format!("ls-rot-{}", generate_session_id()));
        let writer = RotatingJsonlWriter::new(&tmp, "app", 1024, 3);
        let payload = "x".repeat(400);
        for _ in 0..12 {
            writer.write_line(&payload).expect("write");
        }
        let count = fs::read_dir(&tmp)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .count();
        assert!(count <= 3, "expected <= 3 files, got {count}");
        let _ = fs::remove_dir_all(&tmp);
    }
}
