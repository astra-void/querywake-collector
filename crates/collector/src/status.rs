//! Local status for operators: `collect` rewrites `status.json` in the spool
//! directory; `querywake status` reads it. Nothing here is sent anywhere.
//!
//! The file holds no connection string, token, endpoint, host, database,
//! collector or target name, and no query text: only versions, times, counts
//! and error categories, so it can be pasted into a support request.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FILE: &str = "status.json";
/// The running collector rewrites the file this often.
pub const EVERY_S: i64 = 30;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub protocol: String,
    pub pid: u32,
    pub running: bool,
    pub started_at: i64,
    pub written_at: i64,
    pub postgres_connected: bool,
    pub open_connections: u64,
    /// Newest successful collection of any category (unix seconds).
    pub last_collection_at: Option<i64>,
    /// Newest batch the cloud acknowledged as committed.
    pub last_accepted_at: Option<i64>,
    pub backlog_segments: u64,
    pub backlog_bytes: u64,
    pub max_spool_bytes: u64,
    pub upload_consecutive_failures: u64,
    /// Category of the last failed upload; cleared by the next success.
    pub last_upload_error: Option<String>,
    /// When the uploader retries after a backoff or pause (unix seconds).
    /// After a long outage this can be up to `max_backoff` away even though
    /// the cloud is reachable again; the spooled backlog is sent then.
    #[serde(default)]
    pub next_upload_at: Option<i64>,
    /// Since this process started.
    pub accepted_batches: u64,
    pub overflow_dropped_batches: u64,
    pub dead_lettered_batches: u64,
    pub backpressure_dropped_batches: u64,
    pub deadline_exceeded: u64,
    pub rss_bytes: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
}

pub fn path(spool_dir: &Path) -> PathBuf {
    spool_dir.join(FILE)
}

/// Atomic replace (write, fsync, rename), mode 0600.
pub fn write(spool_dir: &Path, s: &Status) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = spool_dir.join(".status.json.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(s).map_err(std::io::Error::other)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path(spool_dir))
}

pub fn read(spool_dir: &Path) -> std::io::Result<Status> {
    serde_json::from_slice(&std::fs::read(path(spool_dir))?).map_err(std::io::Error::other)
}

/// (current, peak) resident memory from /proc; `None` elsewhere.
pub fn rss() -> (Option<u64>, Option<u64>) {
    let Ok(s) = std::fs::read_to_string("/proc/self/status") else { return (None, None) };
    let kb = |key: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
            .map(|v| v.saturating_mul(1024))
    };
    (kb("VmRSS:"), kb("VmHWM:"))
}

/// Problems an operator should act on, as stable categories.
pub fn problems(s: &Status, now: i64) -> Vec<&'static str> {
    let mut p = Vec::new();
    let age = |t: i64| now.saturating_sub(t);
    if !s.running || age(s.written_at) > EVERY_S.saturating_mul(4) {
        p.push("collector_not_running");
        return p;
    }
    if !s.postgres_connected {
        p.push("postgres_disconnected");
    }
    // Ten minutes covers the slowest default cadence (5 min) with margin.
    let since = s.last_collection_at.unwrap_or(s.started_at);
    if age(since) > 600 {
        p.push("no_recent_collection");
    }
    if s.last_upload_error.is_some() {
        p.push("upload_failing");
    }
    if s.overflow_dropped_batches > 0 || s.dead_lettered_batches > 0 || s.backpressure_dropped_batches > 0 {
        p.push("telemetry_dropped");
    }
    if s.max_spool_bytes > 0 && s.backlog_bytes > (s.max_spool_bytes / 5).saturating_mul(4) {
        p.push("spool_nearly_full");
    }
    p
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn healthy(now: i64) -> Status {
        Status {
            running: true,
            started_at: now - 3600,
            written_at: now - 10,
            postgres_connected: true,
            last_collection_at: Some(now - 20),
            last_accepted_at: Some(now - 20),
            max_spool_bytes: 1000,
            ..Status::default()
        }
    }

    #[test]
    fn status_problems_are_specific() {
        let now = 1_000_000;
        assert!(problems(&healthy(now), now).is_empty());
        assert_eq!(problems(&Status { written_at: now - 600, ..healthy(now) }, now), ["collector_not_running"]);
        assert_eq!(problems(&Status { running: false, ..healthy(now) }, now), ["collector_not_running"]);
        let s = Status {
            postgres_connected: false,
            last_collection_at: Some(now - 900),
            last_upload_error: Some("upload_authentication".into()),
            overflow_dropped_batches: 1,
            backlog_bytes: 900,
            ..healthy(now)
        };
        assert_eq!(
            problems(&s, now),
            ["postgres_disconnected", "no_recent_collection", "upload_failing", "telemetry_dropped", "spool_nearly_full"]
        );
        // A fresh start has not collected yet; that is not a problem for ten minutes.
        assert!(problems(&Status { started_at: now - 30, last_collection_at: None, ..healthy(now) }, now).is_empty());
    }

    #[test]
    fn status_file_round_trips_privately() {
        let d = std::env::temp_dir().join(format!("qw-status-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let s = Status { version: "0.3.0".into(), last_upload_error: Some("upload_network".into()), ..healthy(5) };
        write(&d, &s).unwrap();
        assert_eq!(read(&d).unwrap(), s);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path(&d)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
