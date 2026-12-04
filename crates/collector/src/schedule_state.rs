//! Last collection time per category, kept across restarts.
//!
//! Ingestion refuses a sample of a category that arrives closer to the
//! previous accepted one than the plan's minimum interval (`interval_policy`).
//! A restarted collector used to sample every category at once, so a restart
//! less than one interval after the last sample produced rejected batches: a
//! warning in the console, and data the collector counted as lost.
//!
//! The collector records, in the spool directory, when it last collected each
//! category, and on start waits out the rest of the interval. A fresh install
//! (no file) samples immediately, so onboarding is not delayed. The file is
//! tiny, written atomically (temporary file, then rename), and holds no
//! telemetry. A missing, unreadable or future-dated entry is ignored: the
//! worst case is the old behaviour.

use querywake_protocol::Category;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;

/// File name of the schedule state in the spool directory.
pub const FILE: &str = "schedule-state.json";

#[derive(Debug)]
pub struct ScheduleState {
    path: Option<PathBuf>,
    last: Mutex<BTreeMap<String, i64>>,
}

impl ScheduleState {
    /// Loads the state from `dir` (the spool directory), or starts empty.
    /// `None`: no persistence (file output mode).
    pub fn load(dir: Option<&Path>) -> Self {
        let path = dir.map(|d| d.join(FILE));
        let last = path
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, i64>>(&b).ok())
            .unwrap_or_default();
        ScheduleState { path, last: Mutex::new(last) }
    }

    /// How long `category` must still wait before its first sample after a
    /// start, given its `period`. Zero when there is no record.
    pub fn initial_delay(&self, category: Category, period: Duration, now: OffsetDateTime) -> Duration {
        let Ok(map) = self.last.lock() else { return Duration::ZERO };
        let Some(&ms) = map.get(category.as_str()) else { return Duration::ZERO };
        let Ok(last) = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms).saturating_mul(1_000_000)) else {
            return Duration::ZERO;
        };
        // Clock moved back: do not stall collection.
        let Some(ns) = now.unix_timestamp_nanos().checked_sub(last.unix_timestamp_nanos()) else { return Duration::ZERO };
        let Ok(ns) = u64::try_from(ns) else { return Duration::ZERO };
        period.saturating_sub(Duration::from_nanos(ns))
    }

    /// Records a sample of `category` taken at `at`, and persists the state.
    pub fn record(&self, category: Category, at: OffsetDateTime) {
        let ms = i64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX);
        let Ok(mut map) = self.last.lock() else { return };
        map.insert(category.as_str().to_string(), ms);
        let Some(path) = self.path.as_deref() else { return };
        let Ok(bytes) = serde_json::to_vec(&*map) else { return };
        let tmp = path.with_extension("json.tmp");
        // Best effort: failing to persist only restores the old behaviour.
        if std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path)).is_err() {
            tracing::debug!("could not persist the collection schedule state");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restart_waits_out_the_rest_of_the_interval_and_a_fresh_start_does_not() {
        let dir = std::env::temp_dir().join(format!("qw-sched-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let period = Duration::from_secs(15);
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap_or(OffsetDateTime::UNIX_EPOCH);

        let fresh = ScheduleState::load(Some(&dir));
        assert_eq!(fresh.initial_delay(Category::Statements, period, t0), Duration::ZERO);
        fresh.record(Category::Statements, t0);

        // A new process 6 s later waits 9 s; another category is not delayed.
        let restarted = ScheduleState::load(Some(&dir));
        let now = t0 + time::Duration::seconds(6);
        assert_eq!(restarted.initial_delay(Category::Statements, period, now), Duration::from_secs(9));
        assert_eq!(restarted.initial_delay(Category::Activity, period, now), Duration::ZERO);
        // Long after, or with the clock moved back: no delay.
        assert_eq!(restarted.initial_delay(Category::Statements, period, t0 + time::Duration::minutes(5)), Duration::ZERO);
        assert_eq!(restarted.initial_delay(Category::Statements, period, t0 - time::Duration::minutes(5)), Duration::ZERO);

        // A corrupt file is ignored.
        let _ = std::fs::write(dir.join(FILE), b"not json");
        assert_eq!(ScheduleState::load(Some(&dir)).initial_delay(Category::Statements, period, now), Duration::ZERO);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
