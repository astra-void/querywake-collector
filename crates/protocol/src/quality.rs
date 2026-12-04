//! Data quality metadata attached to every batch.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// How complete a sample is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    /// Every row the source exposes to this role was read.
    Complete,
    /// Some rows or sub-sources are missing (see flags).
    Partial,
}

/// Coarse error classification. Server error *messages* are never exported:
/// they can embed relation names, literals or role names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum ErrorClass {
    Timeout,
    PermissionDenied,
    ObjectMissing,
    ConnectionLost,
    /// A server error with its SQLSTATE code (codes contain no user data).
    Server {
        sqlstate: String,
    },
    Decode,
    Other,
}

/// Whether counters were preserved across a detected server restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartContinuity {
    /// Evidence shows counters survived (clean shutdown persisted them).
    Preserved,
    /// Evidence shows counters were discarded (crash recovery or reset).
    Reset,
    /// No reliable evidence either way; deltas across the restart were dropped.
    Unverifiable,
}

/// A data-quality observation. Flags are additive and never silently dropped.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "flag", rename_all = "snake_case")]
pub enum QualityFlag {
    /// No previous sample in the same epoch: cumulative values were recorded as
    /// the baseline but no interval statistics could be derived.
    FirstSample,
    /// The source identity changed (cluster, major version or database OID).
    /// All prior state was discarded.
    SourceChanged { reason: String },
    /// `pg_postmaster_start_time()` changed between samples.
    ServerRestarted {
        #[serde(with = "time::serde::rfc3339")]
        previous_start: OffsetDateTime,
        #[serde(with = "time::serde::rfc3339")]
        current_start: OffsetDateTime,
        continuity: RestartContinuity,
    },
    /// A server-reported statistics reset was observed for `scope`.
    StatsReset {
        scope: String,
        #[serde(with = "time::serde::rfc3339::option")]
        reset_at: Option<OffsetDateTime>,
    },
    /// Some entries' cumulative counters decreased (individual reset, eviction
    /// and re-creation, or crash). Their interval values were not emitted.
    CounterRegression { entries: u32 },
    /// `pg_stat_statements_info.dealloc` increased: entries were evicted during
    /// the interval. Without per-entry `stats_since` (PostgreSQL < 17) an evicted
    /// entry that was re-created and grew past its old value is undetectable.
    EvictionsDuringInterval { deallocations: u64, per_entry_verification: bool },
    /// More rows existed than the configured limit; only `limit` were read.
    Truncated { limit: u32 },
    /// A sub-query of this category failed; the rest of the sample is valid.
    PartialFailure { component: String, error: crate::quality::ErrorClass },
    /// Rows hidden or anonymised by PostgreSQL due to insufficient privileges.
    PrivilegeLimited { hidden_rows: u32 },
    /// The interval length differs from the schedule by more than 50%.
    IntervalIrregular { expected_ms: u64, actual_ms: u64 },
    /// The server clock moved backwards between samples; deltas were dropped.
    ClockAnomaly,
    /// Scheduled cycles were skipped (overrun, backpressure or disconnection).
    MissedCycles { count: u64 },
    /// A timing column exists but the controlling setting is off, so its values
    /// were withheld rather than reported as zero.
    SettingDisabled { setting: String },
}

/// Data quality summary for a batch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DataQuality {
    pub completeness: Completeness,
    pub flags: Vec<QualityFlag>,
}

impl DataQuality {
    pub fn complete() -> Self {
        DataQuality { completeness: Completeness::Complete, flags: Vec::new() }
    }

    pub fn push(&mut self, flag: QualityFlag) {
        if matches!(flag, QualityFlag::Truncated { .. } | QualityFlag::PartialFailure { .. } | QualityFlag::PrivilegeLimited { .. }) {
            self.completeness = Completeness::Partial;
        }
        self.flags.push(flag);
    }

    pub fn has(&self, pred: impl Fn(&QualityFlag) -> bool) -> bool {
        self.flags.iter().any(pred)
    }
}
