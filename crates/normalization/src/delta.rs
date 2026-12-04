//! Checked arithmetic on cumulative counters.
//!
//! PostgreSQL statistics are cumulative and only ever increase between resets.
//! The interval value of a counter is `current - previous`. A decrease is never
//! clamped to zero or wrapped: it is evidence of a reset/discontinuity and is
//! reported as [`DeltaError::Regressed`] so that the caller can drop the row.

use querywake_protocol::Millis;
use querywake_protocol::metrics::{
    CheckpointCounters, DatabaseCounters, IndexCounters, IoCounters, StatementCounters, TableCounters, WalCounters,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaError {
    /// The current cumulative value is smaller than the previous one.
    Regressed,
    /// The difference cannot be represented (non-finite float).
    Invalid,
}

/// A single cumulative quantity.
pub trait Monotonic: Sized {
    fn delta(cur: &Self, prev: &Self) -> Result<Self, DeltaError>;
    fn is_zero(&self) -> bool;
}

impl Monotonic for u64 {
    fn delta(cur: &Self, prev: &Self) -> Result<Self, DeltaError> {
        cur.checked_sub(*prev).ok_or(DeltaError::Regressed)
    }
    fn is_zero(&self) -> bool {
        *self == 0
    }
}

impl Monotonic for Millis {
    fn delta(cur: &Self, prev: &Self) -> Result<Self, DeltaError> {
        // Summing non-negative doubles with round-to-nearest never decreases the
        // sum, so any decrease is a genuine reset, not rounding noise.
        if cur.get() < prev.get() {
            return Err(DeltaError::Regressed);
        }
        Millis::new(cur.get() - prev.get()).map_err(|_| DeltaError::Invalid)
    }
    fn is_zero(&self) -> bool {
        self.get() == 0.0
    }
}

/// Optional quantities: a delta exists only when both endpoints are available.
/// An availability change (e.g. `track_io_timing` toggled) yields `None`, never
/// a fabricated value and never a reset.
impl<T: Monotonic> Monotonic for Option<T> {
    fn delta(cur: &Self, prev: &Self) -> Result<Self, DeltaError> {
        match (cur, prev) {
            (Some(c), Some(p)) => T::delta(c, p).map(Some),
            _ => Ok(None),
        }
    }
    fn is_zero(&self) -> bool {
        self.as_ref().is_none_or(T::is_zero)
    }
}

/// A struct of cumulative counters.
pub trait CounterSet: Sized + Clone {
    /// Field-wise delta. Any regressed field makes the whole set regressed:
    /// a partial reset cannot be trusted for the remaining fields either.
    fn delta(&self, prev: &Self) -> Result<Self, DeltaError>;
    fn is_zero(&self) -> bool;
}

/// Implements [`CounterSet`] by listing every field. Using a struct literal
/// makes the compiler reject the impl if a field is added but not listed.
macro_rules! counter_set {
    ($t:ty { $($f:ident),* $(,)? }) => {
        impl CounterSet for $t {
            fn delta(&self, prev: &Self) -> Result<Self, DeltaError> {
                Ok(Self { $($f: Monotonic::delta(&self.$f, &prev.$f)?,)* })
            }
            fn is_zero(&self) -> bool {
                true $(&& Monotonic::is_zero(&self.$f))*
            }
        }
    };
}

counter_set!(StatementCounters {
    calls,
    total_exec_time,
    rows,
    plans,
    total_plan_time,
    shared_blks_hit,
    shared_blks_read,
    shared_blks_dirtied,
    shared_blks_written,
    local_blks_hit,
    local_blks_read,
    local_blks_dirtied,
    local_blks_written,
    temp_blks_read,
    temp_blks_written,
    blk_read_time,
    blk_write_time,
    shared_blk_read_time,
    shared_blk_write_time,
    local_blk_read_time,
    local_blk_write_time,
    temp_blk_read_time,
    temp_blk_write_time,
    wal_records,
    wal_fpi,
    wal_bytes,
});

counter_set!(DatabaseCounters {
    xact_commit,
    xact_rollback,
    blks_read,
    blks_hit,
    tup_returned,
    tup_fetched,
    tup_inserted,
    tup_updated,
    tup_deleted,
    conflicts,
    temp_files,
    temp_bytes,
    deadlocks,
    checksum_failures,
    blk_read_time,
    blk_write_time,
    session_time,
    active_time,
    idle_in_transaction_time,
    sessions,
    sessions_abandoned,
    sessions_fatal,
    sessions_killed,
    parallel_workers_to_launch,
    parallel_workers_launched,
});

counter_set!(TableCounters {
    seq_scan,
    seq_tup_read,
    idx_scan,
    idx_tup_fetch,
    n_tup_ins,
    n_tup_upd,
    n_tup_del,
    n_tup_hot_upd,
    n_tup_newpage_upd,
    vacuum_count,
    autovacuum_count,
    analyze_count,
    autoanalyze_count,
    heap_blks_read,
    heap_blks_hit,
    idx_blks_read,
    idx_blks_hit,
    toast_blks_read,
    toast_blks_hit,
    total_vacuum_time,
    total_autovacuum_time,
    total_analyze_time,
    total_autoanalyze_time,
});

counter_set!(IndexCounters { idx_scan, idx_tup_read, idx_tup_fetch, idx_blks_read, idx_blks_hit });

counter_set!(CheckpointCounters { timed, requested, write_time, sync_time, buffers_written });

counter_set!(WalCounters { wal_records, wal_fpi, wal_bytes, wal_buffers_full, wal_write, wal_sync, wal_write_time, wal_sync_time });

counter_set!(IoCounters {
    reads,
    read_time,
    writes,
    write_time,
    writebacks,
    writeback_time,
    extends,
    extend_time,
    hits,
    evictions,
    reuses,
    fsyncs,
    fsync_time,
    read_bytes,
    write_bytes,
    extend_bytes,
});

/// `numerator / denominator` as milliseconds-per-unit, or `None` if the
/// denominator is zero. Used for interval means; never for cumulative means.
pub fn per_unit(total: Millis, count: u64) -> Option<Millis> {
    if count == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let c = count as f64;
    Millis::new(total.get() / c).ok()
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ms(v: f64) -> Millis {
        Millis::new(v).unwrap_or(Millis::ZERO)
    }

    #[test]
    fn option_availability_change_is_not_a_reset() {
        assert_eq!(Monotonic::delta(&Some(5u64), &None), Ok(None));
        assert_eq!(Monotonic::delta(&None::<u64>, &Some(5u64)), Ok(None));
        assert_eq!(Monotonic::delta(&Some(4u64), &Some(5u64)), Err(DeltaError::Regressed));
    }

    #[test]
    fn mean_is_none_for_zero_calls() {
        assert_eq!(per_unit(ms(10.0), 0), None);
        assert_eq!(per_unit(ms(10.0), 4).map(Millis::get), Some(2.5));
    }

    proptest! {
        /// Deltas over a monotone sequence telescope: the sum of interval deltas
        /// equals last - first exactly for integers, for any split points.
        #[test]
        fn u64_deltas_telescope(start in 0u64..u64::MAX / 4, incs in proptest::collection::vec(0u64..1_000_000_000, 1..50)) {
            let mut series = vec![start];
            for i in &incs { let last = *series.last().unwrap_or(&0); series.push(last + i); }
            let mut sum = 0u64;
            for w in series.windows(2) { sum += <u64 as Monotonic>::delta(&w[1], &w[0]).unwrap_or(u64::MAX); }
            prop_assert_eq!(sum, series[series.len() - 1] - series[0]);
        }

        /// Any decrease is reported as a regression, never wrapped or clamped.
        #[test]
        fn u64_decrease_is_regression(prev in 1u64.., dec in 1u64..) {
            let cur = prev.saturating_sub(dec);
            prop_assume!(cur < prev);
            prop_assert_eq!(<u64 as Monotonic>::delta(&cur, &prev), Err(DeltaError::Regressed));
        }

        /// Float cumulative sums built the way PostgreSQL builds them (repeated
        /// addition of non-negative values) never produce a spurious regression,
        /// and deltas are finite and non-negative.
        #[test]
        fn float_accumulation_never_regresses(start in 0.0f64..1e12, incs in proptest::collection::vec(0.0f64..1e6, 1..200)) {
            let mut acc = start;
            let mut prev = ms(acc);
            for x in incs {
                acc += x;
                let cur = ms(acc);
                let d = <Millis as Monotonic>::delta(&cur, &prev);
                prop_assert!(d.is_ok());
                if let Ok(d) = d { prop_assert!(d.get().is_finite() && d.get() >= 0.0); }
                prev = cur;
            }
        }

        /// Interval mean = Δtime/Δcalls, and differs from (cumulative mean delta)
        /// in general: the protocol must never use the latter.
        #[test]
        fn interval_mean_is_ratio_of_deltas(c0 in 1u64..10_000, t0 in 0.0f64..1e6, dc in 1u64..10_000, dt in 0.0f64..1e6) {
            let mean = per_unit(ms(dt), dc).map(Millis::get);
            #[allow(clippy::cast_precision_loss)]
            let expected = dt / dc as f64;
            prop_assert!(mean.is_some());
            if let Some(m) = mean { prop_assert!((m - expected).abs() <= expected.abs() * 1e-12 + 1e-12); }
            // The forbidden computation, for contrast, generally gives another answer.
            #[allow(clippy::cast_precision_loss)]
            let _wrong = (t0 + dt) / (c0 + dc) as f64 - t0 / c0 as f64;
        }
    }
}
