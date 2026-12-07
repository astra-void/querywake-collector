//! pg_stat_statements interval processing.

use crate::delta::per_unit;
use crate::epoch::{EpochSnapshot, Transition, classify, statement_identity_comparable};
use crate::tracker::{CallContext, DeltaTracker, Observation, RowOutcome};
use querywake_protocol::QualityFlag;
use querywake_protocol::metrics::{
    QueryText, StatementCounters, StatementKey, StatementRow, StatementRowFlag, StatementsSample, StatementsSummary,
};
use std::collections::HashMap;
use time::OffsetDateTime;

/// One pg_stat_statements entry as read (cumulative).
#[derive(Clone, Debug)]
pub struct RawStatement {
    pub key: StatementKey,
    pub counters: StatementCounters,
    /// PostgreSQL 17+ per-entry `stats_since`.
    pub stats_since: Option<OffsetDateTime>,
}

/// Category-level inputs read alongside the entries.
#[derive(Clone, Debug)]
pub struct StatementsInput {
    pub epoch: EpochSnapshot,
    pub entries: Vec<RawStatement>,
    /// `pg_stat_statements_info.dealloc`, when available.
    pub dealloc: Option<u64>,
    /// Whether every visible entry was read (no truncation).
    pub complete: bool,
    pub entries_without_queryid: u32,
}

#[derive(Debug)]
pub struct StatementsOutput {
    pub sample: StatementsSample,
    pub flags: Vec<QualityFlag>,
}

/// Converts successive cumulative pg_stat_statements snapshots into intervals.
#[derive(Debug)]
pub struct StatementNormalizer {
    tracker: DeltaTracker<StatementKey, StatementCounters>,
    prev_dealloc: Option<u64>,
}

impl Default for StatementNormalizer {
    fn default() -> Self {
        StatementNormalizer { tracker: DeltaTracker::new("pg_stat_statements"), prev_dealloc: None }
    }
}

impl StatementNormalizer {
    pub fn retained_entries(&self) -> usize {
        self.tracker.retained()
    }

    pub fn process(&mut self, input: StatementsInput, texts: &HashMap<StatementKey, QueryText>) -> StatementsOutput {
        let prev_epoch = self.tracker.previous_epoch().cloned();
        let force_new_epoch = prev_epoch.as_ref().is_some_and(|p| !statement_identity_comparable(p, &input.epoch));
        let category_reset = match (prev_epoch.as_ref().and_then(|p| p.pgss_stats_reset), input.epoch.pgss_stats_reset) {
            (Some(a), Some(b)) if a != b => Some(b),
            _ => None,
        };
        let per_entry_markers = !input.entries.is_empty() && input.entries.iter().all(|e| e.stats_since.is_some());
        let global_markers_missing = input.epoch.pgss_stats_reset.is_none() || input.dealloc.is_none();

        // Deallocation (eviction) accounting.
        let dealloc_delta = match (self.prev_dealloc, input.dealloc) {
            (Some(p), Some(c))
                if category_reset.is_none() && matches!(classify(prev_epoch.as_ref(), &input.epoch), Transition::Continuous) =>
            {
                c.checked_sub(p)
            }
            _ => None,
        };
        self.prev_dealloc = input.dealloc;

        let observations =
            input.entries.into_iter().map(|e| Observation { key: e.key, counters: e.counters, reset_marker: e.stats_since }).collect();
        let processed =
            self.tracker.process(input.epoch, observations, CallContext { category_reset, complete: input.complete, force_new_epoch });

        let mut flags = processed.flags;
        let evictions = dealloc_delta.filter(|d| *d > 0);
        if let Some(d) = evictions {
            flags.push(QualityFlag::EvictionsDuringInterval { deallocations: d, per_entry_verification: per_entry_markers });
        }
        if input.entries_without_queryid > 0 {
            flags.push(QualityFlag::PrivilegeLimited { hidden_rows: input.entries_without_queryid });
        }

        let mut rows = Vec::new();
        let mut summary = StatementsSummary {
            entries_observed: processed.stats.observed,
            entries_new: processed.stats.new_entries,
            entries_disappeared: processed.stats.disappeared,
            entries_regressed: processed.stats.regressed,
            entries_without_queryid: input.entries_without_queryid,
            deallocations: dealloc_delta,
            ..StatementsSummary::default()
        };
        for (key, outcome) in processed.rows {
            let RowOutcome::Delta { counters, interval_override, new_entry } = outcome else {
                continue;
            };
            // Entries with no activity carry no information; they are counted
            // in `entries_observed` but not emitted.
            if crate::delta::CounterSet::is_zero(&counters) {
                continue;
            }
            let mut row_flags = Vec::new();
            if new_entry {
                row_flags.push(StatementRowFlag::NewEntry);
            } else if interval_override.is_some() {
                row_flags.push(StatementRowFlag::EntryRecreated);
            }
            if !per_entry_markers && (evictions.is_some() || global_markers_missing) {
                row_flags.push(StatementRowFlag::ContinuityUnverified);
            }
            let mean_exec_time = per_unit(counters.total_exec_time, counters.calls);
            let mean_plan_time = match (counters.total_plan_time, counters.plans) {
                (Some(t), Some(p)) => per_unit(t, p),
                _ => None,
            };
            rows.push(StatementRow {
                key,
                mean_exec_time,
                mean_plan_time,
                interval_override,
                flags: row_flags,
                text: texts.get(&key).cloned(),
                counters,
            });
        }
        summary.entries_active = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        rows.sort_by(|a, b| b.counters.total_exec_time.get().total_cmp(&a.counters.total_exec_time.get()));
        StatementsOutput { sample: StatementsSample { interval: processed.interval, rows, summary }, flags }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use querywake_protocol::Millis;
    use time::Duration;
    use time::macros::datetime;

    fn epoch(t: OffsetDateTime) -> EpochSnapshot {
        EpochSnapshot {
            system_identifier: Some(7),
            server_version_num: 160_004,
            database_oid: 5,
            in_recovery: false,
            server_addr: None,
            allow_restart_continuity: true,
            postmaster_start: datetime!(2026-01-01 00:00 UTC),
            pgss_stats_reset: Some(datetime!(2026-01-01 00:00 UTC)),
            sampled_at: t,
        }
    }

    fn key(q: i64) -> StatementKey {
        StatementKey { dbid: 5, userid: 10, queryid: q, toplevel: true }
    }

    fn stmt(q: i64, calls: u64, time_ms: f64) -> RawStatement {
        RawStatement {
            key: key(q),
            counters: StatementCounters {
                calls,
                total_exec_time: Millis::new(time_ms).unwrap_or(Millis::ZERO),
                ..StatementCounters::default()
            },
            stats_since: None,
        }
    }

    fn input(t: OffsetDateTime, entries: Vec<RawStatement>) -> StatementsInput {
        StatementsInput { epoch: epoch(t), entries, dealloc: Some(0), complete: true, entries_without_queryid: 0 }
    }

    #[test]
    fn interval_mean_from_deltas_not_cumulative_means() {
        let mut n = StatementNormalizer::default();
        let t0 = datetime!(2026-01-01 01:00 UTC);
        // 1000 calls at 1ms mean so far.
        let out = n.process(input(t0, vec![stmt(1, 1000, 1000.0)]), &HashMap::new());
        assert!(out.sample.interval.is_none());
        assert!(out.flags.contains(&QualityFlag::FirstSample));
        // Next interval: 10 calls taking 100ms each.
        let out = n.process(input(t0 + Duration::seconds(10), vec![stmt(1, 1010, 2000.0)]), &HashMap::new());
        let row = &out.sample.rows[0];
        assert_eq!(row.counters.calls, 10);
        assert_eq!(row.mean_exec_time.map(Millis::get), Some(100.0));
        // Cumulative mean moved only from 1.0 to ~1.98 ms; differencing cumulative
        // means would have reported ~0.98ms — wrong by 100x.
    }

    #[test]
    fn zero_call_interval_emits_nothing_and_no_mean() {
        let mut n = StatementNormalizer::default();
        let t0 = datetime!(2026-01-01 01:00 UTC);
        n.process(input(t0, vec![stmt(1, 5, 5.0)]), &HashMap::new());
        let out = n.process(input(t0 + Duration::seconds(10), vec![stmt(1, 5, 5.0)]), &HashMap::new());
        assert!(out.sample.rows.is_empty());
        assert_eq!(out.sample.summary.entries_observed, 1);
        assert_eq!(out.sample.summary.entries_active, 0);
    }

    #[test]
    fn per_entry_reset_is_dropped_not_negative() {
        let mut n = StatementNormalizer::default();
        let t0 = datetime!(2026-01-01 01:00 UTC);
        n.process(input(t0, vec![stmt(1, 100, 100.0), stmt(2, 50, 50.0)]), &HashMap::new());
        let out = n.process(input(t0 + Duration::seconds(10), vec![stmt(1, 3, 3.0), stmt(2, 60, 70.0)]), &HashMap::new());
        assert_eq!(out.sample.rows.len(), 1);
        assert_eq!(out.sample.rows[0].key.queryid, 2);
        assert!(out.flags.contains(&QualityFlag::CounterRegression { entries: 1 }));
    }

    #[test]
    fn full_reset_uses_reset_time_as_interval_start() {
        let mut n = StatementNormalizer::default();
        let t0 = datetime!(2026-01-01 01:00 UTC);
        n.process(input(t0, vec![stmt(1, 100, 100.0)]), &HashMap::new());
        let mut i = input(t0 + Duration::seconds(10), vec![stmt(1, 4, 8.0)]);
        let reset = t0 + Duration::seconds(6);
        i.epoch.pgss_stats_reset = Some(reset);
        let out = n.process(i, &HashMap::new());
        let row = &out.sample.rows[0];
        assert_eq!(row.counters.calls, 4);
        assert_eq!(row.interval_override.map(|iv| iv.start), Some(reset));
        assert_eq!(row.mean_exec_time.map(Millis::get), Some(2.0));
    }

    #[test]
    fn evictions_without_stats_since_mark_rows_unverified() {
        let mut n = StatementNormalizer::default();
        let t0 = datetime!(2026-01-01 01:00 UTC);
        n.process(input(t0, vec![stmt(1, 10, 10.0)]), &HashMap::new());
        let mut i = input(t0 + Duration::seconds(10), vec![stmt(1, 20, 20.0)]);
        i.dealloc = Some(3);
        let out = n.process(i, &HashMap::new());
        assert!(out.sample.rows[0].flags.contains(&StatementRowFlag::ContinuityUnverified));
        assert_eq!(out.sample.summary.deallocations, Some(3));
    }

    #[test]
    fn minor_version_change_starts_new_identity_epoch() {
        let mut n = StatementNormalizer::default();
        let t0 = datetime!(2026-01-01 01:00 UTC);
        n.process(input(t0, vec![stmt(1, 10, 10.0)]), &HashMap::new());
        let mut i = input(t0 + Duration::seconds(10), vec![stmt(1, 20, 20.0)]);
        i.epoch.server_version_num = 160_005;
        i.epoch.postmaster_start = t0 + Duration::seconds(5);
        let out = n.process(i, &HashMap::new());
        assert!(out.sample.rows.is_empty());
        assert!(out.flags.contains(&QualityFlag::FirstSample));
    }
}
