//! Generic cumulative → interval conversion for keyed counter sets.
//!
//! Per-entry decision rules, applied in order (documented in
//! docs/architecture/metric-semantics.md):
//!
//! 1. If the epoch transition forbids deltas (initial, source change, clock
//!    anomaly) every entry becomes a baseline only.
//! 2. If the entry carries a reset marker (`stats_since`, per-row
//!    `stats_reset`) that changed and lies inside `(prev, cur]`, the current
//!    cumulative value *is* the activity since that marker: emit it with an
//!    interval starting at the marker.
//! 3. Else, if a category-wide reset happened inside `(prev, cur]` (e.g.
//!    `pg_stat_statements_info.stats_reset`), emit cumulative values since it.
//! 4. Else, if the entry existed previously: difference it. A decrease drops the
//!    entry (counted as regressed). Across a restart whose continuity is not
//!    proven, non-decreasing values are still ambiguous and are dropped.
//! 5. Else (new key): if the previous sample was complete, the entry was created
//!    after it, so all of its counts lie inside the interval; otherwise it is a
//!    baseline only.
//!
//! Memory is bounded by the number of entries in the latest sample: state is
//! replaced, not merged, on every call.

use crate::delta::{CounterSet, DeltaError};
use crate::epoch::{EpochSnapshot, Transition, classify};
use querywake_protocol::quality::RestartContinuity;
use querywake_protocol::{Interval, IntervalStartBasis, QualityFlag};
use std::collections::HashMap;
use std::hash::Hash;
use time::OffsetDateTime;

#[derive(Clone, Debug)]
pub struct Observation<K, C> {
    pub key: K,
    pub counters: C,
    /// Per-entry reset marker (`stats_since` or per-row `stats_reset`).
    pub reset_marker: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RowOutcome<C> {
    /// Interval counters. `interval_override` is set when the entry's interval
    /// starts later than the batch interval.
    Delta { counters: C, interval_override: Option<Interval>, new_entry: bool },
    /// No interval value could be derived; the entry is now a baseline.
    Baseline(BaselineReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaselineReason {
    NoComparablePrevious,
    CounterRegressed,
    AmbiguousAcrossRestart,
    FirstSeenAfterIncompleteSample,
    MarkerOutsideInterval,
    InvalidValue,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerStats {
    pub observed: u32,
    pub new_entries: u32,
    pub disappeared: u32,
    pub regressed: u32,
    pub ambiguous: u32,
}

#[derive(Debug)]
pub struct Processed<K, C> {
    pub transition: Transition,
    /// The batch interval, `None` if no deltas are possible at all.
    pub interval: Option<Interval>,
    pub rows: Vec<(K, RowOutcome<C>)>,
    pub flags: Vec<QualityFlag>,
    pub stats: TrackerStats,
}

#[derive(Debug)]
struct Entry<C> {
    counters: C,
    marker: Option<OffsetDateTime>,
}

#[derive(Debug)]
struct State<K, C> {
    epoch: EpochSnapshot,
    entries: HashMap<K, Entry<C>>,
    complete: bool,
}

/// Tracks one keyed cumulative source across samples.
#[derive(Debug)]
pub struct DeltaTracker<K, C> {
    state: Option<State<K, C>>,
    scope: &'static str,
}

/// Additional per-call context.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallContext {
    /// Category-wide reset time if one is known to have changed.
    pub category_reset: Option<OffsetDateTime>,
    /// Whether the set of observations is complete (not truncated or hidden).
    pub complete: bool,
    /// Force a new epoch for this tracker even if the source is continuous
    /// (e.g. statement identity is not comparable across minor versions).
    pub force_new_epoch: bool,
}

impl<K: Eq + Hash + Clone, C: CounterSet> DeltaTracker<K, C> {
    pub fn new(scope: &'static str) -> Self {
        DeltaTracker { state: None, scope }
    }

    /// Number of entries retained as baseline.
    pub fn retained(&self) -> usize {
        self.state.as_ref().map_or(0, |s| s.entries.len())
    }

    pub fn previous_epoch(&self) -> Option<&EpochSnapshot> {
        self.state.as_ref().map(|s| &s.epoch)
    }

    /// Discard all state (e.g. after the target identity changed).
    pub fn reset(&mut self) {
        self.state = None;
    }

    pub fn process(&mut self, epoch: EpochSnapshot, observations: Vec<Observation<K, C>>, ctx: CallContext) -> Processed<K, C> {
        let mut transition = classify(self.state.as_ref().map(|s| &s.epoch), &epoch);
        if ctx.force_new_epoch && transition.allows_deltas() {
            transition = Transition::SourceChanged("statement identity epoch changed".into());
        }
        let mut flags = Vec::new();
        let mut stats = TrackerStats { observed: u32::try_from(observations.len()).unwrap_or(u32::MAX), ..TrackerStats::default() };
        match &transition {
            Transition::Initial => flags.push(QualityFlag::FirstSample),
            Transition::SourceChanged(reason) => {
                flags.push(QualityFlag::SourceChanged { reason: reason.clone() });
                flags.push(QualityFlag::FirstSample);
            }
            Transition::ClockAnomaly => flags.push(QualityFlag::ClockAnomaly),
            Transition::Restarted { continuity, previous_start } => flags.push(QualityFlag::ServerRestarted {
                previous_start: *previous_start,
                current_start: epoch.postmaster_start,
                continuity: *continuity,
            }),
            Transition::Continuous => {}
        }

        let prev = if transition.allows_deltas() { self.state.take() } else { None };
        let prev_time = prev.as_ref().map(|p| p.epoch.sampled_at);
        let cur_time = epoch.sampled_at;
        let interval = prev_time.and_then(|start| Interval::new(start, cur_time, IntervalStartBasis::PreviousSample).ok());

        let category_reset_in_window = match (ctx.category_reset, prev_time) {
            (Some(r), Some(p)) if r > p && r <= cur_time => Some(r),
            _ => None,
        };
        if let Some(r) = ctx.category_reset
            && prev.is_some()
        {
            flags.push(QualityFlag::StatsReset { scope: self.scope.to_string(), reset_at: Some(r) });
        }
        let ambiguous_restart =
            matches!(transition, Transition::Restarted { continuity: RestartContinuity::Reset | RestartContinuity::Unverifiable, .. });

        let mut rows = Vec::with_capacity(observations.len());
        let mut next_entries: HashMap<K, Entry<C>> = HashMap::with_capacity(observations.len());
        let (mut prev_map, prev_complete) = match prev {
            Some(p) => (p.entries, p.complete),
            None => (HashMap::new(), false),
        };

        for obs in observations {
            let outcome = match prev_time {
                None => RowOutcome::Baseline(BaselineReason::NoComparablePrevious),
                Some(pt) => {
                    let prev_entry = prev_map.remove(&obs.key);
                    decide(&obs, prev_entry.as_ref(), pt, cur_time, category_reset_in_window, ambiguous_restart, prev_complete, &mut stats)
                }
            };
            rows.push((obs.key.clone(), outcome));
            next_entries.insert(obs.key, Entry { counters: obs.counters, marker: obs.reset_marker });
        }
        stats.disappeared = u32::try_from(prev_map.len()).unwrap_or(u32::MAX);
        if stats.regressed > 0 {
            flags.push(QualityFlag::CounterRegression { entries: stats.regressed });
        }

        self.state = Some(State { epoch, entries: next_entries, complete: ctx.complete });
        Processed { transition, interval, rows, flags, stats }
    }
}

#[allow(clippy::too_many_arguments)]
fn decide<K, C: CounterSet>(
    obs: &Observation<K, C>,
    prev: Option<&Entry<C>>,
    prev_time: OffsetDateTime,
    cur_time: OffsetDateTime,
    category_reset: Option<OffsetDateTime>,
    ambiguous_restart: bool,
    prev_complete: bool,
    stats: &mut TrackerStats,
) -> RowOutcome<C> {
    let since = |start: OffsetDateTime, basis: IntervalStartBasis, new_entry: bool| match Interval::new(start, cur_time, basis) {
        Ok(i) => RowOutcome::Delta { counters: obs.counters.clone(), interval_override: Some(i), new_entry },
        Err(_) => RowOutcome::Baseline(BaselineReason::MarkerOutsideInterval),
    };

    // Rule 2: per-entry marker changed.
    let marker_changed = match (obs.reset_marker, prev.map(|p| p.marker)) {
        (Some(m), Some(pm)) => Some(m) != pm,
        (Some(_), None) => false, // new entry: handled by rule 5 (marker used there)
        (None, _) => false,
    };
    if marker_changed {
        let m = obs.reset_marker.unwrap_or(cur_time);
        if m > prev_time && m <= cur_time {
            return since(m, IntervalStartBasis::EntryStatsSince, false);
        }
        return RowOutcome::Baseline(BaselineReason::MarkerOutsideInterval);
    }

    // Rule 3: category-wide reset inside the window.
    if let Some(r) = category_reset {
        return since(r, IntervalStartBasis::StatsReset, prev.is_none());
    }

    // Rule 4: difference against the previous value.
    if let Some(p) = prev {
        return match obs.counters.delta(&p.counters) {
            Ok(d) if !ambiguous_restart => RowOutcome::Delta { counters: d, interval_override: None, new_entry: false },
            Ok(_) => {
                stats.ambiguous = stats.ambiguous.saturating_add(1);
                RowOutcome::Baseline(BaselineReason::AmbiguousAcrossRestart)
            }
            Err(DeltaError::Regressed) => {
                stats.regressed = stats.regressed.saturating_add(1);
                RowOutcome::Baseline(BaselineReason::CounterRegressed)
            }
            Err(DeltaError::Invalid) => RowOutcome::Baseline(BaselineReason::InvalidValue),
        };
    }

    // Rule 5: new entry.
    if let Some(m) = obs.reset_marker {
        // The entry knows when it started counting. A marker at or before the
        // previous sample proves it existed then, so it was merely not visible.
        if m > prev_time && m <= cur_time {
            stats.new_entries = stats.new_entries.saturating_add(1);
            return since(m, IntervalStartBasis::EntryStatsSince, true);
        }
        return RowOutcome::Baseline(BaselineReason::MarkerOutsideInterval);
    }
    if prev_complete {
        stats.new_entries = stats.new_entries.saturating_add(1);
        return RowOutcome::Delta { counters: obs.counters.clone(), interval_override: None, new_entry: true };
    }
    RowOutcome::Baseline(BaselineReason::FirstSeenAfterIncompleteSample)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::delta::Monotonic;
    use proptest::prelude::*;
    use time::Duration;
    use time::macros::datetime;

    #[derive(Clone, Debug, PartialEq)]
    struct C(u64);
    impl CounterSet for C {
        fn delta(&self, prev: &Self) -> Result<Self, DeltaError> {
            <u64 as Monotonic>::delta(&self.0, &prev.0).map(C)
        }
        fn is_zero(&self) -> bool {
            self.0 == 0
        }
    }

    fn epoch(t: OffsetDateTime) -> EpochSnapshot {
        EpochSnapshot {
            system_identifier: Some(1),
            server_version_num: 160_000,
            database_oid: 1,
            in_recovery: false,
            server_addr: None,
            allow_restart_continuity: true,
            postmaster_start: datetime!(2026-01-01 00:00 UTC),
            pgss_stats_reset: None,
            sampled_at: t,
        }
    }

    #[derive(Clone, Debug)]
    enum Step {
        /// Activity, then a sample.
        Sample { activity: u64 },
        /// Activity before a reset, activity after it, then a sample.
        ResetThenSample { before: u64, after: u64, with_marker: bool },
        /// Activity with no sample taken (missed cycle).
        Missed { activity: u64 },
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            6 => (0u64..10_000).prop_map(|activity| Step::Sample { activity }),
            2 => (0u64..10_000, 0u64..10_000, any::<bool>()).prop_map(|(before, after, with_marker)| Step::ResetThenSample { before, after, with_marker }),
            1 => (0u64..10_000).prop_map(|activity| Step::Missed { activity }),
        ]
    }

    proptest! {
        /// Against a ground-truth model: every emitted interval value is <= the
        /// true activity in that interval (never overcounts, even with
        /// undetectable resets), and is exact for intervals without resets.
        #[test]
        fn never_overcounts_and_exact_without_resets(initial in 0u64..1_000_000, steps in proptest::collection::vec(step(), 1..60)) {
            let mut tracker: DeltaTracker<u8, C> = DeltaTracker::new("test");
            let t0 = datetime!(2026-01-01 01:00 UTC);
            let mut t = t0;
            let mut cumulative = initial;
            let mut marker: Option<OffsetDateTime> = None;
            let complete = CallContext { complete: true, ..CallContext::default() };
            tracker.process(epoch(t), vec![Observation { key: 0, counters: C(cumulative), reset_marker: marker }], complete);
            let mut true_since_last = 0u64;
            let mut reset_in_window = false;
            for s in steps {
                t += Duration::seconds(10);
                match s {
                    Step::Missed { activity } => { cumulative += activity; true_since_last += activity; continue; }
                    Step::Sample { activity } => { cumulative += activity; true_since_last += activity; }
                    Step::ResetThenSample { before, after, with_marker } => {
                        true_since_last += before + after;
                        cumulative = after;
                        reset_in_window = true;
                        if with_marker { marker = Some(t - Duration::seconds(5)); }
                    }
                }
                let out = tracker.process(epoch(t), vec![Observation { key: 0, counters: C(cumulative), reset_marker: marker }], complete);
                for (_, r) in &out.rows {
                    if let RowOutcome::Delta { counters, .. } = r {
                        prop_assert!(counters.0 <= true_since_last, "overcount {} > {}", counters.0, true_since_last);
                        if !reset_in_window { prop_assert_eq!(counters.0, true_since_last); }
                    } else {
                        prop_assert!(reset_in_window, "dropped an interval without any reset");
                    }
                }
                true_since_last = 0;
                reset_in_window = false;
            }
        }

        /// State is bounded by the latest sample's entry count.
        #[test]
        fn memory_bounded_by_latest_sample(sizes in proptest::collection::vec(0usize..500, 1..20)) {
            let mut tracker: DeltaTracker<u32, C> = DeltaTracker::new("test");
            let mut t = datetime!(2026-01-01 01:00 UTC);
            for n in sizes {
                t += Duration::seconds(1);
                let obs = (0..n as u32).map(|k| Observation { key: k, counters: C(1), reset_marker: None }).collect();
                tracker.process(epoch(t), obs, CallContext::default());
                prop_assert_eq!(tracker.retained(), n);
            }
        }
    }

    #[test]
    fn restart_without_evidence_drops_ambiguous_deltas() {
        let mut tracker: DeltaTracker<u8, C> = DeltaTracker::new("test");
        let t0 = datetime!(2026-01-01 01:00 UTC);
        let ctx = CallContext { complete: true, ..CallContext::default() };
        tracker.process(epoch(t0), vec![Observation { key: 0, counters: C(10), reset_marker: None }], ctx);
        let mut e = epoch(t0 + Duration::seconds(10));
        e.postmaster_start = t0 + Duration::seconds(5);
        let out = tracker.process(e, vec![Observation { key: 0, counters: C(20), reset_marker: None }], ctx);
        assert_eq!(out.rows[0].1, RowOutcome::Baseline(BaselineReason::AmbiguousAcrossRestart));
        assert!(out.flags.iter().any(|f| matches!(f, QualityFlag::ServerRestarted { continuity: RestartContinuity::Unverifiable, .. })));
    }
}
