//! Measurement dictionary for the statement windows consumed by Query Advisor.
//! Interval boundaries travel with the observation; these descriptions apply to
//! every window, not to cumulative pg_stat_statements snapshots.
use crate::engine::Capability;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregation {
    CounterDeltaSum,
    ExecutionsWeightedMean,
    IntervalDuration,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct MetricDefinition {
    pub field: &'static str,
    pub unit: &'static str,
    pub aggregation: Aggregation,
    pub capability: Capability,
    pub postgres_source: &'static str,
}

pub const WINDOW_METRICS: &[MetricDefinition] = &[
    MetricDefinition {
        field: "duration_s",
        unit: "seconds",
        aggregation: Aggregation::IntervalDuration,
        capability: Capability::QueryStatistics,
        postgres_source: "server clock interval (row override takes precedence)",
    },
    MetricDefinition {
        field: "calls",
        unit: "executions",
        aggregation: Aggregation::CounterDeltaSum,
        capability: Capability::ExecutionCounts,
        postgres_source: "pg_stat_statements.calls",
    },
    MetricDefinition {
        field: "total_exec_ms",
        unit: "milliseconds",
        aggregation: Aggregation::CounterDeltaSum,
        capability: Capability::MeanExecutionLatency,
        postgres_source: "pg_stat_statements.total_exec_time",
    },
    MetricDefinition {
        field: "rows",
        unit: "rows",
        aggregation: Aggregation::CounterDeltaSum,
        capability: Capability::QueryStatistics,
        postgres_source: "pg_stat_statements.rows",
    },
    MetricDefinition {
        field: "temp_blks_written",
        unit: "blocks",
        aggregation: Aggregation::CounterDeltaSum,
        capability: Capability::QueryStatistics,
        postgres_source: "pg_stat_statements.temp_blks_written",
    },
    MetricDefinition {
        field: "observed_top_level_exec_ms",
        unit: "milliseconds",
        aggregation: Aggregation::CounterDeltaSum,
        capability: Capability::QueryStatistics,
        postgres_source: "sum of comparable top-level pg_stat_statements.total_exec_time deltas for this dbid in a complete batch",
    },
    MetricDefinition {
        field: "mean_ms",
        unit: "milliseconds_per_execution",
        aggregation: Aggregation::ExecutionsWeightedMean,
        capability: Capability::MeanExecutionLatency,
        postgres_source: "delta(total_exec_time) / delta(calls) for positive calls",
    },
];
