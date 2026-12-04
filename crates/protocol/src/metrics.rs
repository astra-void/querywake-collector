//! Metric payloads.
//!
//! Conventions:
//! * `*Counters` structs hold cumulative counters when read from PostgreSQL and
//!   **interval deltas** when exported. Exported counters always describe the
//!   batch's (or row's) [`Interval`].
//! * `*Gauges` structs hold point-in-time values that are never differenced.
//! * Fields named `*_estimate` are planner/statistics estimates, not exact counts.
//! * `Option` fields are `None` when unavailable; the batch's `availability`
//!   list says why. They are never defaulted to zero.

use crate::batch::{Interval, check_interval};
use crate::{InvalidValue, Millis};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

// ---------------------------------------------------------------- statements

/// Identity of a pg_stat_statements entry *within one source epoch*.
///
/// `queryid` is only meaningful together with the server major version and
/// platform: PostgreSQL does not guarantee it is stable across major versions,
/// architectures, or when referenced objects are re-created (OIDs change).
/// Consumers must not join these keys across `SourceIdentity` epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StatementKey {
    pub dbid: u32,
    pub userid: u32,
    pub queryid: i64,
    /// pg_stat_statements tracks top-level and nested executions separately.
    pub toplevel: bool,
}

/// pg_stat_statements counters. Times are milliseconds as reported by PostgreSQL.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StatementCounters {
    pub calls: u64,
    pub total_exec_time: Millis,
    pub rows: u64,
    /// `None` when `pg_stat_statements.track_planning` is off (the column
    /// exists but would read zero).
    pub plans: Option<u64>,
    pub total_plan_time: Option<Millis>,
    pub shared_blks_hit: u64,
    pub shared_blks_read: u64,
    pub shared_blks_dirtied: u64,
    pub shared_blks_written: u64,
    pub local_blks_hit: u64,
    pub local_blks_read: u64,
    pub local_blks_dirtied: u64,
    pub local_blks_written: u64,
    pub temp_blks_read: u64,
    pub temp_blks_written: u64,
    /// Shared + local block read time (all versions). `None` when
    /// `track_io_timing` is off.
    pub blk_read_time: Option<Millis>,
    pub blk_write_time: Option<Millis>,
    /// Shared-only / local-only split (PostgreSQL 17+).
    pub shared_blk_read_time: Option<Millis>,
    pub shared_blk_write_time: Option<Millis>,
    pub local_blk_read_time: Option<Millis>,
    pub local_blk_write_time: Option<Millis>,
    /// PostgreSQL 15+; requires `track_io_timing`.
    pub temp_blk_read_time: Option<Millis>,
    pub temp_blk_write_time: Option<Millis>,
    pub wal_records: u64,
    pub wal_fpi: u64,
    /// `None` only if the server value exceeds i64 range.
    pub wal_bytes: Option<u64>,
}

impl Default for Millis {
    fn default() -> Self {
        Millis::ZERO
    }
}

/// Per-row qualifiers for statement intervals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementRowFlag {
    /// The entry did not exist at the previous (complete) sample, so all of its
    /// counters accrued inside this interval.
    NewEntry,
    /// The entry's `stats_since` changed (PostgreSQL 17+): it was evicted or
    /// reset and re-created; the interval starts at its `stats_since`.
    EntryRecreated,
    /// Evictions happened during the interval and this server cannot prove
    /// continuity per entry (PostgreSQL < 17). Values may undercount.
    ContinuityUnverified,
}

/// Opt-in sanitized query text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum QueryText {
    /// Text after conservative redaction, plus a SHA-256 fingerprint of it.
    Sanitized { text: String, fingerprint: String },
    /// Text was requested but withheld because sanitization was not confident.
    Withheld { reason: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatementRow {
    pub key: StatementKey,
    pub counters: StatementCounters,
    /// Δtotal_exec_time / Δcalls. `None` when Δcalls = 0. Never derived from
    /// cumulative means.
    pub mean_exec_time: Option<Millis>,
    /// Δtotal_plan_time / Δplans. `None` when unavailable or Δplans = 0.
    pub mean_plan_time: Option<Millis>,
    /// Set when this row's interval differs from the batch interval.
    pub interval_override: Option<Interval>,
    pub flags: Vec<StatementRowFlag>,
    pub text: Option<QueryText>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementsSummary {
    /// Entries read from pg_stat_statements.
    pub entries_observed: u32,
    /// Entries with any counter change in the interval (= rows emitted).
    pub entries_active: u32,
    pub entries_new: u32,
    /// Entries present in the previous sample but absent now (evicted/reset).
    pub entries_disappeared: u32,
    /// Entries whose counters decreased (dropped from this interval).
    pub entries_regressed: u32,
    /// Entries with NULL queryid (other roles' statements without
    /// pg_read_all_stats). They are excluded from rows and totals.
    pub entries_without_queryid: u32,
    /// Δ`pg_stat_statements_info.dealloc`, when available.
    pub deallocations: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatementsSample {
    /// `None` for a first sample (baseline only, no deltas).
    pub interval: Option<Interval>,
    pub rows: Vec<StatementRow>,
    pub summary: StatementsSummary,
}

impl StatementsSample {
    pub fn validate(&self) -> Result<(), InvalidValue> {
        if let Some(i) = &self.interval {
            check_interval(i)?;
        }
        for r in &self.rows {
            if let Some(i) = &r.interval_override {
                check_interval(i)?;
            }
            if r.counters.calls == 0 && r.mean_exec_time.is_some() {
                return Err(InvalidValue("mean_exec_time present with zero calls"));
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ database

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DatabaseCounters {
    pub xact_commit: u64,
    pub xact_rollback: u64,
    /// Blocks read from outside shared buffers (OS page cache or disk).
    pub blks_read: u64,
    /// Blocks found in shared buffers.
    pub blks_hit: u64,
    pub tup_returned: u64,
    pub tup_fetched: u64,
    pub tup_inserted: u64,
    pub tup_updated: u64,
    pub tup_deleted: u64,
    pub conflicts: u64,
    pub temp_files: u64,
    pub temp_bytes: u64,
    pub deadlocks: u64,
    /// `None` when data checksums are disabled.
    pub checksum_failures: Option<u64>,
    /// `None` when `track_io_timing` is off.
    pub blk_read_time: Option<Millis>,
    pub blk_write_time: Option<Millis>,
    pub session_time: Millis,
    pub active_time: Millis,
    pub idle_in_transaction_time: Millis,
    pub sessions: u64,
    pub sessions_abandoned: u64,
    pub sessions_fatal: u64,
    pub sessions_killed: u64,
    /// PostgreSQL 18+.
    pub parallel_workers_to_launch: Option<u64>,
    pub parallel_workers_launched: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DatabaseGauges {
    /// Backends currently connected to this database.
    pub numbackends: u32,
    /// `pg_database_size()` is intentionally not collected (it stats every
    /// file); this is the sum of `relpages * block_size` estimates instead.
    pub size_estimate_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DatabaseRow {
    pub datid: u32,
    pub datname: Option<String>,
    /// `None` when no interval could be derived for this row.
    pub counters: Option<DatabaseCounters>,
    pub gauges: DatabaseGauges,
    pub interval_override: Option<Interval>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DatabaseSample {
    pub interval: Option<Interval>,
    pub rows: Vec<DatabaseRow>,
}

// ----------------------------------------------------------------- relations

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TableCounters {
    pub seq_scan: u64,
    pub seq_tup_read: u64,
    /// `None` when the table has no indexes.
    pub idx_scan: Option<u64>,
    pub idx_tup_fetch: Option<u64>,
    pub n_tup_ins: u64,
    pub n_tup_upd: u64,
    pub n_tup_del: u64,
    pub n_tup_hot_upd: u64,
    /// PostgreSQL 16+.
    pub n_tup_newpage_upd: Option<u64>,
    pub vacuum_count: u64,
    pub autovacuum_count: u64,
    pub analyze_count: u64,
    pub autoanalyze_count: u64,
    pub heap_blks_read: u64,
    pub heap_blks_hit: u64,
    pub idx_blks_read: Option<u64>,
    pub idx_blks_hit: Option<u64>,
    pub toast_blks_read: Option<u64>,
    pub toast_blks_hit: Option<u64>,
    /// PostgreSQL 18+.
    pub total_vacuum_time: Option<Millis>,
    pub total_autovacuum_time: Option<Millis>,
    pub total_analyze_time: Option<Millis>,
    pub total_autoanalyze_time: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PgMaintenance {
    pub filenode: u32,
    /// Database statistics reset clock, microseconds since Unix epoch.
    pub stats_reset: Option<i64>,
    pub track_counts: bool,
    pub ordinary_enabled: bool,
    pub reltuples: f32,
    pub pages: u32,
    pub frozen_pages: Option<u32>,
    pub xid_age: Option<i32>,
    pub mxid_age: Option<i32>,
    pub xid_limit: u32,
    pub mxid_limit: u32,
    pub vacuum_base: u32,
    pub vacuum_scale: f32,
    pub vacuum_cap: Option<i32>,
    pub insert_base: i32,
    pub insert_scale: f32,
    pub analyze_base: u32,
    pub analyze_scale: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableGauges {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<PgMaintenance>,
    /// Statistics-system estimates, not exact counts.
    pub n_live_tup_estimate: u64,
    pub n_dead_tup_estimate: u64,
    pub n_mod_since_analyze_estimate: u64,
    pub n_ins_since_vacuum_estimate: u64,
    /// `relpages * block_size` as of the last VACUUM/ANALYZE/CREATE INDEX.
    /// Exact sizes (`pg_relation_size`) are not collected because they take
    /// an AccessShareLock per relation and can queue behind DDL.
    pub size_estimate_bytes: Option<u64>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_vacuum: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_autovacuum: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_analyze: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_autoanalyze: Option<OffsetDateTime>,
    /// PostgreSQL 16+.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seq_scan: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_idx_scan: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableRow {
    pub relid: u32,
    pub schema: Option<String>,
    pub name: Option<String>,
    pub counters: Option<TableCounters>,
    pub gauges: TableGauges,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IndexCounters {
    pub idx_scan: u64,
    pub idx_tup_read: u64,
    pub idx_tup_fetch: u64,
    pub idx_blks_read: u64,
    pub idx_blks_hit: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndexRow {
    pub indexrelid: u32,
    pub relid: u32,
    pub schema: Option<String>,
    pub name: Option<String>,
    pub counters: Option<IndexCounters>,
    pub size_estimate_bytes: Option<u64>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_idx_scan: Option<OffsetDateTime>,
    /// Since protocol 1.1. Absent from 1.0 producers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<IndexDefinition>,
}

/// Structural index metadata from `pg_index`/`pg_am`/`pg_constraint`
/// (protocol 1.1). Never contains expression or predicate text.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDefinition {
    /// `pg_am.amname` (btree, hash, gin, gist, brin, spgist, or an extension's).
    pub access_method: String,
    pub is_unique: bool,
    pub is_primary: bool,
    pub is_exclusion: bool,
    /// `indisvalid`: false for a failed or in-progress concurrent build.
    pub is_valid: bool,
    /// Has a predicate (`WHERE` clause); the predicate itself is not collected.
    pub is_partial: bool,
    /// At least one key is an expression; expressions are not collected.
    pub has_expressions: bool,
    /// Key column attribute numbers in index order (0 = expression).
    pub key_attnums: Vec<i16>,
    /// `INCLUDE` column attribute numbers.
    pub included_attnums: Vec<i16>,
    /// `pg_constraint.contype` of constraints using this index (`p`, `u`,
    /// `x`, and `f` for foreign keys that reference it), sorted.
    pub constraint_types: Vec<String>,
    /// Key then included column names (`None` for expressions); only with
    /// `include_object_names`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_names: Option<Vec<Option<String>>>,
    /// Sampled structural metadata for this observation only, since 1.3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantics: Option<IndexSemantics>,
}

pub const MAX_DETAILED_INDEXES: usize = 128;
pub const MAX_INDEX_ATTRIBUTES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSemantics {
    pub opclass_oids: Vec<u32>,
    pub collation_oids: Vec<u32>,
    /// Access-method-specific pg_index.indoption bits, one per key.
    pub key_options: Vec<i16>,
    pub is_ready: bool,
    pub is_live: bool,
    pub is_replica_identity: bool,
    pub is_clustered: bool,
    pub check_xmin: bool,
    /// Either the index or its table is a partition.
    pub is_partition: bool,
    pub is_partitioned: bool,
    /// Reloptions or index-attribute options are present; their values are private.
    pub has_custom_options: bool,
}

impl IndexDefinition {
    pub fn constraint_backed(&self) -> bool {
        self.is_primary || self.is_unique || self.is_exclusion || !self.constraint_types.is_empty()
    }

    pub fn validate_semantics(&self) -> Result<(), InvalidValue> {
        let Some(s) = &self.semantics else { return Ok(()) };
        let nkeys = self.key_attnums.len();
        if nkeys == 0
            || nkeys.saturating_add(self.included_attnums.len()) > MAX_INDEX_ATTRIBUTES
            || s.opclass_oids.len() != nkeys
            || s.collation_oids.len() != nkeys
            || s.key_options.len() != nkeys
            || s.opclass_oids.contains(&0)
            || self.key_attnums.contains(&0) != self.has_expressions
            || self.included_attnums.iter().any(|&a| a <= 0)
        {
            return Err(InvalidValue("inconsistent detailed index metadata"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressPhase {
    Initializing,
    #[serde(rename = "scanning heap")]
    ScanningHeap,
    #[serde(rename = "vacuuming indexes")]
    VacuumingIndexes,
    #[serde(rename = "vacuuming heap")]
    VacuumingHeap,
    #[serde(rename = "cleaning up indexes")]
    CleaningIndexes,
    #[serde(rename = "truncating heap")]
    TruncatingHeap,
    #[serde(rename = "performing final cleanup")]
    FinalCleanup,
    #[serde(rename = "acquiring sample rows")]
    Sampling,
    #[serde(rename = "acquiring inherited sample rows")]
    SamplingChildren,
    #[serde(rename = "computing statistics")]
    Computing,
    #[serde(rename = "computing extended statistics")]
    ComputingExtended,
    #[serde(rename = "finalizing analyze")]
    Finalizing,
    #[serde(other)]
    Other,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceProgress {
    pub relation: u32,
    pub phase: ProgressPhase,
    pub processed: Option<u64>,
    pub total: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceContext {
    pub database_xid_age: i32,
    pub database_mxid_age: i32,
    pub xid_limit: u32,
    pub mxid_limit: u32,
    pub backend_visible: bool,
    pub backend_xmin_age: Option<i32>,
    pub slots_visible: bool,
    pub slot_xmin_age: Option<i32>,
    pub prepared_visible: bool,
    pub prepared_xid_age: Option<i32>,
    pub vacuum: Option<Vec<MaintenanceProgress>>,
    pub analyze: Option<Vec<MaintenanceProgress>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ColumnShape {
    pub attnum: i16,
    pub type_oid: u32,
    pub type_modifier: i32,
    pub not_null: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConstraintShape {
    pub oid: u32,
    pub validated: bool,
    pub referenced_relation_oid: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelationShape {
    pub relation_oid: u32,
    pub filenode: u32,
    pub partition: bool,
    pub columns: Vec<ColumnShape>,
    pub constraints: Vec<ConstraintShape>,
    pub columns_truncated: bool,
    pub constraints_truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelationsSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_sample: Option<Vec<RelationShape>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_context: Option<MaintenanceContext>,
    pub interval: Option<Interval>,
    pub tables: Vec<TableRow>,
    pub indexes: Vec<IndexRow>,
}

// ------------------------------------------------------------------ activity

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabeledCount {
    pub label: String,
    pub count: u32,
}

/// Point-in-time session summary from `pg_stat_activity`. Query text,
/// application names, user names and client addresses are never exported.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionCapacity {
    /// All visible client backends, including this observer, across the cluster.
    pub cluster_clients: u32,
    pub superuser_reserved: u32,
    /// Zero on versions preceding reserved_connections.
    pub role_reserved: u32,
    /// None for an unlimited current database.
    pub database_limit: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActivitySample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_capacity: Option<ConnectionCapacity>,
    pub client_backends: u32,
    pub max_connections: Option<u32>,
    pub by_state: Vec<LabeledCount>,
    pub by_wait_event_type: Vec<LabeledCount>,
    pub waiting_on_lock: u32,
    pub idle_in_transaction: u32,
    pub oldest_xact_age: Option<Millis>,
    pub oldest_active_query_age: Option<Millis>,
    pub oldest_idle_in_transaction_age: Option<Millis>,
    /// `age(backend_xmin)` maximum: transactions holding back cleanup horizon.
    pub max_backend_xmin_age_xids: Option<u64>,
    /// Client backend rows whose details were hidden by PostgreSQL.
    pub hidden_sessions: u32,
}

// --------------------------------------------------------------------- locks

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LockIdentity {
    pub database_oid: Option<u32>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub backend_start: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub xact_start: Option<OffsetDateTime>,
    /// OID is meaningful only in the indicated lock database.
    pub lock_database_oid: Option<u32>,
    pub lock_relation_oid: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LockSession {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<LockIdentity>,
    pub pid: i32,
    /// `None` when hidden by privileges.
    pub state: Option<String>,
    pub backend_type: Option<String>,
    pub wait_event_type: Option<String>,
    pub wait_event: Option<String>,
    /// Lock this session is waiting for, if any.
    pub waiting_lock_type: Option<String>,
    pub waiting_lock_mode: Option<String>,
    /// Since `pg_locks.waitstart` (PostgreSQL 14+). `None` if the wait started
    /// too recently for the field to be populated, or not waiting.
    pub lock_wait_duration: Option<Millis>,
    pub xact_age: Option<Millis>,
    pub query_age: Option<Millis>,
    pub query_id: Option<i64>,
    /// `pg_blocking_pids(pid)` for waiting sessions; empty otherwise.
    pub blocked_by: Vec<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitGraphSummary {
    /// Sessions waiting on a heavyweight lock.
    pub waiting_sessions: u32,
    /// Sessions that block others but are not themselves waiting on a lock.
    pub root_blockers: Vec<i32>,
    /// Longest waiter → blocker chain length (edges).
    pub max_chain_depth: u32,
    /// Cycles observed in the sampled graph (transient deadlocks, or a graph
    /// assembled from non-atomic reads).
    pub cycles: u32,
    /// Waiting sessions beyond the configured limit that were not expanded.
    pub unexpanded_waiters: u32,
}

/// A point-in-time wait-for graph. This is a **sample**: blocking events that
/// start and end between samples are invisible, and `pg_locks` and
/// `pg_stat_activity` are not read atomically with each other.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphCoverage {
    pub blocker_function_available: bool,
    pub truncated_blocker_lists: u32,
    pub unresolved_blockers: u32,
    pub unknown_waiters: u32,
}

pub const MAX_GRAPH_WAITERS: u32 = 100;
pub const MAX_BLOCKERS_PER_WAITER: usize = 8;
pub const MAX_REPLICA_SENDERS: usize = 64;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LockSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<GraphCoverage>,
    pub sessions: Vec<LockSession>,
    pub summary: WaitGraphSummary,
}

// ----------------------------------------------------------------------- wal

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WalCounters {
    pub wal_records: u64,
    pub wal_fpi: u64,
    pub wal_bytes: Option<u64>,
    pub wal_buffers_full: u64,
    /// PostgreSQL 14–17 only (moved to pg_stat_io in 18).
    pub wal_write: Option<u64>,
    pub wal_sync: Option<u64>,
    /// Requires `track_wal_io_timing`.
    pub wal_write_time: Option<Millis>,
    pub wal_sync_time: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CheckpointCounters {
    pub timed: u64,
    pub requested: u64,
    pub write_time: Millis,
    pub sync_time: Millis,
    pub buffers_written: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CheckpointInterval {
    pub interval: Interval,
    pub counters: CheckpointCounters,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WalSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoints: Option<CheckpointInterval>,
    pub interval: Option<Interval>,
    pub counters: Option<WalCounters>,
}

// ------------------------------------------------------------------------ io

/// pg_stat_io counters (PostgreSQL 16+). PostgreSQL itself reports NULL for
/// combinations where an operation is not applicable; those stay `None`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IoCounters {
    pub reads: Option<u64>,
    pub read_time: Option<Millis>,
    pub writes: Option<u64>,
    pub write_time: Option<Millis>,
    pub writebacks: Option<u64>,
    pub writeback_time: Option<Millis>,
    pub extends: Option<u64>,
    pub extend_time: Option<Millis>,
    pub hits: Option<u64>,
    pub evictions: Option<u64>,
    pub reuses: Option<u64>,
    pub fsyncs: Option<u64>,
    pub fsync_time: Option<Millis>,
    /// PostgreSQL 18+.
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
    pub extend_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IoRow {
    pub backend_type: String,
    pub object: String,
    pub context: String,
    /// PostgreSQL 16–17: bytes per operation (block size).
    pub op_bytes: Option<u64>,
    pub counters: Option<IoCounters>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IoSample {
    pub interval: Option<Interval>,
    pub rows: Vec<IoRow>,
}

// --------------------------------------------------------------- replication

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplicaStatus {
    pub pid: i32,
    pub state: Option<String>,
    pub sync_state: Option<String>,
    /// Bytes between the primary's current WAL position and each LSN.
    pub sent_lag_bytes: Option<u64>,
    pub write_lag_bytes: Option<u64>,
    pub flush_lag_bytes: Option<u64>,
    pub replay_lag_bytes: Option<u64>,
    /// Time-based lags as reported by PostgreSQL; `None` when idle or hidden.
    pub write_lag: Option<Millis>,
    pub flush_lag: Option<Millis>,
    pub replay_lag: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StandbyStatus {
    /// Age of the last replayed transaction's commit timestamp. Grows on an
    /// idle primary too, so it is not by itself evidence of lag.
    pub last_replay_age: Option<Millis>,
    pub receive_replay_lag_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlotRetention {
    pub slots: u32,
    pub inactive_slots: u32,
    /// Distance to the oldest visible restart_lsn. Not physical disk usage.
    pub max_restart_distance_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplicationSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<SlotRetention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub senders_truncated: Option<bool>,
    pub in_recovery: bool,
    pub replicas: Vec<ReplicaStatus>,
    pub standby: Option<StandbyStatus>,
}

// ----------------------------------------------------------- vacuum progress

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VacuumProgressRow {
    pub pid: i32,
    pub datid: u32,
    pub relid: u32,
    pub phase: String,
    pub heap_blks_total: u64,
    pub heap_blks_scanned: u64,
    pub heap_blks_vacuumed: u64,
    pub index_vacuum_count: u64,
    /// PostgreSQL 17+.
    pub indexes_total: Option<u64>,
    pub indexes_processed: Option<u64>,
    /// PostgreSQL 17+ (bytes); `max_dead_tuples`/`num_dead_tuples` before 17.
    pub dead_tuple_bytes: Option<u64>,
    pub max_dead_tuple_bytes: Option<u64>,
    pub num_dead_item_ids: Option<u64>,
    pub max_dead_tuples: Option<u64>,
    pub num_dead_tuples: Option<u64>,
    /// PostgreSQL 18+.
    pub delay_time: Option<Millis>,
    pub running_for: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VacuumProgressSample {
    pub rows: Vec<VacuumProgressRow>,
}

impl PgMaintenance {
    pub fn same_settings(&self, other: &Self) -> bool {
        self.ordinary_enabled == other.ordinary_enabled
            && self.track_counts == other.track_counts
            && self.vacuum_base == other.vacuum_base
            && self.vacuum_scale.to_bits() == other.vacuum_scale.to_bits()
            && self.vacuum_cap == other.vacuum_cap
            && self.insert_base == other.insert_base
            && self.insert_scale.to_bits() == other.insert_scale.to_bits()
            && self.analyze_base == other.analyze_base
            && self.analyze_scale.to_bits() == other.analyze_scale.to_bits()
            && self.xid_limit == other.xid_limit
            && self.mxid_limit == other.mxid_limit
    }
}
