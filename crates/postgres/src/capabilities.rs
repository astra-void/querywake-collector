//! Capability discovery.
//!
//! Capabilities are discovered from the catalog and by probing, never inferred
//! from `server_version_num` alone: managed providers backport, rename or hide
//! things, and an installed extension may not be loaded.

use crate::decode::audited;
use crate::decode::{opt_bool, opt_string, quote_ident};
use crate::error::PgError;
use querywake_protocol::capability::{
    Availability, CapabilityReport, ExtensionState, RolePrivileges, SettingValue, SourceCapability, UnavailableReason,
};
use querywake_protocol::{ErrorClass, FieldAvailability};
use sha2::{Digest, Sha256};
use sqlx::Executor;
use sqlx::postgres::PgConnection;
use std::collections::{BTreeMap, BTreeSet};

/// Catalog views whose column sets are discovered.
pub const VIEWS: &[&str] = &[
    "pg_class",
    "pg_stat_activity",
    "pg_stat_database",
    "pg_stat_user_tables",
    "pg_stat_user_indexes",
    "pg_statio_user_tables",
    "pg_statio_user_indexes",
    "pg_locks",
    "pg_stat_io",
    "pg_stat_wal",
    "pg_stat_replication",
    "pg_stat_progress_vacuum",
    "pg_stat_progress_analyze",
    "pg_replication_slots",
    "pg_prepared_xacts",
    "pg_stat_checkpointer",
    "pg_stat_bgwriter",
];

/// Settings that change the meaning or availability of collected values.
pub const SETTINGS: &[&str] = &[
    "server_version_num",
    "block_size",
    "track_counts",
    "track_io_timing",
    "track_wal_io_timing",
    "track_activities",
    "track_activity_query_size",
    "compute_query_id",
    "stats_fetch_consistency",
    "shared_preload_libraries",
    "pg_stat_statements.max",
    "pg_stat_statements.track",
    "pg_stat_statements.track_planning",
    "pg_stat_statements.track_utility",
    "pg_stat_statements.save",
    "max_connections",
    "superuser_reserved_connections",
    "reserved_connections",
    "work_mem",
    "shared_buffers",
    "effective_cache_size",
    "random_page_cost",
    "seq_page_cost",
    "max_parallel_workers_per_gather",
    "checkpoint_timeout",
    "checkpoint_completion_target",
    "max_wal_size",
    "autovacuum_vacuum_scale_factor",
    "log_min_duration_statement",
    "default_transaction_read_only",
];

/// Optional columns we read per view; their absence is reported explicitly.
const OPTIONAL_COLUMNS: &[(&str, &[&str])] = &[
    (
        "pg_stat_statements",
        &[
            "blk_read_time",
            "blk_write_time",
            "shared_blk_read_time",
            "shared_blk_write_time",
            "local_blk_read_time",
            "local_blk_write_time",
            "temp_blk_read_time",
            "temp_blk_write_time",
            "stats_since",
            "toplevel",
            "plans",
            "total_plan_time",
            "wal_records",
            "wal_bytes",
        ],
    ),
    ("pg_stat_database", &["parallel_workers_to_launch", "parallel_workers_launched", "session_time"]),
    (
        "pg_stat_user_tables",
        &[
            "n_tup_newpage_upd",
            "last_seq_scan",
            "last_idx_scan",
            "n_ins_since_vacuum",
            "total_vacuum_time",
            "total_autovacuum_time",
            "total_analyze_time",
            "total_autoanalyze_time",
            "stats_reset",
        ],
    ),
    ("pg_stat_user_indexes", &["last_idx_scan", "stats_reset"]),
    ("pg_locks", &["waitstart"]),
    ("pg_stat_wal", &["wal_write", "wal_sync", "wal_write_time", "wal_sync_time", "wal_buffers_full"]),
    ("pg_stat_io", &["op_bytes", "read_bytes", "write_bytes", "extend_bytes"]),
    (
        "pg_stat_progress_vacuum",
        &[
            "max_dead_tuples",
            "num_dead_tuples",
            "max_dead_tuple_bytes",
            "dead_tuple_bytes",
            "num_dead_item_ids",
            "indexes_total",
            "indexes_processed",
            "delay_time",
        ],
    ),
];

/// Discovered capabilities, used both for the exported report and for
/// building version-correct SQL.
#[derive(Clone, Debug)]
pub struct Capabilities {
    pub report: CapabilityReport,
    /// Columns per view (and for `pg_stat_statements`, of the extension view).
    pub columns: BTreeMap<String, BTreeSet<String>>,
    /// Schema-qualified, quoted name of the pg_stat_statements function and
    /// info view, when the extension is ready.
    pub pgss_schema: Option<String>,
    pub pgss_info_readable: bool,
    pub can_read_control_system: bool,
    pub can_call_blocking_pids: bool,
}

impl Capabilities {
    pub fn has_column(&self, view: &str, col: &str) -> bool {
        self.columns.get(view).is_some_and(|c| c.contains(col))
    }

    pub fn source_available(&self, source: &str) -> bool {
        self.report.source(source).is_some_and(|s| s.availability.is_available())
    }

    /// `expr` if the column exists, otherwise a typed NULL with the same alias.
    pub fn col_or_null(&self, view: &str, col: &str, sql_type: &str) -> String {
        if self.has_column(view, col) { format!("{col}::{sql_type} as {col}") } else { format!("null::{sql_type} as {col}") }
    }

    pub fn pgss_ready(&self) -> bool {
        matches!(self.report.pg_stat_statements, ExtensionState::Ready { .. }) && self.pgss_schema.is_some()
    }

    pub fn block_size(&self) -> u64 {
        self.report.setting("block_size").and_then(|v| v.parse().ok()).unwrap_or(8192)
    }

    /// Fields of a category that are unavailable, for the batch envelope.
    pub fn unavailable_fields(&self, category: &str) -> Vec<FieldAvailability> {
        let mut out = Vec::new();
        let io_timing = self.report.setting_on("track_io_timing");
        let wal_timing = self.report.setting_on("track_wal_io_timing");
        let missing = |view: &str, col: &str| !self.has_column(view, col);
        let mut push =
            |field: &str, reason: UnavailableReason| out.push(FieldAvailability { field: format!("{category}.{field}"), reason });
        let not_provided = || UnavailableReason::NotProvidedByServer;
        let io_off = || UnavailableReason::SettingDisabled { setting: "track_io_timing".into() };
        match category {
            "statements" => {
                if !self.report.setting_on("pg_stat_statements.track_planning") {
                    for f in ["plans", "total_plan_time", "mean_plan_time"] {
                        push(f, UnavailableReason::SettingDisabled { setting: "pg_stat_statements.track_planning".into() });
                    }
                }
                for (f, col) in [
                    ("shared_blk_read_time", "shared_blk_read_time"),
                    ("shared_blk_write_time", "shared_blk_write_time"),
                    ("local_blk_read_time", "local_blk_read_time"),
                    ("local_blk_write_time", "local_blk_write_time"),
                    ("temp_blk_read_time", "temp_blk_read_time"),
                    ("temp_blk_write_time", "temp_blk_write_time"),
                ] {
                    if missing("pg_stat_statements", col) {
                        push(f, not_provided());
                    } else if !io_timing {
                        push(f, io_off());
                    }
                }
                if !io_timing {
                    push("blk_read_time", io_off());
                    push("blk_write_time", io_off());
                }
            }
            "database" => {
                if !io_timing {
                    push("blk_read_time", io_off());
                    push("blk_write_time", io_off());
                }
                if missing("pg_stat_database", "parallel_workers_to_launch") {
                    push("parallel_workers_to_launch", not_provided());
                    push("parallel_workers_launched", not_provided());
                }
            }
            "relations" => {
                if !self.report.setting_on("track_counts") {
                    let reason = if self.report.setting("track_counts").is_some() {
                        UnavailableReason::SettingDisabled { setting: "track_counts".into() }
                    } else {
                        UnavailableReason::NotProvidedByServer
                    };
                    push("tables.statistics", reason.clone());
                    push("indexes.idx_scan", reason);
                }
                if missing("pg_stat_user_tables", "n_ins_since_vacuum") {
                    push("n_ins_since_vacuum", not_provided());
                }
                for col in [
                    "n_tup_newpage_upd",
                    "last_seq_scan",
                    "last_idx_scan",
                    "total_vacuum_time",
                    "total_autovacuum_time",
                    "total_analyze_time",
                    "total_autoanalyze_time",
                ] {
                    if missing("pg_stat_user_tables", col) {
                        push(col, not_provided());
                    }
                }
            }
            "wal" => {
                for col in ["wal_buffers_full", "wal_write", "wal_sync"] {
                    if missing("pg_stat_wal", col) {
                        push(col, not_provided());
                    }
                }
                for col in ["wal_write_time", "wal_sync_time"] {
                    if missing("pg_stat_wal", col) {
                        push(col, not_provided());
                    } else if !wal_timing {
                        push(col, UnavailableReason::SettingDisabled { setting: "track_wal_io_timing".into() });
                    }
                }
            }
            "io" => {
                if !io_timing {
                    for f in ["read_time", "write_time", "writeback_time", "extend_time", "fsync_time"] {
                        push(f, io_off());
                    }
                }
                for col in ["read_bytes", "write_bytes", "extend_bytes", "op_bytes"] {
                    if missing("pg_stat_io", col) {
                        push(col, not_provided());
                    }
                }
            }
            "locks" => {
                if missing("pg_locks", "waitstart") {
                    push("lock_wait_duration", not_provided());
                }
                if !self.can_call_blocking_pids {
                    push("blocked_by", UnavailableReason::InsufficientPrivilege { required: "EXECUTE on pg_blocking_pids".into() });
                }
            }
            _ => {}
        }
        out
    }
}

/// Runs discovery on one connection.
pub async fn discover(conn: &mut PgConnection) -> Result<Capabilities, PgError> {
    let base = conn
        .fetch_one(
            "select current_setting('server_version_num')::int8 as v, current_setting('server_version') as sv, \
             pg_is_in_recovery() as rec, r.rolsuper as su, \
             (select pg_has_role(current_user, oid, 'USAGE') from pg_roles where rolname = 'pg_monitor') as mon, \
             (select pg_has_role(current_user, oid, 'USAGE') from pg_roles where rolname = 'pg_read_all_stats') as ras, \
             (select pg_has_role(current_user, oid, 'USAGE') from pg_roles where rolname = 'pg_read_all_settings') as rset, \
             (select pg_has_role(current_user, oid, 'USAGE') from pg_roles where rolname = 'pg_stat_scan_tables') as sst, \
             current_setting('default_transaction_read_only') = 'on' as ro, \
             has_function_privilege(to_regprocedure('pg_catalog.pg_control_system()'), 'execute') as ctl, \
             has_function_privilege(to_regprocedure('pg_catalog.pg_blocking_pids(integer)'), 'execute') as bpids \
             from pg_roles r where r.rolname = current_user",
        )
        .await?;
    let server_version_num = crate::decode::u32_req(&base, "v")?;
    let server_version = opt_string(&base, "sv")?.unwrap_or_default();
    let flag = |c: &str| opt_bool(&base, c).map(|v| v.unwrap_or(false));
    let role = RolePrivileges {
        is_superuser: flag("su")?,
        pg_monitor: flag("mon")?,
        pg_read_all_stats: flag("ras")?,
        pg_read_all_settings: flag("rset")?,
        pg_stat_scan_tables: flag("sst")?,
        session_read_only: flag("ro")?,
    };
    let in_recovery = flag("rec")?;
    let can_read_control_system = flag("ctl")?;
    let can_call_blocking_pids = flag("bpids")?;

    // Column sets of catalog views.
    let mut columns: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut view_select: BTreeMap<String, bool> = BTreeMap::new();
    let rows = sqlx::query(
        "select c.relname::text as v, a.attname::text as col, has_table_privilege(c.oid, 'select') as can_select \
         from pg_class c join pg_namespace n on n.oid = c.relnamespace \
         join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped \
         where n.nspname = 'pg_catalog' and c.relname = any($1)",
    )
    .bind(VIEWS.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
    .fetch_all(&mut *conn)
    .await?;
    for r in &rows {
        let v = opt_string(r, "v")?.unwrap_or_default();
        let c = opt_string(r, "col")?.unwrap_or_default();
        view_select.insert(v.clone(), opt_bool(r, "can_select")?.unwrap_or(false));
        columns.entry(v).or_default().insert(c);
    }

    // Settings.
    let setting_rows = sqlx::query("select name, setting, unit from pg_settings where name = any($1)")
        .bind(SETTINGS.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
        .fetch_all(&mut *conn)
        .await?;
    let mut found: BTreeMap<String, SettingValue> = BTreeMap::new();
    for r in &setting_rows {
        let name = opt_string(r, "name")?.unwrap_or_default();
        found.insert(name.clone(), SettingValue { name, value: opt_string(r, "setting")?, unit: opt_string(r, "unit")? });
    }
    let settings: Vec<SettingValue> =
        SETTINGS.iter().map(|n| found.remove(*n).unwrap_or(SettingValue { name: (*n).to_string(), value: None, unit: None })).collect();

    // pg_stat_statements: installed? which schema? loaded?
    let ext = sqlx::query(
        "select n.nspname::text as schema, e.extversion::text as version from pg_extension e \
         join pg_namespace n on n.oid = e.extnamespace where e.extname = 'pg_stat_statements'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    let mut pgss_schema = None;
    let mut pgss_info_readable = false;
    let mut pgss_info_denied = false;
    let pg_stat_statements = match ext {
        None => ExtensionState::NotInstalled,
        Some(r) => {
            let schema = opt_string(&r, "schema")?.unwrap_or_else(|| "public".into());
            let version = opt_string(&r, "version")?.unwrap_or_default();
            let q = quote_ident(&schema);
            let probe = format!("select 1 from {q}.pg_stat_statements(false) limit 1");
            match sqlx::query(audited(probe)).fetch_optional(&mut *conn).await.map_err(PgError::from) {
                Ok(_) => {
                    let cols = sqlx::query(
                        "select c.relname::text as view, a.attname::text as col, has_table_privilege(c.oid, 'select') as allowed \
                         from pg_attribute a join pg_class c on c.oid = a.attrelid \
                         join pg_namespace n on n.oid = c.relnamespace \
                         where n.nspname = $1 and c.relname in ('pg_stat_statements','pg_stat_statements_info') \
                           and a.attnum > 0 and not a.attisdropped",
                    )
                    .bind(&schema)
                    .fetch_all(&mut *conn)
                    .await?;
                    let mut info = BTreeSet::new();
                    let mut set = BTreeSet::new();
                    for row in &cols {
                        let Some(col) = opt_string(row, "col")? else { continue };
                        match opt_string(row, "view")?.as_deref() {
                            Some("pg_stat_statements") => {
                                set.insert(col);
                            }
                            Some("pg_stat_statements_info") => {
                                if opt_bool(row, "allowed")? == Some(true) {
                                    info.insert(col);
                                } else {
                                    pgss_info_denied = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    pgss_info_readable = info.contains("stats_reset") && info.contains("dealloc");
                    columns.insert("pg_stat_statements".into(), set);
                    pgss_schema = Some(q);
                    ExtensionState::Ready { version }
                }
                // object_not_in_prerequisite_state: "must be loaded via shared_preload_libraries"
                Err(e) if e.sqlstate() == Some("55000") => ExtensionState::InstalledNotLoaded { version },
                Err(e) => ExtensionState::Unknown { error: e.class() },
            }
        }
    };

    // Source availability.
    let mut sources = Vec::new();
    let view_source = |name: &str| -> SourceCapability {
        let availability = match (columns.contains_key(name), view_select.get(name)) {
            (false, _) => Availability::Unavailable(UnavailableReason::NotProvidedByServer),
            (true, Some(false)) => {
                Availability::Unavailable(UnavailableReason::InsufficientPrivilege { required: format!("SELECT on {name}") })
            }
            _ => Availability::Available,
        };
        let missing_columns = if !columns.contains_key(name) {
            Vec::new()
        } else {
            OPTIONAL_COLUMNS
                .iter()
                .find(|(v, _)| *v == name)
                .map(|(_, cols)| {
                    cols.iter().filter(|c| !columns.get(name).is_some_and(|s| s.contains(**c))).map(|c| (*c).to_string()).collect()
                })
                .unwrap_or_default()
        };
        SourceCapability { source: name.to_string(), availability, missing_columns }
    };
    for v in VIEWS {
        sources.push(view_source(v));
    }
    let pgss_availability = match &pg_stat_statements {
        ExtensionState::Ready { .. } => Availability::Available,
        ExtensionState::NotInstalled => {
            Availability::Unavailable(UnavailableReason::ExtensionNotInstalled { extension: "pg_stat_statements".into() })
        }
        ExtensionState::InstalledNotLoaded { .. } => {
            Availability::Unavailable(UnavailableReason::ExtensionNotLoaded { extension: "pg_stat_statements".into() })
        }
        ExtensionState::Unknown { error } => Availability::Unavailable(UnavailableReason::CollectionFailed { error: error.clone() }),
    };
    let pgss_missing = if pgss_availability.is_available() {
        OPTIONAL_COLUMNS
            .iter()
            .find(|(v, _)| *v == "pg_stat_statements")
            .map(|(_, cols)| {
                cols.iter()
                    .filter(|c| !columns.get("pg_stat_statements").is_some_and(|s| s.contains(**c)))
                    .map(|c| (*c).to_string())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    sources.push(SourceCapability { source: "pg_stat_statements".into(), availability: pgss_availability, missing_columns: pgss_missing });
    sources.push(SourceCapability {
        source: "pg_stat_statements_info".into(),
        availability: if pgss_info_readable {
            Availability::Available
        } else if pgss_info_denied {
            Availability::Unavailable(UnavailableReason::InsufficientPrivilege { required: "SELECT on pg_stat_statements_info".into() })
        } else {
            Availability::Unavailable(UnavailableReason::NotProvidedByServer)
        },
        missing_columns: Vec::new(),
    });
    let fn_source = |name: &str, ok: bool| SourceCapability {
        source: name.into(),
        availability: if ok {
            Availability::Available
        } else {
            Availability::Unavailable(UnavailableReason::InsufficientPrivilege { required: format!("EXECUTE on {name}") })
        },
        missing_columns: Vec::new(),
    };
    sources.push(fn_source("pg_control_system", can_read_control_system));
    sources.push(fn_source("pg_blocking_pids", can_call_blocking_pids));
    // Visibility of other sessions' details and other roles' statements.
    let stats_visibility = if role.is_superuser || role.pg_read_all_stats {
        Availability::Available
    } else {
        Availability::Unavailable(UnavailableReason::InsufficientPrivilege { required: "pg_read_all_stats (via pg_monitor)".into() })
    };
    sources.push(SourceCapability {
        source: "all_sessions_visibility".into(),
        availability: stats_visibility,
        missing_columns: Vec::new(),
    });

    let mut report = CapabilityReport {
        collection: None,
        server_version_num,
        server_version,
        in_recovery,
        role,
        pg_stat_statements,
        settings,
        sources,
        fingerprint: String::new(),
    };
    report.fingerprint = fingerprint(&report);
    Ok(Capabilities { report, columns, pgss_schema, pgss_info_readable, can_read_control_system, can_call_blocking_pids })
}

/// Stable content hash of a report (with its own fingerprint field blanked).
pub fn fingerprint(report: &CapabilityReport) -> String {
    let mut r = report.clone();
    r.fingerprint.clear();
    let bytes = serde_json::to_vec(&r).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// For callers that need to report a discovery failure in a typed way.
pub fn discovery_failure(e: &PgError) -> ErrorClass {
    e.class()
}
