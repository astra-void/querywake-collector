//! Statistics source queries.
//!
//! Rules for every query in this module:
//! * only catalog/statistics views and functions are read, never application
//!   tables;
//! * every optional column goes through [`Capabilities::col_or_null`], so the
//!   same code is correct on PostgreSQL 14–18 and on servers that diverge;
//! * row counts are bounded with `LIMIT n+1` to detect truncation;
//! * counters are cast to `int8`/`float8` in SQL and range-checked in Rust;
//! * timing columns are returned as NULL when the controlling setting is off,
//!   because PostgreSQL would report zero.

pub mod activity;
pub mod database;
pub mod io;
pub mod locks;
pub mod maintenance;
pub mod relations;
pub mod replication;
pub mod statements;
pub mod vacuum;
pub mod wal;

use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{opt_i64, opt_string, opt_ts, ts_req, u32_req, u64_req};
use crate::error::PgError;
use sqlx::postgres::PgConnection;
use time::OffsetDateTime;

/// Values that identify the source and its lifetime, read with every sample.
#[derive(Clone, Debug)]
pub struct EpochRead {
    pub sampled_at: OffsetDateTime,
    pub postmaster_start: OffsetDateTime,
    pub system_identifier: Option<u64>,
    pub server_version_num: u32,
    pub database_oid: u32,
    pub database_name: String,
    pub in_recovery: bool,
    /// Backend address as reported by PostgreSQL, used only locally for epochs.
    pub server_addr: Option<std::net::IpAddr>,
    pub session_safe: bool,
    pub pgss_stats_reset: Option<OffsetDateTime>,
    pub pgss_dealloc: Option<u64>,
}

pub async fn read_epoch(conn: &mut PgConnection, caps: &Capabilities) -> Result<EpochRead, PgError> {
    let sysid =
        if caps.can_read_control_system { "(select system_identifier from pg_catalog.pg_control_system())::int8" } else { "null::int8" };
    let (pgss_cols, pgss_from) = match (&caps.pgss_schema, caps.pgss_info_readable) {
        (Some(s), true) => (
            "i.dealloc::int8 as dealloc, i.stats_reset as pgss_reset".to_string(),
            format!(" left join {s}.pg_stat_statements_info i on true"),
        ),
        _ => ("null::int8 as dealloc, null::timestamptz as pgss_reset".to_string(), String::new()),
    };
    let sql = format!(
        "select clock_timestamp() as sampled_at, pg_postmaster_start_time() as pm, \
         current_setting('server_version_num')::int8 as v, d.oid::int8 as dboid, d.datname::text as dbname, \
         pg_is_in_recovery() as rec, pg_catalog.host(pg_catalog.inet_server_addr()) as addr, \
         current_setting('transaction_read_only') = 'on' and current_setting('search_path') = 'pg_catalog' \
           and current_setting('statement_timeout') <> '0' and current_setting('lock_timeout') <> '0' as safe, {sysid} as sysid, {pgss_cols} \
         from pg_catalog.pg_database d{pgss_from} where d.datname = current_database()"
    );
    let row = sqlx::query(audited(sql)).fetch_one(&mut *conn).await?;
    Ok(EpochRead {
        sampled_at: ts_req(&row, "sampled_at")?,
        postmaster_start: ts_req(&row, "pm")?,
        system_identifier: opt_i64(&row, "sysid")?.map(|v| u64::from_ne_bytes(v.to_ne_bytes())),
        server_version_num: u32_req(&row, "v")?,
        database_oid: u32_req(&row, "dboid")?,
        database_name: opt_string(&row, "dbname")?.unwrap_or_default(),
        in_recovery: crate::decode::opt_bool(&row, "rec")?.unwrap_or(false),
        server_addr: opt_string(&row, "addr")?.and_then(|addr| addr.parse().ok()),
        session_safe: crate::decode::opt_bool(&row, "safe")? == Some(true),
        pgss_stats_reset: opt_ts(&row, "pgss_reset")?,
        pgss_dealloc: match opt_i64(&row, "dealloc")? {
            Some(_) => Some(u64_req(&row, "dealloc")?),
            None => None,
        },
    })
}

/// Truncation-aware result of a bounded query.
#[derive(Clone, Debug)]
pub struct Bounded<T> {
    pub rows: Vec<T>,
    pub truncated: bool,
    pub limit: u32,
}

pub(crate) fn bound<T>(mut rows: Vec<T>, limit: u32) -> Bounded<T> {
    let cap = usize::try_from(limit).unwrap_or(usize::MAX);
    let truncated = rows.len() > cap;
    rows.truncate(cap);
    Bounded { rows, truncated, limit }
}

/// `SQL expr` that is NULL when `track_io_timing` is off.
pub(crate) fn io_timing(caps: &Capabilities, expr: &str, alias: &str) -> String {
    if caps.report.setting_on("track_io_timing") { format!("({expr})::float8 as {alias}") } else { format!("null::float8 as {alias}") }
}
