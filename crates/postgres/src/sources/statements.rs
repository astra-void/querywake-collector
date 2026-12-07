//! pg_stat_statements.

use super::{Bounded, bound, io_timing};
use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{millis_req, opt_bool, opt_i64, opt_millis, opt_string, opt_ts, opt_u64, u32_req, u64_req};
use crate::error::PgError;
use querywake_protocol::metrics::{StatementCounters, StatementKey};
use sqlx::postgres::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementScope {
    /// Only statements executed in the connected database.
    Database,
    /// All databases of the cluster (pg_stat_statements is cluster-wide).
    Cluster,
}

#[derive(Clone, Debug)]
pub struct StatementRead {
    pub key: StatementKey,
    pub counters: StatementCounters,
    pub stats_since: Option<OffsetDateTime>,
}

#[derive(Clone, Debug)]
pub struct StatementsRead {
    pub entries: Bounded<StatementRead>,
    /// Visible rows with NULL queryid (hidden by insufficient privilege).
    pub without_queryid: u32,
    pub total_rows: u64,
}

/// Does a non-empty cross-role workload expose statement IDs? No text is
/// requested, and absence of cross-role activity is not proof of visibility.
pub async fn cross_role_visibility(conn: &mut PgConnection, caps: &Capabilities) -> Result<Option<bool>, PgError> {
    let Some(schema) = caps.pgss_schema.as_deref().filter(|_| caps.pgss_ready()) else { return Ok(None) };
    let sql = format!(
        "select bool_and(queryid is not null) from {schema}.pg_stat_statements(false)          where dbid = (select oid from pg_catalog.pg_database where datname = current_database())            and userid <> (select oid from pg_catalog.pg_roles where rolname = current_user)"
    );
    Ok(sqlx::query_scalar(audited(sql)).fetch_one(conn).await?)
}

pub async fn read(conn: &mut PgConnection, caps: &Capabilities, scope: StatementScope, limit: u32) -> Result<StatementsRead, PgError> {
    let Some(schema) = caps.pgss_schema.as_deref().filter(|_| caps.pgss_ready()) else {
        return Err(PgError::Config("pg_stat_statements is not ready".into()));
    };
    let v = "pg_stat_statements";
    let has = |c: &str| caps.has_column(v, c);
    let planning = caps.report.setting_on("pg_stat_statements.track_planning") && has("plans") && has("total_plan_time");
    // PostgreSQL 17 split blk_*_time into shared_/local_; keep a combined
    // shared+local value that means the same thing on every version.
    let (blk_read, blk_write) =
        if ["shared_blk_read_time", "local_blk_read_time", "shared_blk_write_time", "local_blk_write_time"].into_iter().all(has) {
            ("shared_blk_read_time + local_blk_read_time", "shared_blk_write_time + local_blk_write_time")
        } else if has("blk_read_time") && has("blk_write_time") {
            ("blk_read_time", "blk_write_time")
        } else {
            ("null", "null")
        };
    let timing_or_null = |col: &str| if has(col) { io_timing(caps, col, col) } else { format!("null::float8 as {col}") };
    let scope_filter = match scope {
        StatementScope::Database => "where dbid = (select oid from pg_catalog.pg_database where datname = current_database())",
        StatementScope::Cluster => "",
    };
    let sql = format!(
        "select * from ( \
           select userid::int8 as userid, dbid::int8 as dbid, queryid, toplevel, \
             calls, total_exec_time, rows, \
             {plans}, {plan_time}, \
             shared_blks_hit, shared_blks_read, shared_blks_dirtied, shared_blks_written, \
             local_blks_hit, local_blks_read, local_blks_dirtied, local_blks_written, \
             temp_blks_read, temp_blks_written, \
             {blk_read}, {blk_write}, \
             {sbr}, {sbw}, {lbr}, {lbw}, {tbr}, {tbw}, \
             wal_records, wal_fpi, \
             case when wal_bytes <= 9223372036854775807 then wal_bytes::int8 end as wal_bytes, \
             {stats_since}, \
             count(*) over () as total_rows, \
             count(*) filter (where queryid is null) over () as null_rows \
           from {schema}.pg_stat_statements(false) {scope_filter} \
         ) s where queryid is not null order by total_exec_time desc limit {lim}",
        plans = if planning { "plans" } else { "null::int8 as plans" },
        plan_time = if planning { "total_plan_time" } else { "null::float8 as total_plan_time" },
        blk_read = io_timing(caps, blk_read, "blk_read_time"),
        blk_write = io_timing(caps, blk_write, "blk_write_time"),
        sbr = timing_or_null("shared_blk_read_time"),
        sbw = timing_or_null("shared_blk_write_time"),
        lbr = timing_or_null("local_blk_read_time"),
        lbw = timing_or_null("local_blk_write_time"),
        tbr = timing_or_null("temp_blk_read_time"),
        tbw = timing_or_null("temp_blk_write_time"),
        stats_since = caps.col_or_null(v, "stats_since", "timestamptz"),
        lim = u64::from(limit) + 1,
    );
    let rows = sqlx::query(audited(sql)).fetch_all(&mut *conn).await?;
    let mut out = Vec::with_capacity(rows.len());
    let mut total_rows = 0u64;
    let mut null_rows = 0u64;
    for r in &rows {
        total_rows = u64_req(r, "total_rows")?;
        null_rows = u64_req(r, "null_rows")?;
        let queryid = opt_i64(r, "queryid")?.ok_or_else(|| PgError::decode("queryid", "unexpected NULL"))?;
        out.push(StatementRead {
            key: StatementKey {
                dbid: u32_req(r, "dbid")?,
                userid: u32_req(r, "userid")?,
                queryid,
                toplevel: opt_bool(r, "toplevel")?.unwrap_or(true),
            },
            counters: StatementCounters {
                calls: u64_req(r, "calls")?,
                total_exec_time: millis_req(r, "total_exec_time")?,
                rows: u64_req(r, "rows")?,
                plans: opt_u64(r, "plans")?,
                total_plan_time: opt_millis(r, "total_plan_time")?,
                shared_blks_hit: u64_req(r, "shared_blks_hit")?,
                shared_blks_read: u64_req(r, "shared_blks_read")?,
                shared_blks_dirtied: u64_req(r, "shared_blks_dirtied")?,
                shared_blks_written: u64_req(r, "shared_blks_written")?,
                local_blks_hit: u64_req(r, "local_blks_hit")?,
                local_blks_read: u64_req(r, "local_blks_read")?,
                local_blks_dirtied: u64_req(r, "local_blks_dirtied")?,
                local_blks_written: u64_req(r, "local_blks_written")?,
                temp_blks_read: u64_req(r, "temp_blks_read")?,
                temp_blks_written: u64_req(r, "temp_blks_written")?,
                blk_read_time: opt_millis(r, "blk_read_time")?,
                blk_write_time: opt_millis(r, "blk_write_time")?,
                shared_blk_read_time: opt_millis(r, "shared_blk_read_time")?,
                shared_blk_write_time: opt_millis(r, "shared_blk_write_time")?,
                local_blk_read_time: opt_millis(r, "local_blk_read_time")?,
                local_blk_write_time: opt_millis(r, "local_blk_write_time")?,
                temp_blk_read_time: opt_millis(r, "temp_blk_read_time")?,
                temp_blk_write_time: opt_millis(r, "temp_blk_write_time")?,
                wal_records: u64_req(r, "wal_records")?,
                wal_fpi: u64_req(r, "wal_fpi")?,
                wal_bytes: opt_u64(r, "wal_bytes")?,
            },
            stats_since: opt_ts(r, "stats_since")?,
        });
    }
    if rows.is_empty() {
        // No attributable rows: still learn how many hidden rows exist.
        let sql = format!(
            "select count(*) as total_rows, count(*) filter (where queryid is null) as null_rows \
             from {schema}.pg_stat_statements(false) {scope_filter}"
        );
        let r = sqlx::query(audited(sql)).fetch_one(&mut *conn).await?;
        total_rows = u64_req(&r, "total_rows")?;
        null_rows = u64_req(&r, "null_rows")?;
    }
    Ok(StatementsRead { entries: bound(out, limit), without_queryid: u32::try_from(null_rows).unwrap_or(u32::MAX), total_rows })
}

/// Reads raw text for the given keys (opt-in only). The caller must sanitize
/// before the text leaves the process. `pg_stat_statements(true)` reads the
/// external query-text file, so callers should invoke this sparingly.
pub async fn read_texts(conn: &mut PgConnection, caps: &Capabilities, queryids: &[i64]) -> Result<Vec<(StatementKey, String)>, PgError> {
    let Some(schema) = caps.pgss_schema.as_deref().filter(|_| caps.pgss_ready()) else {
        return Ok(Vec::new());
    };
    if queryids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "select userid::int8 as userid, dbid::int8 as dbid, queryid, toplevel, query \
         from {schema}.pg_stat_statements(true) where queryid = any($1)"
    );
    let rows = sqlx::query(audited(sql)).bind(queryids).fetch_all(&mut *conn).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let Some(queryid) = opt_i64(r, "queryid")? else { continue };
        let key = StatementKey {
            dbid: u32_req(r, "dbid")?,
            userid: u32_req(r, "userid")?,
            queryid,
            toplevel: opt_bool(r, "toplevel")?.unwrap_or(true),
        };
        if let Some(text) = opt_string(r, "query")? {
            out.push((key, text));
        }
    }
    Ok(out)
}
