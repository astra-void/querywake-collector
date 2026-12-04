//! pg_stat_wal (PostgreSQL 14+; write/sync columns removed in 18).

use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{opt_millis, opt_ts, opt_u64, u64_req};
use crate::error::PgError;
use querywake_protocol::metrics::WalCounters;
use sqlx::postgres::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Debug)]
pub struct WalRead {
    pub counters: WalCounters,
    pub stats_reset: Option<OffsetDateTime>,
}

pub async fn read(conn: &mut PgConnection, caps: &Capabilities) -> Result<WalRead, PgError> {
    let v = "pg_stat_wal";
    let wal_timing = caps.report.setting_on("track_wal_io_timing");
    let timing = |col: &str| {
        if caps.has_column(v, col) && wal_timing { format!("{col}::float8 as {col}") } else { format!("null::float8 as {col}") }
    };
    let sql = format!(
        "select wal_records, wal_fpi, case when wal_bytes <= 9223372036854775807 then wal_bytes::int8 end as wal_bytes, \
           {wbf}, {ww}, {ws}, {wwt}, {wst}, stats_reset from pg_catalog.pg_stat_wal",
        wbf = caps.col_or_null(v, "wal_buffers_full", "int8"),
        ww = caps.col_or_null(v, "wal_write", "int8"),
        ws = caps.col_or_null(v, "wal_sync", "int8"),
        wwt = timing("wal_write_time"),
        wst = timing("wal_sync_time"),
    );
    let r = sqlx::query(audited(sql)).fetch_one(&mut *conn).await?;
    Ok(WalRead {
        counters: WalCounters {
            wal_records: u64_req(&r, "wal_records")?,
            wal_fpi: u64_req(&r, "wal_fpi")?,
            wal_bytes: opt_u64(&r, "wal_bytes")?,
            wal_buffers_full: opt_u64(&r, "wal_buffers_full")?.unwrap_or(0),
            wal_write: opt_u64(&r, "wal_write")?,
            wal_sync: opt_u64(&r, "wal_sync")?,
            wal_write_time: opt_millis(&r, "wal_write_time")?,
            wal_sync_time: opt_millis(&r, "wal_sync_time")?,
        },
        stats_reset: opt_ts(&r, "stats_reset")?,
    })
}

/// A checkpoint source has its own reset clock. Check all columns before selecting it.
pub async fn checkpoints(
    conn: &mut PgConnection,
    caps: &Capabilities,
) -> Result<Option<(querywake_protocol::metrics::CheckpointCounters, Option<OffsetDateTime>)>, PgError> {
    let view = if caps.source_available("pg_stat_checkpointer") { "pg_stat_checkpointer" } else { "pg_stat_bgwriter" };
    let fields = if view == "pg_stat_checkpointer" {
        ["num_timed", "num_requested", "write_time", "sync_time", "buffers_written"]
    } else {
        ["checkpoints_timed", "checkpoints_req", "checkpoint_write_time", "checkpoint_sync_time", "buffers_checkpoint"]
    };
    if !caps.source_available(view) || !fields.iter().chain([&"stats_reset"]).all(|name| caps.has_column(view, name)) {
        return Ok(None);
    }
    let [timed, requested, write_time, sync_time, buffers] = fields;
    let sql = format!(
        "select {timed}::int8 as timed,{requested}::int8 as requested,{write_time}::float8 as write_ms,
      {sync_time}::float8 as sync_ms,{buffers}::int8 as buffers,stats_reset from pg_catalog.{view}"
    );
    let row = sqlx::query(audited(sql)).fetch_one(conn).await?;
    Ok(Some((
        querywake_protocol::metrics::CheckpointCounters {
            timed: u64_req(&row, "timed")?,
            requested: u64_req(&row, "requested")?,
            write_time: crate::decode::millis_req(&row, "write_ms")?,
            sync_time: crate::decode::millis_req(&row, "sync_ms")?,
            buffers_written: u64_req(&row, "buffers")?,
        },
        opt_ts(&row, "stats_reset")?,
    )))
}
