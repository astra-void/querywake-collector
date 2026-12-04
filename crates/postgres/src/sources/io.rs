//! pg_stat_io (PostgreSQL 16+).

use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{opt_millis, opt_string, opt_ts, opt_u64};
use crate::error::PgError;
use querywake_protocol::metrics::IoCounters;
use sqlx::postgres::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Debug)]
pub struct IoRead {
    pub backend_type: String,
    pub object: String,
    pub context: String,
    pub op_bytes: Option<u64>,
    pub counters: IoCounters,
    pub stats_reset: Option<OffsetDateTime>,
}

pub async fn read(conn: &mut PgConnection, caps: &Capabilities) -> Result<Vec<IoRead>, PgError> {
    let v = "pg_stat_io";
    let io_timing = caps.report.setting_on("track_io_timing");
    let t = |col: &str| if io_timing { format!("{col}::float8 as {col}") } else { format!("null::float8 as {col}") };
    let bytes = |col: &str| {
        if caps.has_column(v, col) {
            format!("case when {col} <= 9223372036854775807 then {col}::int8 end as {col}")
        } else {
            format!("null::int8 as {col}")
        }
    };
    let sql = format!(
        "select backend_type::text as backend_type, object::text as object, context::text as context, \
           {op_bytes}, reads, {rt}, writes, {wt}, writebacks, {wbt}, extends, {et}, hits, evictions, reuses, \
           fsyncs, {ft}, {rb}, {wb}, {eb}, stats_reset from pg_catalog.pg_stat_io",
        op_bytes = caps.col_or_null(v, "op_bytes", "int8"),
        rt = t("read_time"),
        wt = t("write_time"),
        wbt = t("writeback_time"),
        et = t("extend_time"),
        ft = t("fsync_time"),
        rb = bytes("read_bytes"),
        wb = bytes("write_bytes"),
        eb = bytes("extend_bytes"),
    );
    let rows = sqlx::query(audited(sql)).fetch_all(&mut *conn).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(IoRead {
            backend_type: opt_string(r, "backend_type")?.unwrap_or_default(),
            object: opt_string(r, "object")?.unwrap_or_default(),
            context: opt_string(r, "context")?.unwrap_or_default(),
            op_bytes: opt_u64(r, "op_bytes")?,
            counters: IoCounters {
                reads: opt_u64(r, "reads")?,
                read_time: opt_millis(r, "read_time")?,
                writes: opt_u64(r, "writes")?,
                write_time: opt_millis(r, "write_time")?,
                writebacks: opt_u64(r, "writebacks")?,
                writeback_time: opt_millis(r, "writeback_time")?,
                extends: opt_u64(r, "extends")?,
                extend_time: opt_millis(r, "extend_time")?,
                hits: opt_u64(r, "hits")?,
                evictions: opt_u64(r, "evictions")?,
                reuses: opt_u64(r, "reuses")?,
                fsyncs: opt_u64(r, "fsyncs")?,
                fsync_time: opt_millis(r, "fsync_time")?,
                read_bytes: opt_u64(r, "read_bytes")?,
                write_bytes: opt_u64(r, "write_bytes")?,
                extend_bytes: opt_u64(r, "extend_bytes")?,
            },
            stats_reset: opt_ts(r, "stats_reset")?,
        });
    }
    Ok(out)
}
