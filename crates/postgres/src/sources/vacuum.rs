//! pg_stat_progress_vacuum (columns differ in 17 and 18).

use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{i32_req, opt_millis, opt_string, opt_u64, u32_req, u64_req};
use crate::error::PgError;
use querywake_protocol::metrics::{VacuumProgressRow, VacuumProgressSample};
use sqlx::postgres::PgConnection;

pub async fn read(conn: &mut PgConnection, caps: &Capabilities, limit: u32) -> Result<VacuumProgressSample, PgError> {
    let v = "pg_stat_progress_vacuum";
    let c = |col: &str| if caps.has_column(v, col) { format!("p.{col}::int8 as {col}") } else { format!("null::int8 as {col}") };
    let delay = if caps.has_column(v, "delay_time") { "p.delay_time::float8 as delay_time" } else { "null::float8 as delay_time" };
    let sql = format!(
        "select p.pid, p.datid::int8 as datid, p.relid::int8 as relid, p.phase, p.heap_blks_total, p.heap_blks_scanned, \
           p.heap_blks_vacuumed, p.index_vacuum_count, {it}, {ip}, {dtb}, {mdtb}, {ndi}, {mdt}, {ndt}, {delay}, \
           (extract(epoch from clock_timestamp() - a.query_start) * 1000)::float8 as running_for \
         from pg_catalog.pg_stat_progress_vacuum p left join pg_catalog.pg_stat_activity a on a.pid = p.pid \
         order by p.pid limit {lim}",
        it = c("indexes_total"),
        ip = c("indexes_processed"),
        dtb = c("dead_tuple_bytes"),
        mdtb = c("max_dead_tuple_bytes"),
        ndi = c("num_dead_item_ids"),
        mdt = c("max_dead_tuples"),
        ndt = c("num_dead_tuples"),
        lim = limit,
    );
    let rows = sqlx::query(audited(sql)).fetch_all(&mut *conn).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(VacuumProgressRow {
            pid: i32_req(r, "pid")?,
            datid: u32_req(r, "datid")?,
            relid: u32_req(r, "relid")?,
            phase: opt_string(r, "phase")?.unwrap_or_default(),
            heap_blks_total: u64_req(r, "heap_blks_total")?,
            heap_blks_scanned: u64_req(r, "heap_blks_scanned")?,
            heap_blks_vacuumed: u64_req(r, "heap_blks_vacuumed")?,
            index_vacuum_count: u64_req(r, "index_vacuum_count")?,
            indexes_total: opt_u64(r, "indexes_total")?,
            indexes_processed: opt_u64(r, "indexes_processed")?,
            dead_tuple_bytes: opt_u64(r, "dead_tuple_bytes")?,
            max_dead_tuple_bytes: opt_u64(r, "max_dead_tuple_bytes")?,
            num_dead_item_ids: opt_u64(r, "num_dead_item_ids")?,
            max_dead_tuples: opt_u64(r, "max_dead_tuples")?,
            num_dead_tuples: opt_u64(r, "num_dead_tuples")?,
            delay_time: opt_millis(r, "delay_time")?,
            running_for: opt_millis(r, "running_for")?,
        });
    }
    Ok(VacuumProgressSample { rows: out })
}
