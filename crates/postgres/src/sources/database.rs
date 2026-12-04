//! pg_stat_database (connected database only).

use super::io_timing;
use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{millis_req, opt_string, opt_ts, opt_u64, u32_req, u64_req};
use crate::error::PgError;
use querywake_protocol::metrics::{DatabaseCounters, DatabaseGauges};
use sqlx::postgres::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Debug)]
pub struct DatabaseRead {
    pub datid: u32,
    pub datname: String,
    pub counters: DatabaseCounters,
    pub gauges: DatabaseGauges,
    /// `pg_stat_database.stats_reset` (per-row reset marker).
    pub stats_reset: Option<OffsetDateTime>,
}

pub async fn read(conn: &mut PgConnection, caps: &Capabilities) -> Result<DatabaseRead, PgError> {
    let v = "pg_stat_database";
    let sql = format!(
        "select d.datid::int8 as datid, d.datname::text as datname, d.numbackends::int8 as numbackends, \
           d.xact_commit, d.xact_rollback, d.blks_read, d.blks_hit, d.tup_returned, d.tup_fetched, \
           d.tup_inserted, d.tup_updated, d.tup_deleted, d.conflicts, d.temp_files, d.temp_bytes, \
           d.deadlocks, d.checksum_failures, {brt}, {bwt}, \
           d.session_time::float8 as session_time, d.active_time::float8 as active_time, \
           d.idle_in_transaction_time::float8 as idle_in_transaction_time, \
           d.sessions, d.sessions_abandoned, d.sessions_fatal, d.sessions_killed, \
           {pwl}, {pwd}, d.stats_reset, \
           (select sum(c.relpages::int8) from pg_catalog.pg_class c where c.relkind in ('r','i','t','m','p'))::int8 as relpages \
         from pg_catalog.pg_stat_database d where d.datname = current_database()",
        brt = io_timing(caps, "d.blk_read_time", "blk_read_time"),
        bwt = io_timing(caps, "d.blk_write_time", "blk_write_time"),
        pwl = caps.col_or_null(v, "parallel_workers_to_launch", "int8"),
        pwd = caps.col_or_null(v, "parallel_workers_launched", "int8"),
    );
    let r = sqlx::query(audited(sql)).fetch_one(&mut *conn).await?;
    let relpages = opt_u64(&r, "relpages")?;
    let block = caps.block_size();
    Ok(DatabaseRead {
        datid: u32_req(&r, "datid")?,
        datname: opt_string(&r, "datname")?.unwrap_or_default(),
        counters: DatabaseCounters {
            xact_commit: u64_req(&r, "xact_commit")?,
            xact_rollback: u64_req(&r, "xact_rollback")?,
            blks_read: u64_req(&r, "blks_read")?,
            blks_hit: u64_req(&r, "blks_hit")?,
            tup_returned: u64_req(&r, "tup_returned")?,
            tup_fetched: u64_req(&r, "tup_fetched")?,
            tup_inserted: u64_req(&r, "tup_inserted")?,
            tup_updated: u64_req(&r, "tup_updated")?,
            tup_deleted: u64_req(&r, "tup_deleted")?,
            conflicts: u64_req(&r, "conflicts")?,
            temp_files: u64_req(&r, "temp_files")?,
            temp_bytes: u64_req(&r, "temp_bytes")?,
            deadlocks: u64_req(&r, "deadlocks")?,
            checksum_failures: opt_u64(&r, "checksum_failures")?,
            blk_read_time: crate::decode::opt_millis(&r, "blk_read_time")?,
            blk_write_time: crate::decode::opt_millis(&r, "blk_write_time")?,
            session_time: millis_req(&r, "session_time")?,
            active_time: millis_req(&r, "active_time")?,
            idle_in_transaction_time: millis_req(&r, "idle_in_transaction_time")?,
            sessions: u64_req(&r, "sessions")?,
            sessions_abandoned: u64_req(&r, "sessions_abandoned")?,
            sessions_fatal: u64_req(&r, "sessions_fatal")?,
            sessions_killed: u64_req(&r, "sessions_killed")?,
            parallel_workers_to_launch: opt_u64(&r, "parallel_workers_to_launch")?,
            parallel_workers_launched: opt_u64(&r, "parallel_workers_launched")?,
        },
        gauges: DatabaseGauges {
            numbackends: u32_req(&r, "numbackends")?,
            size_estimate_bytes: relpages.and_then(|p| p.checked_mul(block)),
        },
        stats_reset: opt_ts(&r, "stats_reset")?,
    })
}
