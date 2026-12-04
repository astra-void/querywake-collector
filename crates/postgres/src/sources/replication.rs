//! Replication status (primary: pg_stat_replication; standby: replay state).
//! Client addresses and application names are not read.

use crate::decode::{i32_req, opt_millis, opt_string, opt_u64, u32_req};
use crate::error::PgError;
use querywake_protocol::metrics::{MAX_REPLICA_SENDERS, ReplicaStatus, ReplicationSample, SlotRetention, StandbyStatus};
use sqlx::postgres::PgConnection;

pub async fn read(conn: &mut PgConnection, in_recovery: bool) -> Result<ReplicationSample, PgError> {
    if in_recovery {
        // pg_current_wal_lsn() errors during recovery; use receive/replay LSNs.
        let r = sqlx::query(
            "select (extract(epoch from clock_timestamp() - pg_last_xact_replay_timestamp()) * 1000)::float8 as replay_age, \
               case when pg_last_wal_receive_lsn() >= pg_last_wal_replay_lsn() \
                    then pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::int8 end as lag_bytes",
        )
        .fetch_one(&mut *conn)
        .await?;
        return Ok(ReplicationSample {
            in_recovery,
            slots: None,
            senders_truncated: None,
            replicas: Vec::new(),
            standby: Some(StandbyStatus {
                last_replay_age: opt_millis(&r, "replay_age")?,
                receive_replay_lag_bytes: opt_u64(&r, "lag_bytes")?,
            }),
        });
    }
    let rows = sqlx::query(
        "select pid, state, sync_state, \
           case when pos >= sent_lsn then pg_wal_lsn_diff(pos,sent_lsn)::int8 end as sent, \
           case when pos >= write_lsn then pg_wal_lsn_diff(pos,write_lsn)::int8 end as written, \
           case when pos >= flush_lsn then pg_wal_lsn_diff(pos,flush_lsn)::int8 end as flushed, \
           case when pos >= replay_lsn then pg_wal_lsn_diff(pos,replay_lsn)::int8 end as replayed, \
           (extract(epoch from write_lag) * 1000)::float8 as write_lag, \
           (extract(epoch from flush_lag) * 1000)::float8 as flush_lag, \
           (extract(epoch from replay_lag) * 1000)::float8 as replay_lag \
         from pg_catalog.pg_stat_replication cross join lateral (select pg_current_wal_lsn() as pos offset 0) position order by pid limit $1",
    )
    .bind(i64::try_from(MAX_REPLICA_SENDERS + 1).unwrap_or(65))
    .fetch_all(&mut *conn)
    .await?;
    let mut replicas = Vec::with_capacity(rows.len());
    for r in rows.iter().take(MAX_REPLICA_SENDERS) {
        replicas.push(ReplicaStatus {
            pid: i32_req(r, "pid")?,
            state: opt_string(r, "state")?,
            sync_state: opt_string(r, "sync_state")?,
            sent_lag_bytes: opt_u64(r, "sent")?,
            write_lag_bytes: opt_u64(r, "written")?,
            flush_lag_bytes: opt_u64(r, "flushed")?,
            replay_lag_bytes: opt_u64(r, "replayed")?,
            write_lag: opt_millis(r, "write_lag")?,
            flush_lag: opt_millis(r, "flush_lag")?,
            replay_lag: opt_millis(r, "replay_lag")?,
        });
    }
    Ok(ReplicationSample { in_recovery, replicas, standby: None, slots: None, senders_truncated: Some(rows.len() > MAX_REPLICA_SENDERS) })
}

pub async fn slots(conn: &mut PgConnection) -> Result<SlotRetention, PgError> {
    let row = sqlx::query(
        "select count(*)::int8 as slots,count(*) filter(where not active)::int8 as inactive,
        max(case when pos>=restart_lsn then pg_wal_lsn_diff(pos,restart_lsn)::int8 end) as retained
        from pg_catalog.pg_replication_slots cross join (select pg_current_wal_lsn() as pos offset 0) p",
    )
    .fetch_one(conn)
    .await?;
    Ok(SlotRetention {
        slots: u32_req(&row, "slots")?,
        inactive_slots: u32_req(&row, "inactive")?,
        max_restart_distance_bytes: opt_u64(&row, "retained")?,
    })
}
