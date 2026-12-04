//! Lock waits and the wait-for graph.
//!
//! Waiters are identified from `pg_locks.granted = false`, which is visible to
//! every role, rather than `pg_stat_activity.wait_event_type`, which is NULL
//! for other roles' sessions without pg_read_all_stats.
//! `pg_blocking_pids()` is only called for sessions currently waiting on a
//! heavyweight lock, bounded by `max_waiters`, because each call briefly
//! takes the lock-manager partition locks.

use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{i32_req, opt_i64, opt_millis, opt_string, opt_ts, opt_u64, u64_req};
use crate::error::PgError;
use querywake_protocol::metrics::{
    GraphCoverage, LockIdentity, LockSample, LockSession, MAX_BLOCKERS_PER_WAITER, MAX_GRAPH_WAITERS, WaitGraphSummary,
};
use sqlx::Row;
use sqlx::postgres::PgConnection;
use std::collections::{BTreeMap, BTreeSet};

pub async fn read(conn: &mut PgConnection, caps: &Capabilities, max_waiters: u32, application_name: &str) -> Result<LockSample, PgError> {
    let max_waiters = max_waiters.min(MAX_GRAPH_WAITERS);
    if max_waiters == 0 {
        let row = sqlx::query(
            "select count(*)::int8 as n from pg_catalog.pg_stat_activity a
            where a.pid in (select l.pid from pg_catalog.pg_locks l where not l.granted)
              and a.pid<>pg_backend_pid() and coalesce(a.application_name,'')<>$1",
        )
        .bind(application_name)
        .fetch_one(&mut *conn)
        .await?;
        let total = u32::try_from(u64_req(&row, "n")?).unwrap_or(u32::MAX);
        let mut summary = analyze_graph(&[]);
        summary.waiting_sessions = total;
        summary.unexpanded_waiters = total;
        return Ok(LockSample {
            sessions: Vec::new(),
            summary,
            coverage: Some(GraphCoverage {
                blocker_function_available: caps.can_call_blocking_pids,
                truncated_blocker_lists: 0,
                unresolved_blockers: 0,
                unknown_waiters: 0,
            }),
        });
    }
    let waitstart = if caps.has_column("pg_locks", "waitstart") {
        "(extract(epoch from clock_timestamp() - l.waitstart) * 1000)::float8"
    } else {
        "null::float8"
    };
    let blocking = if caps.can_call_blocking_pids {
        "array(select distinct blocker from unnest(pg_blocking_pids(a.pid)) blocker order by blocker limit $3)"
    } else {
        "array(select 0::int4 where false limit $3)"
    };
    let sql = format!(
        "with waiting as ( \
           select a.* from pg_catalog.pg_stat_activity a \
           where a.pid in (select pid from pg_catalog.pg_locks where not granted) \
             and a.pid <> pg_backend_pid() and coalesce(a.application_name, '') <> $2 \
         ), total as (select count(*)::int8 as n from waiting) \
         select statement_timestamp() as read_started,a.datid::int8,a.backend_start,a.xact_start,a.pid, a.state, a.backend_type, a.wait_event_type, a.wait_event, \
           l.database::int8 as lock_database,l.relation::int8 as lock_relation,l.locktype::text as locktype, l.mode::text as mode, {waitstart} as wait_ms, \
           (extract(epoch from clock_timestamp() - a.xact_start) * 1000)::float8 as xact_ms, \
           (extract(epoch from clock_timestamp() - a.query_start) * 1000)::float8 as query_ms, \
           a.query_id, {blocking} as blocked_by, (select n from total) as total_waiting \
         from (select * from waiting order by pid limit $1) a \
         left join lateral (select locktype, mode, waitstart,database,relation from pg_catalog.pg_locks pl \
                            where pl.pid = a.pid and not pl.granted limit 1) l on true"
    );
    let rows = sqlx::query(audited(sql))
        .bind(i64::from(max_waiters))
        .bind(application_name)
        .bind(i64::try_from(MAX_BLOCKERS_PER_WAITER + 1).unwrap_or(9))
        .fetch_all(&mut *conn)
        .await?;
    let mut sessions: BTreeMap<i32, LockSession> = BTreeMap::new();
    let mut total_waiting = 0u64;
    let mut truncated_blocker_lists = 0u32;
    let mut unknown_waiters = 0u32;
    for r in &rows {
        total_waiting = u64_req(r, "total_waiting")?;
        let pid = i32_req(r, "pid")?;
        let mut blocked_by: Vec<i32> = r.try_get::<Vec<i32>, _>("blocked_by").map_err(|e| PgError::decode("blocked_by", e))?;
        if blocked_by.len() > MAX_BLOCKERS_PER_WAITER {
            truncated_blocker_lists = truncated_blocker_lists.saturating_add(1);
            blocked_by.truncate(MAX_BLOCKERS_PER_WAITER);
        }
        if blocked_by.is_empty() {
            unknown_waiters = unknown_waiters.saturating_add(1);
        }
        sessions.insert(
            pid,
            LockSession {
                identity: Some(identity(r)?),
                pid,
                state: opt_string(r, "state")?,
                backend_type: opt_string(r, "backend_type")?,
                wait_event_type: opt_string(r, "wait_event_type")?,
                wait_event: opt_string(r, "wait_event")?,
                waiting_lock_type: opt_string(r, "locktype")?,
                waiting_lock_mode: opt_string(r, "mode")?,
                lock_wait_duration: opt_millis(r, "wait_ms")?,
                xact_age: opt_millis(r, "xact_ms")?,
                query_age: opt_millis(r, "query_ms")?,
                query_id: opt_i64(r, "query_id")?,
                blocked_by,
            },
        );
    }
    // Describe blockers that are not themselves waiting (graph roots).
    let blockers: BTreeSet<i32> =
        sessions.values().flat_map(|s| s.blocked_by.iter().copied()).filter(|p| !sessions.contains_key(p)).collect();
    if !blockers.is_empty()
        && let Some(witness) = rows.first()
    {
        let ids: Vec<i32> = blockers.iter().copied().collect();
        let rows = sqlx::query(
            "select a.datid::int8,a.backend_start,a.xact_start,null::int8 as lock_database,null::int8 as lock_relation,a.pid, a.state, a.backend_type, a.wait_event_type, a.wait_event, a.query_id, \
               (extract(epoch from clock_timestamp() - a.xact_start) * 1000)::float8 as xact_ms, \
               (extract(epoch from clock_timestamp() - a.query_start) * 1000)::float8 as query_ms \
             from pg_catalog.pg_stat_activity a where a.pid = any($1) and a.backend_start <= $2 \
             and not exists(select from pg_catalog.pg_locks l where l.pid=a.pid and not l.granted)",
        )
        .bind(&ids)
        .bind(opt_ts(witness,"read_started")?)
        .fetch_all(&mut *conn)
        .await?;
        for r in &rows {
            let pid = i32_req(r, "pid")?;
            sessions.insert(
                pid,
                LockSession {
                    identity: Some(identity(r)?),
                    pid,
                    state: opt_string(r, "state")?,
                    backend_type: opt_string(r, "backend_type")?,
                    wait_event_type: opt_string(r, "wait_event_type")?,
                    wait_event: opt_string(r, "wait_event")?,
                    waiting_lock_type: None,
                    waiting_lock_mode: None,
                    lock_wait_duration: None,
                    xact_age: opt_millis(r, "xact_ms")?,
                    query_age: opt_millis(r, "query_ms")?,
                    query_id: opt_i64(r, "query_id")?,
                    blocked_by: Vec::new(),
                },
            );
        }
    }
    let expanded = u64::try_from(rows.len()).unwrap_or(u64::MAX);
    let unresolved_blockers = blockers.iter().filter(|b| !sessions.contains_key(b)).count();
    let sessions: Vec<LockSession> = sessions.into_values().collect();
    let mut summary = analyze_graph(&sessions);
    // A selected waiter's dependency can disappear before pg_blocking_pids
    // runs. Only a separately described non-waiter can be a sampled root.
    summary.root_blockers.retain(|p| blockers.contains(p));
    summary.waiting_sessions = u32::try_from(total_waiting).unwrap_or(u32::MAX);
    summary.unexpanded_waiters = u32::try_from(total_waiting.saturating_sub(expanded)).unwrap_or(u32::MAX);
    Ok(LockSample {
        sessions,
        summary,
        coverage: Some(GraphCoverage {
            blocker_function_available: caps.can_call_blocking_pids,
            truncated_blocker_lists,
            unresolved_blockers: u32::try_from(unresolved_blockers).unwrap_or(u32::MAX),
            unknown_waiters,
        }),
    })
}

fn identity(r: &sqlx::postgres::PgRow) -> Result<LockIdentity, PgError> {
    let oid = |col| opt_u64(r, col).map(|v| v.and_then(|n| u32::try_from(n).ok()));
    Ok(LockIdentity {
        database_oid: oid("datid")?,
        backend_start: opt_ts(r, "backend_start")?,
        xact_start: opt_ts(r, "xact_start")?,
        lock_database_oid: oid("lock_database")?,
        lock_relation_oid: oid("lock_relation")?,
    })
}

/// Computes roots, longest chain and cycles of the sampled wait-for graph.
pub fn analyze_graph(sessions: &[LockSession]) -> WaitGraphSummary {
    let edges: BTreeMap<i32, &[i32]> = sessions.iter().map(|s| (s.pid, s.blocked_by.as_slice())).collect();
    let waiting: BTreeSet<i32> = sessions.iter().filter(|s| !s.blocked_by.is_empty()).map(|s| s.pid).collect();
    let mut root_blockers: BTreeSet<i32> = BTreeSet::new();
    for s in sessions {
        for b in &s.blocked_by {
            if *b > 0
                && edges.contains_key(b)
                && !waiting.contains(b)
                && !sessions.iter().any(|s| s.pid == *b && s.waiting_lock_type.is_some())
            {
                root_blockers.insert(*b);
            }
        }
    }
    // Longest path from each waiter following blocker edges; bounded DFS
    // with colouring detects cycles. Graph size is bounded by `max_waiters`.
    let mut depth: BTreeMap<i32, u32> = BTreeMap::new();
    let mut cycles = 0u32;
    for &start in &waiting {
        let mut on_path: BTreeSet<i32> = BTreeSet::new();
        cycles = cycles.saturating_add(longest(start, &edges, &mut depth, &mut on_path));
    }
    WaitGraphSummary {
        waiting_sessions: u32::try_from(waiting.len()).unwrap_or(u32::MAX),
        root_blockers: root_blockers.into_iter().collect(),
        max_chain_depth: depth.values().copied().max().unwrap_or(0),
        cycles,
        unexpanded_waiters: 0,
    }
}

/// Returns number of back-edges (cycles) found; fills `depth[pid]`.
fn longest(pid: i32, edges: &BTreeMap<i32, &[i32]>, depth: &mut BTreeMap<i32, u32>, on_path: &mut BTreeSet<i32>) -> u32 {
    if depth.contains_key(&pid) {
        return 0;
    }
    on_path.insert(pid);
    let mut best = 0u32;
    let mut cycles = 0u32;
    for &b in edges.get(&pid).copied().unwrap_or(&[]) {
        if on_path.contains(&b) {
            cycles = cycles.saturating_add(1);
            continue;
        }
        cycles = cycles.saturating_add(longest(b, edges, depth, on_path));
        best = best.max(depth.get(&b).copied().unwrap_or(0).saturating_add(1));
    }
    on_path.remove(&pid);
    depth.insert(pid, best);
    cycles
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pid: i32, blocked_by: &[i32]) -> LockSession {
        LockSession {
            identity: None,
            pid,
            state: None,
            backend_type: None,
            wait_event_type: None,
            wait_event: None,
            waiting_lock_type: None,
            waiting_lock_mode: None,
            lock_wait_duration: None,
            xact_age: None,
            query_age: None,
            query_id: None,
            blocked_by: blocked_by.to_vec(),
        }
    }

    #[test]
    fn chain_and_roots() {
        // 3 waits on 2, 2 waits on 1, 4 waits on 1. 1 is the root.
        let g = analyze_graph(&[s(1, &[]), s(2, &[1]), s(3, &[2]), s(4, &[1])]);
        assert_eq!(g.root_blockers, vec![1]);
        assert_eq!(g.max_chain_depth, 2);
        assert_eq!(g.cycles, 0);
        assert_eq!(g.waiting_sessions, 3);
    }

    #[test]
    fn cycle_detected() {
        let g = analyze_graph(&[s(1, &[2]), s(2, &[1])]);
        assert!(g.cycles >= 1);
        assert!(g.root_blockers.is_empty());
    }
}
