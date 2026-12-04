//! pg_stat_activity summary. No query text, user names, application names or
//! client addresses are read.

use crate::decode::audited;
use crate::decode::{opt_millis, opt_string, opt_u64, u32_req};
use crate::error::PgError;
use querywake_protocol::metrics::{ActivitySample, ConnectionCapacity, LabeledCount};
use sqlx::postgres::PgConnection;

pub async fn read(conn: &mut PgConnection, application_name: &str) -> Result<ActivitySample, PgError> {
    // Collector sessions are excluded so the observer does not observe itself.
    // Without pg_read_all_stats, PostgreSQL NULLs backend_type/state/wait
    // columns of other roles' sessions (verified 14–18); such rows are kept and
    // counted as hidden instead of being silently filtered out. Rows with a
    // NULL usesysid are background processes and are excluded.
    let filter = "(backend_type = 'client backend' or (backend_type is null and usesysid is not null)) \
                  and pid <> pg_backend_pid() and coalesce(application_name, '') <> $1";
    let summary = sqlx::query(audited(format!(
        "select count(*)::int8 as client_backends, \
           count(*) filter (where backend_type is null)::int8 as hidden, \
           count(*) filter (where state like 'idle in transaction%')::int8 as iit, \
           count(*) filter (where wait_event_type = 'Lock')::int8 as waiting_lock, \
           (extract(epoch from max(clock_timestamp() - xact_start)) * 1000)::float8 as oldest_xact, \
           (extract(epoch from max(clock_timestamp() - query_start) filter (where state = 'active')) * 1000)::float8 as oldest_active, \
           (extract(epoch from max(clock_timestamp() - state_change) filter (where state like 'idle in transaction%')) * 1000)::float8 as oldest_iit, \
           max(age(backend_xmin))::int8 as max_xmin_age, \
           (select count(*) from pg_catalog.pg_stat_activity where backend_type='client backend' or (backend_type is null and usesysid is not null)) as cluster_clients, \
           current_setting('superuser_reserved_connections')::int8 as su_reserved, \
           coalesce(current_setting('reserved_connections',true)::int8,0) as role_reserved, \
           (select nullif(datconnlimit,-1)::int8 from pg_catalog.pg_database where datname=current_database() and datconnlimit>=0) as db_limit, \
           current_setting('max_connections')::int8 as max_conn \
         from pg_catalog.pg_stat_activity where {filter}"
    )))
    .bind(application_name)
    .fetch_one(&mut *conn)
    .await?;
    let groups = sqlx::query(audited(format!(
        "select grouping(state) as g_state, coalesce(state, '<hidden>') as state, \
           coalesce(wait_event_type, '<none>') as wet, count(*)::int8 as n \
         from pg_catalog.pg_stat_activity where {filter} \
         group by grouping sets ((state), (wait_event_type))"
    )))
    .bind(application_name)
    .fetch_all(&mut *conn)
    .await?;
    let mut by_state = Vec::new();
    let mut by_wait = Vec::new();
    for g in &groups {
        let n = u32_req(g, "n")?;
        let is_state = g.try_get::<i32, _>("g_state").map_err(|e| PgError::decode("g_state", e))? == 0;
        if is_state {
            by_state.push(LabeledCount { label: opt_string(g, "state")?.unwrap_or_default(), count: n });
        } else {
            by_wait.push(LabeledCount { label: opt_string(g, "wet")?.unwrap_or_default(), count: n });
        }
    }
    by_state.sort_by(|a, b| a.label.cmp(&b.label));
    by_wait.sort_by(|a, b| a.label.cmp(&b.label));
    Ok(ActivitySample {
        connection_capacity: Some(ConnectionCapacity {
            cluster_clients: u32_req(&summary, "cluster_clients")?,
            superuser_reserved: u32_req(&summary, "su_reserved")?,
            role_reserved: u32_req(&summary, "role_reserved")?,
            database_limit: opt_u64(&summary, "db_limit")?.and_then(|n| n.try_into().ok()),
        }),
        client_backends: u32_req(&summary, "client_backends")?,
        max_connections: opt_u64(&summary, "max_conn")?.and_then(|v| u32::try_from(v).ok()),
        by_state,
        by_wait_event_type: by_wait,
        waiting_on_lock: u32_req(&summary, "waiting_lock")?,
        idle_in_transaction: u32_req(&summary, "iit")?,
        oldest_xact_age: opt_millis(&summary, "oldest_xact")?,
        oldest_active_query_age: opt_millis(&summary, "oldest_active")?,
        oldest_idle_in_transaction_age: opt_millis(&summary, "oldest_iit")?,
        max_backend_xmin_age_xids: opt_u64(&summary, "max_xmin_age")?,
        hidden_sessions: u32_req(&summary, "hidden")?,
    })
}

use sqlx::Row;
