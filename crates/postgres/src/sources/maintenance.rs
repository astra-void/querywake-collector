//! Database-scoped maintenance context. Maximum ages export no session identities.
use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::error::PgError;
use querywake_protocol::metrics::MaintenanceContext;
use sqlx::PgConnection;

pub async fn context(
    conn: &mut PgConnection,
    caps: &Capabilities,
    activity: bool,
    replication: bool,
    progress: bool,
) -> Result<MaintenanceContext, PgError> {
    let privileged = caps.report.role.pg_read_all_stats || caps.report.role.is_superuser || caps.report.role.pg_monitor;
    let horizon = activity && privileged && caps.source_available("pg_stat_activity");
    let slots = replication && caps.source_available("pg_replication_slots");
    let prepared = activity && caps.source_available("pg_prepared_xacts");
    let vacuum = progress && privileged && caps.source_available("pg_stat_progress_vacuum");
    let analyze = progress && privileged && caps.source_available("pg_stat_progress_analyze");
    let query=format!("select json_build_object(
      'database_xid_age',age(d.datfrozenxid),'database_mxid_age',mxid_age(d.datminmxid),
      'xid_limit',current_setting('autovacuum_freeze_max_age')::int,'mxid_limit',current_setting('autovacuum_multixact_freeze_max_age')::int,
      'backend_visible',{horizon},'backend_xmin_age',{xmin},'slots_visible',{slots},'slot_xmin_age',{slot},
      'prepared_visible',{prepared},'prepared_xid_age',{prepared_age},'vacuum',{vac},'analyze',{anl})::text
      from pg_catalog.pg_database d where d.datname=current_database()",
      xmin=if horizon {"(select max(age(backend_xmin)) from pg_catalog.pg_stat_activity where datid=d.oid and pid<>pg_backend_pid() and backend_type='client backend')"} else {"null"},
      slot=if slots {"(select max(age(xmin)) from pg_catalog.pg_replication_slots where datoid=d.oid or datoid is null)"}else{"null"},
      prepared_age=if prepared {"(select max(age(transaction)) from pg_catalog.pg_prepared_xacts where database=d.datname)"}else{"null"},
      vac=if vacuum {"(select coalesce(json_agg(v),'[]') from (select relid::bigint as relation,phase,heap_blks_scanned as processed,heap_blks_total as total from pg_catalog.pg_stat_progress_vacuum where datid=d.oid and relid is not null order by relid,pid limit 8) v)"}else{"null"},
      anl=if analyze {"(select coalesce(json_agg(v),'[]') from (select relid::bigint as relation,phase,sample_blks_scanned as processed,sample_blks_total as total from pg_catalog.pg_stat_progress_analyze where datid=d.oid and relid is not null order by relid,pid limit 8) v)"}else{"null"});
    let raw: String = sqlx::query_scalar(audited(query)).fetch_one(conn).await?;
    serde_json::from_str(&raw).map_err(|_| PgError::decode("maintenance_context", "invalid catalog result"))
}
