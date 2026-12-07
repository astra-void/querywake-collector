//! pg_stat_user_tables / pg_statio_user_tables / pg_stat_user_indexes.
//!
//! Sizes are estimated from `pg_class.relpages` (maintained by VACUUM, ANALYZE
//! and CREATE INDEX). `pg_relation_size()` is deliberately not used: it opens
//! each relation with AccessShareLock and would queue behind DDL.

use super::{Bounded, bound};
use crate::capabilities::Capabilities;
use crate::decode::audited;
use crate::decode::{opt_millis, opt_string, opt_ts, opt_u64, u32_req, u64_req};
use crate::error::PgError;
use querywake_protocol::metrics::{IndexCounters, IndexDefinition, IndexSemantics, MAX_DETAILED_INDEXES, TableCounters, TableGauges};
use sqlx::postgres::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Debug)]
pub struct TableRead {
    pub maintenance_error: Option<querywake_protocol::ErrorClass>,
    pub relid: u32,
    pub schema: String,
    pub name: String,
    pub counters: TableCounters,
    pub gauges: TableGauges,
    /// Per-relation reset time (PG19+; `None` before the first reset or on older majors).
    pub stats_reset: Option<OffsetDateTime>,
}

#[derive(Clone, Debug)]
pub struct IndexRead {
    pub indexrelid: u32,
    pub relid: u32,
    pub schema: String,
    pub name: String,
    pub counters: IndexCounters,
    pub size_estimate_bytes: Option<u64>,
    pub last_idx_scan: Option<OffsetDateTime>,
    /// Per-index reset time (PG19+).
    pub stats_reset: Option<OffsetDateTime>,
    /// Structural metadata; column names are filled only when requested.
    pub definition: Option<IndexDefinition>,
}

pub async fn read_tables(conn: &mut PgConnection, caps: &Capabilities, limit: u32) -> Result<Bounded<TableRead>, PgError> {
    let v = "pg_stat_user_tables";
    let c = |col: &str, ty: &str| {
        if caps.has_column(v, col) { format!("t.{col}::{ty} as {col}") } else { format!("null::{ty} as {col}") }
    };
    let sql = |maintenance: &str| {
        format!(
            "select relid,schemaname,relname,seq_scan,seq_tup_read,idx_scan,idx_tup_fetch,n_tup_ins,n_tup_upd,n_tup_del,n_tup_hot_upd,n_tup_newpage_upd,
            vacuum_count,autovacuum_count,analyze_count,autoanalyze_count,heap_blks_read,heap_blks_hit,idx_blks_read,idx_blks_hit,
            toast_blks_read,toast_blks_hit,total_vacuum_time,total_autovacuum_time,total_analyze_time,total_autoanalyze_time,
            n_live_tup,n_dead_tup,n_mod_since_analyze,n_ins_since_vacuum,last_vacuum,last_autovacuum,last_analyze,last_autoanalyze,last_seq_scan,last_idx_scan,stats_reset,relpages,
            case when q.ordinal <= 64 and q.relkind='r' and q.relpersistence='p' and not q.relhassubclass and not q.relispartition and q.relfilenode<>0 and not exists(select from pg_catalog.pg_inherits where inhrelid=q.relid::oid) then {maintenance} end as maintenance from (select selected.*,row_number() over (order by activity desc,relid) as ordinal from (select cl.relfilenode, cl.relkind, cl.relpersistence, cl.relhassubclass, cl.relispartition, cl.reloptions, cl.reltuples, cl.relpages as catalog_pages, {frozen} as frozen_pages, cl.relfrozenxid, cl.relminmxid, (t.seq_scan + coalesce(t.idx_scan, 0) + t.n_tup_ins + t.n_tup_upd + t.n_tup_del) as activity,t.relid::int8 as relid, t.schemaname::text as schemaname, t.relname::text as relname, \
           t.seq_scan, t.seq_tup_read, t.idx_scan, t.idx_tup_fetch, t.n_tup_ins, t.n_tup_upd, t.n_tup_del, \
           t.n_tup_hot_upd, {newpage}, t.vacuum_count, t.autovacuum_count, t.analyze_count, t.autoanalyze_count, \
           io.heap_blks_read, io.heap_blks_hit, io.idx_blks_read, io.idx_blks_hit, io.toast_blks_read, io.toast_blks_hit, \
           {tvt}, {tavt}, {tat}, {taat}, \
           t.n_live_tup, t.n_dead_tup, t.n_mod_since_analyze, {nisv}, \
           t.last_vacuum, t.last_autovacuum, t.last_analyze, t.last_autoanalyze, {lss}, {lis}, {sr}, \
           case when cl.reltuples < 0 then null else cl.relpages::int8 end as relpages \
         from pg_catalog.pg_stat_user_tables t \
         join pg_catalog.pg_statio_user_tables io on io.relid = t.relid \
         join pg_catalog.pg_class cl on cl.oid = t.relid \
         order by (t.seq_scan + coalesce(t.idx_scan, 0) + t.n_tup_ins + t.n_tup_upd + t.n_tup_del) desc, t.relid \
         limit {lim}) selected) q order by q.ordinal",
            frozen = if caps.has_column("pg_class","relallfrozen") { "cl.relallfrozen" } else { "null::integer" },
            newpage = c("n_tup_newpage_upd", "int8"),
            tvt = c("total_vacuum_time", "float8"),
            tavt = c("total_autovacuum_time", "float8"),
            tat = c("total_analyze_time", "float8"),
            taat = c("total_autoanalyze_time", "float8"),
            nisv = c("n_ins_since_vacuum", "int8"),
            lss = c("last_seq_scan", "timestamptz"),
            lis = c("last_idx_scan", "timestamptz"),
            sr = c("stats_reset", "timestamptz"),
            lim = u64::from(limit) + 1,
        )
    };
    let supported = querywake_protocol::postgres_version::analysis_verified(caps.report.server_version_num) && !caps.report.in_recovery;
    let detail = if supported { include_str!("maintenance.sql") } else { "null::text" };
    let (rows, maintenance_error) = match sqlx::query(audited(sql(detail))).fetch_all(&mut *conn).await {
        Err(err) if supported && err.as_database_error().is_some_and(|e| matches!(e.code().as_deref(), Some("42501" | "42883"))) => {
            (sqlx::query(audited(sql("null::text"))).fetch_all(&mut *conn).await?, Some(PgError::from(err).class()))
        }
        result => (result?, None),
    };
    let block = caps.block_size();
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(TableRead {
            maintenance_error: maintenance_error.clone(),
            relid: u32_req(r, "relid")?,
            schema: opt_string(r, "schemaname")?.unwrap_or_default(),
            name: opt_string(r, "relname")?.unwrap_or_default(),
            counters: TableCounters {
                seq_scan: u64_req(r, "seq_scan")?,
                seq_tup_read: u64_req(r, "seq_tup_read")?,
                idx_scan: opt_u64(r, "idx_scan")?,
                idx_tup_fetch: opt_u64(r, "idx_tup_fetch")?,
                n_tup_ins: u64_req(r, "n_tup_ins")?,
                n_tup_upd: u64_req(r, "n_tup_upd")?,
                n_tup_del: u64_req(r, "n_tup_del")?,
                n_tup_hot_upd: u64_req(r, "n_tup_hot_upd")?,
                n_tup_newpage_upd: opt_u64(r, "n_tup_newpage_upd")?,
                vacuum_count: u64_req(r, "vacuum_count")?,
                autovacuum_count: u64_req(r, "autovacuum_count")?,
                analyze_count: u64_req(r, "analyze_count")?,
                autoanalyze_count: u64_req(r, "autoanalyze_count")?,
                heap_blks_read: u64_req(r, "heap_blks_read")?,
                heap_blks_hit: u64_req(r, "heap_blks_hit")?,
                idx_blks_read: opt_u64(r, "idx_blks_read")?,
                idx_blks_hit: opt_u64(r, "idx_blks_hit")?,
                toast_blks_read: opt_u64(r, "toast_blks_read")?,
                toast_blks_hit: opt_u64(r, "toast_blks_hit")?,
                total_vacuum_time: opt_millis(r, "total_vacuum_time")?,
                total_autovacuum_time: opt_millis(r, "total_autovacuum_time")?,
                total_analyze_time: opt_millis(r, "total_analyze_time")?,
                total_autoanalyze_time: opt_millis(r, "total_autoanalyze_time")?,
            },
            gauges: TableGauges {
                maintenance: opt_string(r, "maintenance")?
                    .map(|v| serde_json::from_str(&v))
                    .transpose()
                    .map_err(|_| PgError::decode("maintenance", "invalid maintenance projection"))?,
                n_live_tup_estimate: u64_req(r, "n_live_tup")?,
                n_dead_tup_estimate: u64_req(r, "n_dead_tup")?,
                n_mod_since_analyze_estimate: u64_req(r, "n_mod_since_analyze")?,
                n_ins_since_vacuum_estimate: opt_u64(r, "n_ins_since_vacuum")?.unwrap_or(0),
                size_estimate_bytes: opt_u64(r, "relpages")?.and_then(|p| p.checked_mul(block)),
                last_vacuum: opt_ts(r, "last_vacuum")?,
                last_autovacuum: opt_ts(r, "last_autovacuum")?,
                last_analyze: opt_ts(r, "last_analyze")?,
                last_autoanalyze: opt_ts(r, "last_autoanalyze")?,
                last_seq_scan: opt_ts(r, "last_seq_scan")?,
                last_idx_scan: opt_ts(r, "last_idx_scan")?,
            },
            stats_reset: opt_ts(r, "stats_reset")?,
        });
    }
    Ok(bound(out, limit))
}

pub async fn read_indexes(conn: &mut PgConnection, caps: &Capabilities, limit: u32, names: bool) -> Result<Bounded<IndexRead>, PgError> {
    read_index_inventory(conn, caps, limit, names, &[]).await
}

pub async fn read_index_inventory(
    conn: &mut PgConnection,
    caps: &Capabilities,
    limit: u32,
    names: bool,
    detailed_ids: &[i64],
) -> Result<Bounded<IndexRead>, PgError> {
    // The allowlist comes from the previous inventory. All emitted fields, including
    // relation identity, are read together from the current statement snapshot.
    // pg_constraint has no index on conindid: aggregate it once and join, because a
    // correlated lookup scans the whole catalog per index (277 ms vs 19 ms at 2,000 indexes).
    let detailed_ids = &detailed_ids[..detailed_ids.len().min(MAX_DETAILED_INDEXES)];
    let detail = if detailed_ids.is_empty() {
        "null::text"
    } else {
        "case when i.indexrelid::int8 = any($1::int8[]) and x.indnatts <= 32 then pg_catalog.json_build_object( \
             'opclass_oids',x.indclass::oid[]::bigint[], 'collation_oids',x.indcollation::oid[]::bigint[], \
             'key_options',x.indoption::int2[], 'is_ready',x.indisready, 'is_live',x.indislive, \
             'is_replica_identity',x.indisreplident, 'is_clustered',x.indisclustered,'check_xmin',x.indcheckxmin, \
             'is_partition',cl.relispartition or (select t.relispartition from pg_catalog.pg_class t where t.oid=x.indrelid), \
             'is_partitioned',cl.relkind='I', 'has_custom_options',cl.reloptions is not null or exists( \
                select 1 from pg_catalog.pg_attribute a where a.attrelid = cl.oid and a.attoptions is not null))::text end"
    };
    let sql = format!(
        "select i.indexrelid::int8 as indexrelid, i.relid::int8 as relid, i.schemaname::text as schemaname, \
           i.indexrelname::text as indexrelname, i.idx_scan, i.idx_tup_read, i.idx_tup_fetch, \
           io.idx_blks_read, io.idx_blks_hit, {lis}, {sr}, case when cl.reltuples < 0 then null else cl.relpages::int8 end as relpages, \
           am.amname::text as amname, x.indisunique, x.indisprimary, x.indisexclusion, x.indisvalid, \
           (x.indpred is not null) as is_partial, (x.indexprs is not null) as has_expressions, \
           x.indnkeyatts::int4 as nkeyatts, array(select unnest(x.indkey::int2[])) as indkey, \
           coalesce(con.contypes, '{{}}') as contypes, \
           {cols} as colnames, \
           {detail} as semantics \
         from pg_catalog.pg_stat_user_indexes i \
         join pg_catalog.pg_statio_user_indexes io on io.indexrelid = i.indexrelid \
         join pg_catalog.pg_class cl on cl.oid = i.indexrelid \
         join pg_catalog.pg_index x on x.indexrelid = i.indexrelid \
         join pg_catalog.pg_am am on am.oid = cl.relam \
         left join (select c.conindid, array_agg(distinct c.contype::text order by c.contype::text) as contypes \
                      from pg_catalog.pg_constraint c where c.conindid <> 0 group by c.conindid) con \
           on con.conindid = i.indexrelid \
         order by i.idx_scan desc, i.indexrelid limit {lim}",
        cols = if names {
            "(select array_agg(a.attname::text order by k.ord) from unnest(x.indkey::int2[]) with ordinality k(attnum, ord) \
               left join pg_catalog.pg_attribute a on a.attrelid = x.indrelid and a.attnum = k.attnum and k.attnum > 0)"
        } else {
            "null::text[]"
        },
        lis =
            if caps.has_column("pg_stat_user_indexes", "last_idx_scan") { "i.last_idx_scan" } else { "null::timestamptz as last_idx_scan" },
        sr = if caps.has_column("pg_stat_user_indexes", "stats_reset") { "i.stats_reset" } else { "null::timestamptz as stats_reset" },
        lim = u64::from(limit) + 1,
    );
    let mut query = sqlx::query(audited(sql));
    if !detailed_ids.is_empty() {
        query = query.bind(detailed_ids);
    }
    let rows = query.fetch_all(&mut *conn).await?;
    let block = caps.block_size();
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(IndexRead {
            indexrelid: u32_req(r, "indexrelid")?,
            relid: u32_req(r, "relid")?,
            schema: opt_string(r, "schemaname")?.unwrap_or_default(),
            name: opt_string(r, "indexrelname")?.unwrap_or_default(),
            counters: IndexCounters {
                idx_scan: u64_req(r, "idx_scan")?,
                idx_tup_read: u64_req(r, "idx_tup_read")?,
                idx_tup_fetch: u64_req(r, "idx_tup_fetch")?,
                idx_blks_read: u64_req(r, "idx_blks_read")?,
                idx_blks_hit: u64_req(r, "idx_blks_hit")?,
            },
            size_estimate_bytes: opt_u64(r, "relpages")?.and_then(|p| p.checked_mul(block)),
            last_idx_scan: opt_ts(r, "last_idx_scan")?,
            stats_reset: opt_ts(r, "stats_reset")?,
            definition: Some(index_definition(r)?),
        });
    }
    Ok(bound(out, limit))
}

fn index_definition(r: &sqlx::postgres::PgRow) -> Result<IndexDefinition, PgError> {
    use sqlx::Row;
    let b = |c: &str| -> Result<bool, PgError> { r.try_get::<bool, _>(c).map_err(|e| PgError::decode(c, e)) };
    let indkey: Vec<i16> = r.try_get::<Option<Vec<i16>>, _>("indkey").map_err(|e| PgError::decode("indkey", e))?.unwrap_or_default();
    let nkey = r.try_get::<i32, _>("nkeyatts").map_err(|e| PgError::decode("nkeyatts", e))?;
    let nkey = usize::try_from(nkey).map_err(|_| PgError::decode("nkeyatts", "negative"))?.min(indkey.len());
    let (keys, included) = indkey.split_at(nkey);
    let colnames: Option<Vec<Option<String>>> =
        r.try_get::<Option<Vec<Option<String>>>, _>("colnames").map_err(|e| PgError::decode("colnames", e))?;
    Ok(IndexDefinition {
        access_method: opt_string(r, "amname")?.unwrap_or_default(),
        is_unique: b("indisunique")?,
        is_primary: b("indisprimary")?,
        is_exclusion: b("indisexclusion")?,
        is_valid: b("indisvalid")?,
        is_partial: b("is_partial")?,
        has_expressions: b("has_expressions")?,
        key_attnums: keys.to_vec(),
        included_attnums: included.to_vec(),
        constraint_types: r.try_get::<Vec<String>, _>("contypes").map_err(|e| PgError::decode("contypes", e))?,
        column_names: colnames,
        semantics: opt_string(r, "semantics")?
            .map(|value| serde_json::from_str::<IndexSemantics>(&value))
            .transpose()
            .map_err(|_| PgError::decode("semantics", "invalid structural metadata"))?,
    })
}

/// The caller selects at most 16 already sampled tables. The (+1) rows in
/// each catalog page disclose truncation without computing a global count.
pub async fn schema_sample(conn: &mut PgConnection, ids: &[i64]) -> Result<Vec<querywake_protocol::metrics::RelationShape>, PgError> {
    let rows = sqlx::query_scalar::<_, String>(
        "select json_build_object('relation_oid',c.oid::int8,'filenode',c.relfilenode::int8,'partition',c.relispartition,
          'columns',cols.page,'constraints',cons.page,'columns_truncated',false,'constraints_truncated',false)::text
         from pg_catalog.pg_class c
         cross join lateral (select coalesce(json_agg(v order by v.attnum),'[]') as page from (
             select a.attnum,a.atttypid::int8 as type_oid,a.atttypmod as type_modifier,a.attnotnull as not_null
             from pg_catalog.pg_attribute a where a.attrelid=c.oid and a.attnum>0 and not a.attisdropped order by a.attnum limit 17) v) cols
         cross join lateral (select coalesce(json_agg(v order by v.oid),'[]') as page from (
             select k.oid::int8,k.convalidated as validated,k.confrelid::int8 as referenced_relation_oid
             from pg_catalog.pg_constraint k where k.conrelid=c.oid order by k.oid limit 9) v) cons
         where c.oid=any($1::bigint[]::oid[]) order by c.oid",
    )
    .bind(&ids[..ids.len().min(16)])
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|s| {
            let mut shape: querywake_protocol::metrics::RelationShape =
                serde_json::from_str(&s).map_err(|_| PgError::decode("schema_sample", "invalid catalog result"))?;
            shape.columns_truncated = shape.columns.len() > 16;
            shape.constraints_truncated = shape.constraints.len() > 8;
            shape.columns.truncate(16);
            shape.constraints.truncate(8);
            Ok(shape)
        })
        .collect()
}
