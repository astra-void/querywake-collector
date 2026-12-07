//! Read-only catalog witnesses for module records. PostgreSQL identifiers and
//! XIDs are consumed locally. Only bounded counts and a replay digest are sent.
use crate::qw_provenance::{self as qwp, CatalogLookup, CatalogRow, HorizonProbe, NodeDecision, Record, Source};
use querywake_postgres::{PgClient, sources::EpochRead};
use querywake_protocol::observability::ProvenanceSummary;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use time::OffsetDateTime;

pub(super) const MAX_PER_PASS: u32 = 8;

pub(super) fn micros(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos().div_euclid(1000)).unwrap_or_default()
}

pub(super) async fn probe(db: &PgClient, epoch: &EpochRead) -> Option<HorizonProbe> {
    if epoch.in_recovery {
        return None;
    }
    let mut conn = db.acquire().await.ok()?;
    let (sys, pm, hi, xmin, recovery): (String, OffsetDateTime, OffsetDateTime, String, bool) = sqlx::query_as(
        "with witness as materialized (select pg_snapshot_xmin(pg_current_snapshot())::text as xmin)
             select (select system_identifier::text from pg_control_system()),pg_postmaster_start_time(),
               clock_timestamp(),xmin,pg_is_in_recovery() from witness",
    )
    .fetch_one(&mut *conn)
    .await
    .ok()?;
    if recovery || Some(sys.parse::<u64>().ok()?) != epoch.system_identifier || pm != epoch.postmaster_start {
        return None;
    }
    Some(HorizonProbe { sys, pm: micros(pm), hi_us: micros(hi), xmin: xmin.parse::<u64>().ok()? as u32 })
}

async fn lookup(db: &PgClient, r: &Record) -> Option<CatalogLookup> {
    let ids: BTreeSet<i64> = r.nodes.iter().flat_map(|n| [i64::from(n.r), i64::from(n.i)]).filter(|o| *o != 0).collect();
    let ids: Vec<_> = ids.into_iter().collect();
    let mut conn = db.acquire().await.ok()?;
    // The catalog rows and epoch witness share the same read-only statement.
    type Row = (String, OffsetDateTime, i64, OffsetDateTime, bool, Option<i64>, Option<String>, Option<String>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "select (select system_identifier::text from pg_control_system()),pg_postmaster_start_time(),
             d.oid::bigint,statement_timestamp(),pg_is_in_recovery(),
             x.oid::bigint,x.relkind::text,x.xmin::text,i.indrelid::bigint
         from pg_catalog.pg_database d
         left join lateral (select c.oid,c.relkind,c.xmin from pg_catalog.pg_class c
           where c.oid in (select v::oid from unnest($1::bigint[]) v)) x on true
         left join pg_catalog.pg_index i on i.indexrelid=x.oid
         where d.datname=current_database()",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .ok()?;
    let (sys, pm, dbid, at, recovery, ..) = rows.first()?;
    if *recovery || sys != &r.sys || micros(*pm) != r.pm || *dbid != i64::from(r.db) {
        return None;
    }
    let mut objects = BTreeMap::new();
    for (_, _, _, _, _, oid, relkind, xmin, indrelid) in &rows {
        if let (Some(oid), Some(relkind), Some(xmin)) = (oid, relkind, xmin) {
            objects.insert(
                u32::try_from(*oid).ok()?,
                CatalogRow { relkind: relkind.clone(), xmin: xmin.parse().ok()?, indrelid: indrelid.and_then(|v| u32::try_from(v).ok()) },
            );
        }
    }
    Some(CatalogLookup { sys: sys.clone(), pm: micros(*pm), db: r.db, lo_us: micros(*at), objects })
}

pub(super) fn summarize(r: &Record) -> ProvenanceSummary {
    let count = |filter: fn(&qwp::Node) -> bool| u8::try_from(r.nodes.iter().filter(|n| filter(n)).count()).unwrap_or(64);
    ProvenanceSummary {
        record_digest: hex::encode(Sha256::digest(serde_json::to_vec(r).unwrap_or_default())),
        recorded_nodes: count(|_| true),
        executed_nodes: count(|n| n.x == Some(true)),
        skipped_nodes: count(|n| n.x == Some(false)),
        unknown_nodes: count(|n| n.x.is_none()),
        bound_executed_indexes: 0,
        bound_nodes: 0,
        truncated: r.trunc,
        sampled_records_dropped: r.dropped,
        instance_refusals: r.gq,
    }
}

pub(super) async fn bind(db: &PgClient, r: &Record, prior: Option<&HorizonProbe>, summary: &mut ProvenanceSummary) {
    if let Some(h) = prior.filter(|h| h.sys == r.sys && h.pm == r.pm && h.hi_us <= r.end && r.end.saturating_sub(h.hi_us) <= qwp::WINDOW_US)
        && let Ok(Some(catalog)) = tokio::time::timeout(Duration::from_secs(1), lookup(db, r)).await
    {
        let scope = Source { system_identifier: r.sys.clone(), epochs: vec![r.pm] };
        let binding = qwp::bind(r, &scope, std::slice::from_ref(h), &[catalog], qwp::WINDOW_US);
        summary.bound_nodes = u8::try_from(binding.trusted()).unwrap_or_default();
        summary.bound_executed_indexes = u8::try_from(
            binding.nodes.iter().filter(|n| matches!(n, NodeDecision::Trusted { index: Some(_), executed: true, .. })).count(),
        )
        .unwrap_or_default();
    }
}
