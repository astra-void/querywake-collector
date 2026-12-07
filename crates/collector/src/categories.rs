//! Per-category collection: read raw statistics, normalize into intervals,
//! and assemble the payload with explicit data-quality metadata.

use crate::config::Config;
use querywake_normalization::redaction::sanitize_query_text;
use querywake_normalization::{
    CallContext, DeltaTracker, EpochSnapshot, Observation, RawStatement, RowOutcome, StatementNormalizer, StatementsInput,
};
use querywake_postgres::PgConnection;
use querywake_postgres::sources::{self, EpochRead};
use querywake_postgres::{Capabilities, PgError};
use querywake_protocol::metrics::{
    CheckpointCounters, CheckpointInterval, DatabaseCounters, DatabaseRow, DatabaseSample, IndexCounters, IndexRow, IoCounters, IoRow,
    IoSample, MAX_DETAILED_INDEXES, QueryText, RelationsSample, StatementKey, TableCounters, TableRow, WalCounters, WalSample,
};
use querywake_protocol::{Category, DataQuality, ErrorClass, Payload, QualityFlag};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Output of one successful collection.
#[derive(Debug)]
pub struct Collected {
    pub epoch: EpochRead,
    pub payload: Payload,
    pub quality: DataQuality,
    pub availability: Vec<querywake_protocol::FieldAvailability>,
}

/// Mutable per-category state, owned by that category's task only.
#[derive(Debug)]
pub enum Worker {
    Statements {
        norm: StatementNormalizer,
        texts: HashMap<StatementKey, QueryText>,
        last_text_fetch: Option<Instant>,
    },
    Database {
        tracker: DeltaTracker<u32, DatabaseCounters>,
    },
    Relations {
        tables: DeltaTracker<u32, TableCounters>,
        indexes: DeltaTracker<u32, IndexCounters>,
        detail_ids: Vec<i64>,
        detail_offset: usize,
        last_detail: Option<Instant>,
    },
    Wal {
        checkpoints: DeltaTracker<(), CheckpointCounters>,
        tracker: DeltaTracker<(), WalCounters>,
    },
    Io {
        tracker: DeltaTracker<(String, String, String), IoCounters>,
    },
    Activity,
    Locks,
    Replication,
    VacuumProgress,
}

impl Worker {
    pub fn new(c: Category) -> Option<Worker> {
        Some(match c {
            Category::Statements => {
                Worker::Statements { norm: StatementNormalizer::default(), texts: HashMap::new(), last_text_fetch: None }
            }
            Category::Database => Worker::Database { tracker: DeltaTracker::new("pg_stat_database") },
            Category::Relations => Worker::Relations {
                tables: DeltaTracker::new("pg_stat_user_tables"),
                indexes: DeltaTracker::new("pg_stat_user_indexes"),
                detail_ids: Vec::new(),
                detail_offset: 0,
                last_detail: None,
            },
            Category::Wal => Worker::Wal { tracker: DeltaTracker::new("pg_stat_wal"), checkpoints: DeltaTracker::new("checkpoints") },
            Category::Io => Worker::Io { tracker: DeltaTracker::new("pg_stat_io") },
            Category::Activity => Worker::Activity,
            Category::Locks => Worker::Locks,
            Category::Replication => Worker::Replication,
            Category::VacuumProgress => Worker::VacuumProgress,
            Category::Capabilities => return None,
        })
    }

    /// Whether the server provides what this category needs.
    pub fn supported(&self, caps: &Capabilities) -> Result<(), String> {
        let need = |s: &str| if caps.source_available(s) { Ok(()) } else { Err(format!("{s} unavailable")) };
        match self {
            Worker::Statements { .. } => need("pg_stat_statements"),
            Worker::Database { .. } => need("pg_stat_database"),
            Worker::Relations { .. } => need("pg_stat_user_tables"),
            Worker::Wal { .. } => need("pg_stat_wal"),
            Worker::Io { .. } => need("pg_stat_io"),
            Worker::Activity => need("pg_stat_activity"),
            Worker::Locks => need("pg_locks"),
            Worker::Replication => need("pg_stat_replication"),
            Worker::VacuumProgress => need("pg_stat_progress_vacuum"),
        }
    }

    pub async fn collect(&mut self, conn: &mut PgConnection, caps: &Capabilities, cfg: &Config) -> Result<Collected, PgError> {
        self.collect_with_mode(conn, caps, cfg, false).await
    }

    pub async fn collect_with_mode(
        &mut self,
        conn: &mut PgConnection,
        caps: &Capabilities,
        cfg: &Config,
        hosted: bool,
    ) -> Result<Collected, PgError> {
        let epoch = sources::read_epoch(conn, caps).await?;
        if hosted && !epoch.session_safe {
            return Err(PgError::Connection("monitoring session settings changed".into()));
        }
        if epoch.server_version_num != caps.report.server_version_num || epoch.in_recovery != caps.report.in_recovery {
            return Err(PgError::Connection("backend changed since capability discovery".into()));
        }
        let mut snap = epoch_snapshot(&epoch);
        snap.allow_restart_continuity = !hosted;
        let names = cfg.privacy.include_object_names;
        let mut quality = DataQuality::complete();
        let mut availability = Vec::new();
        let payload = match self {
            Worker::Statements { norm, texts, last_text_fetch } => {
                let read = sources::statements::read(
                    conn,
                    caps,
                    cfg.limits.statement_scope,
                    crate::cloud::effective_max_statements(cfg.limits.max_statements),
                )
                .await?;
                if read.entries.truncated {
                    quality.push(QualityFlag::Truncated { limit: read.entries.limit });
                }
                let input = StatementsInput {
                    epoch: snap,
                    entries: read
                        .entries
                        .rows
                        .into_iter()
                        .map(|e| RawStatement { key: e.key, counters: e.counters, stats_since: e.stats_since })
                        .collect(),
                    dealloc: epoch.pgss_dealloc,
                    complete: !read.entries.truncated,
                    entries_without_queryid: read.without_queryid,
                };
                let live_keys: Vec<StatementKey> = input.entries.iter().map(|e| e.key).collect();
                let mut out = norm.process(input, texts);
                for f in out.flags {
                    quality.push(f);
                }
                if cfg.privacy.collect_query_text {
                    // Keep the text cache bounded by the live entry set.
                    let live: std::collections::HashSet<StatementKey> = live_keys.into_iter().collect();
                    texts.retain(|k, _| live.contains(k));
                    let missing: Vec<i64> = out.sample.rows.iter().filter(|r| r.text.is_none()).map(|r| r.key.queryid).take(500).collect();
                    let due = last_text_fetch.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
                    if !missing.is_empty() && due {
                        *last_text_fetch = Some(Instant::now());
                        match sources::statements::read_texts(conn, caps, &missing).await {
                            Ok(raw) => {
                                for (k, text) in raw {
                                    texts.insert(k, sanitize_query_text(&text));
                                }
                            }
                            Err(e) => quality.push(QualityFlag::PartialFailure { component: "query_text".into(), error: e.class() }),
                        }
                        for r in &mut out.sample.rows {
                            if r.text.is_none() {
                                r.text = texts.get(&r.key).cloned();
                            }
                        }
                    }
                }
                Payload::Statements(out.sample)
            }
            Worker::Database { tracker } => {
                let r = sources::database::read(conn, caps).await?;
                let processed = tracker.process(
                    snap,
                    vec![Observation { key: r.datid, counters: r.counters, reset_marker: r.stats_reset }],
                    CallContext { complete: true, ..CallContext::default() },
                );
                push_all(&mut quality, processed.flags);
                let rows = processed
                    .rows
                    .into_iter()
                    .map(|(datid, o)| {
                        let (counters, interval_override) = split(o);
                        DatabaseRow {
                            datid,
                            datname: names.then(|| r.datname.clone()),
                            counters,
                            gauges: r.gauges.clone(),
                            interval_override,
                        }
                    })
                    .collect();
                Payload::Database(DatabaseSample { interval: processed.interval, rows })
            }
            Worker::Relations { tables, indexes, detail_ids, detail_offset, last_detail } => {
                let t = sources::relations::read_tables(conn, caps, cfg.limits.max_tables).await?;
                if let Some(error) = t.rows.first().and_then(|row| row.maintenance_error.clone()) {
                    availability.push(querywake_protocol::FieldAvailability {
                        field: "relations.maintenance".into(),
                        reason: querywake_protocol::UnavailableReason::CollectionFailed { error },
                    });
                }
                if t.truncated {
                    quality.push(QualityFlag::Truncated { limit: t.limit });
                }
                let gauges: HashMap<u32, _> =
                    t.rows.iter().map(|r| (r.relid, (r.schema.clone(), r.name.clone(), r.gauges.clone()))).collect();
                let pt = tables.process(
                    snap.clone(),
                    t.rows
                        .iter()
                        .map(|r| Observation { key: r.relid, counters: r.counters.clone(), reset_marker: r.stats_reset })
                        .collect(),
                    CallContext { complete: !t.truncated, ..CallContext::default() },
                );
                push_all(&mut quality, pt.flags);
                let table_rows = pt
                    .rows
                    .into_iter()
                    .filter_map(|(relid, o)| {
                        let (schema, name, g) = gauges.get(&relid)?.clone();
                        let counters = whole_interval(o);
                        Some(TableRow { relid, schema: names.then_some(schema), name: names.then_some(name), counters, gauges: g })
                    })
                    .collect();
                let mut index_rows = Vec::new();
                let collect_detail = !detail_ids.is_empty() && last_detail.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600));
                let mut inventory = if collect_detail {
                    *last_detail = Some(Instant::now());
                    sources::relations::read_index_inventory(conn, caps, cfg.limits.max_indexes, names, detail_ids).await
                } else {
                    sources::relations::read_indexes(conn, caps, cfg.limits.max_indexes, names).await
                };
                if collect_detail
                    && let Err(e) = &inventory
                    && matches!(e.class(), ErrorClass::PermissionDenied | ErrorClass::ObjectMissing)
                {
                    quality.push(QualityFlag::PartialFailure { component: "index_semantics".into(), error: e.class() });
                    inventory = sources::relations::read_indexes(conn, caps, cfg.limits.max_indexes, names).await;
                }
                match inventory {
                    Ok(ix) => {
                        if collect_detail {
                            *detail_offset = detail_offset.saturating_add(detail_ids.len());
                        }
                        detail_ids.clear();
                        *detail_offset = detail_offset.checked_rem(ix.rows.len()).unwrap_or(0);
                        let (before, after) = ix.rows.split_at(*detail_offset);
                        detail_ids.extend(after.iter().chain(before).take(MAX_DETAILED_INDEXES).map(|r| i64::from(r.indexrelid)));
                        if ix.truncated {
                            quality.push(QualityFlag::Truncated { limit: ix.limit });
                        }
                        let meta: HashMap<u32, _> = ix.rows.iter().map(|r| (r.indexrelid, r.clone())).collect();
                        let pi = indexes.process(
                            snap,
                            ix.rows
                                .iter()
                                .map(|r| Observation { key: r.indexrelid, counters: r.counters.clone(), reset_marker: r.stats_reset })
                                .collect(),
                            CallContext { complete: !ix.truncated, ..CallContext::default() },
                        );
                        // Index flags (first sample, restart…) duplicate the table
                        // ones; only regressions are index-specific.
                        for f in pi.flags {
                            if matches!(f, QualityFlag::CounterRegression { .. }) {
                                quality.push(f);
                            }
                        }
                        for (id, o) in pi.rows {
                            let Some(m) = meta.get(&id) else { continue };
                            let counters = whole_interval(o);
                            index_rows.push(IndexRow {
                                indexrelid: id,
                                relid: m.relid,
                                schema: names.then(|| m.schema.clone()),
                                name: names.then(|| m.name.clone()),
                                counters: counters.filter(|_| pi.interval == pt.interval && caps.report.setting_on("track_counts")),
                                size_estimate_bytes: m.size_estimate_bytes,
                                last_idx_scan: m.last_idx_scan,
                                definition: m.definition.clone(),
                            });
                        }
                    }
                    Err(e) if !e.is_connection_level() => {
                        quality.push(QualityFlag::PartialFailure { component: "indexes".into(), error: e.class() })
                    }
                    Err(e) => return Err(e),
                }
                let maintenance_context = if querywake_protocol::postgres_version::analysis_verified(epoch.server_version_num) {
                    match sources::maintenance::context(
                        conn,
                        caps,
                        cfg.sampling.activity.enabled,
                        cfg.sampling.replication.enabled,
                        cfg.sampling.vacuum_progress.enabled,
                    )
                    .await
                    {
                        Ok(context) => Some(context),
                        Err(e) if !e.is_connection_level() => {
                            availability.push(querywake_protocol::FieldAvailability {
                                field: "relations.maintenance_context".into(),
                                reason: querywake_protocol::UnavailableReason::CollectionFailed { error: e.class() },
                            });
                            None
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    None
                };
                let schema_sample = if cfg.advanced_statistics {
                    let ids: Vec<_> = t.rows.iter().take(16).map(|r| i64::from(r.relid)).collect();
                    match sources::relations::schema_sample(conn, &ids).await {
                        Ok(shapes) => Some(shapes),
                        Err(e) if e.is_connection_level() => return Err(e),
                        Err(e) => {
                            availability.push(querywake_protocol::FieldAvailability {
                                field: "relations.schema_sample".into(),
                                reason: querywake_protocol::UnavailableReason::CollectionFailed { error: e.class() },
                            });
                            None
                        }
                    }
                } else {
                    None
                };
                Payload::Relations(RelationsSample {
                    schema_sample,
                    maintenance_context,
                    interval: pt.interval,
                    tables: table_rows,
                    indexes: index_rows,
                })
            }
            Worker::Wal { tracker, checkpoints } => {
                let w = sources::wal::read(conn, caps).await?;
                let ctx = CallContext { complete: true, ..CallContext::default() };
                let read = if cfg.advanced_statistics { sources::wal::checkpoints(conn, caps).await } else { Ok(None) };
                let checkpoint_interval = match read {
                    Ok(Some((counters, reset_marker))) => {
                        let p = checkpoints.process(snap.clone(), vec![Observation { key: (), counters, reset_marker }], ctx);
                        push_all(&mut quality, p.flags);
                        p.rows.into_iter().next().and_then(|(_, outcome)| {
                            let (counters, own) = split(outcome);
                            Some(CheckpointInterval { interval: own.or(p.interval)?, counters: counters? })
                        })
                    }
                    missing => {
                        checkpoints.reset();
                        let reason = match missing {
                            Err(e) if e.is_connection_level() => return Err(e),
                            Err(e) => querywake_protocol::UnavailableReason::CollectionFailed { error: e.class() },
                            _ if !cfg.advanced_statistics => querywake_protocol::UnavailableReason::DisabledByConfig,
                            _ => querywake_protocol::UnavailableReason::NotProvidedByServer,
                        };
                        availability.push(querywake_protocol::FieldAvailability { field: "wal.checkpoints".into(), reason });
                        None
                    }
                };
                let p = tracker.process(snap, vec![Observation { key: (), counters: w.counters, reset_marker: w.stats_reset }], ctx);
                push_all(&mut quality, p.flags);
                let (counters, own) = p.rows.into_iter().next().map(|(_, o)| split(o)).unwrap_or_default();
                Payload::Wal(WalSample { interval: own.or(p.interval), counters, checkpoints: checkpoint_interval })
            }
            Worker::Io { tracker } => {
                let rows = sources::io::read(conn, caps).await?;
                let meta: HashMap<(String, String, String), Option<u64>> =
                    rows.iter().map(|r| ((r.backend_type.clone(), r.object.clone(), r.context.clone()), r.op_bytes)).collect();
                let p = tracker.process(
                    snap,
                    rows.into_iter()
                        .map(|r| Observation {
                            key: (r.backend_type, r.object, r.context),
                            counters: r.counters,
                            reset_marker: r.stats_reset,
                        })
                        .collect(),
                    CallContext { complete: true, ..CallContext::default() },
                );
                push_all(&mut quality, p.flags);
                let out = p
                    .rows
                    .into_iter()
                    .map(|(k, o)| {
                        let op_bytes = meta.get(&k).copied().flatten();
                        IoRow { backend_type: k.0, object: k.1, context: k.2, op_bytes, counters: split(o).0 }
                    })
                    .collect();
                Payload::Io(IoSample { interval: p.interval, rows: out })
            }
            Worker::Activity => {
                let a = sources::activity::read(conn, &cfg.connection_application_name()).await?;
                if a.hidden_sessions > 0 {
                    quality.push(QualityFlag::PrivilegeLimited { hidden_rows: a.hidden_sessions });
                }
                Payload::Activity(a)
            }
            Worker::Locks => {
                let l = sources::locks::read(conn, caps, cfg.limits.max_lock_waiters, &cfg.connection_application_name()).await?;
                if l.summary.unexpanded_waiters > 0 || l.coverage.as_ref().is_some_and(|c| c.truncated_blocker_lists > 0) {
                    quality.push(QualityFlag::Truncated {
                        limit: cfg.limits.max_lock_waiters.min(querywake_protocol::metrics::MAX_GRAPH_WAITERS),
                    });
                }
                Payload::Locks(l)
            }
            Worker::Replication => {
                let mut sample = sources::replication::read(conn, epoch.in_recovery).await?;
                if sample.senders_truncated == Some(true) {
                    quality.push(QualityFlag::Truncated { limit: 64 });
                }
                if cfg.advanced_statistics && !epoch.in_recovery && caps.source_available("pg_replication_slots") {
                    match sources::replication::slots(conn).await {
                        Ok(slots) => sample.slots = Some(slots),
                        Err(e) if e.is_connection_level() => return Err(e),
                        Err(e) => availability.push(querywake_protocol::FieldAvailability {
                            field: "replication.slots".into(),
                            reason: querywake_protocol::UnavailableReason::CollectionFailed { error: e.class() },
                        }),
                    }
                }
                if sample.slots.is_none() && !availability.iter().any(|f| f.field == "replication.slots") {
                    let reason = if !cfg.advanced_statistics {
                        querywake_protocol::UnavailableReason::DisabledByConfig
                    } else if epoch.in_recovery {
                        querywake_protocol::UnavailableReason::NotApplicable { detail: "standby".into() }
                    } else {
                        querywake_protocol::UnavailableReason::NotProvidedByServer
                    };
                    availability.push(querywake_protocol::FieldAvailability { field: "replication.slots".into(), reason });
                }
                Payload::Replication(sample)
            }
            Worker::VacuumProgress => Payload::VacuumProgress(sources::vacuum::read(conn, caps, cfg.limits.max_vacuum_rows).await?),
        };
        Ok(Collected { epoch, payload, quality, availability })
    }
}

pub fn epoch_snapshot(e: &EpochRead) -> EpochSnapshot {
    EpochSnapshot {
        system_identifier: e.system_identifier,
        server_version_num: e.server_version_num,
        database_oid: e.database_oid,
        in_recovery: e.in_recovery,
        server_addr: e.server_addr,
        allow_restart_continuity: true,
        postmaster_start: e.postmaster_start,
        pgss_stats_reset: e.pgss_stats_reset,
        sampled_at: e.sampled_at,
    }
}

fn split<C>(o: RowOutcome<C>) -> (Option<C>, Option<querywake_protocol::Interval>) {
    match o {
        RowOutcome::Delta { counters, interval_override, .. } => (Some(counters), interval_override),
        RowOutcome::Baseline(_) => (None, None),
    }
}

/// Relation rows carry no interval of their own, so a delta that covers only
/// part of the sample interval (after a PG19+ per-relation reset) is dropped
/// rather than reported as the whole interval's activity.
fn whole_interval<C>(o: RowOutcome<C>) -> Option<C> {
    match split(o) {
        (counters, None) => counters,
        (_, Some(_)) => None,
    }
}

fn push_all(q: &mut DataQuality, flags: Vec<QualityFlag>) {
    for f in flags {
        q.push(f);
    }
}

impl Config {
    pub fn connection_application_name(&self) -> String {
        "querywake-collector".to_string()
    }
}
