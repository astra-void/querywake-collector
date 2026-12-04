//! The batch envelope: one sample of one metric category from one source.

use crate::capability::{CapabilityReport, FieldAvailability};
use crate::metrics::{
    ActivitySample, DatabaseSample, IoSample, LockSample, RelationsSample, ReplicationSample, StatementsSample, VacuumProgressSample,
    WalSample,
};
use crate::quality::DataQuality;
use crate::{InvalidValue, ProtocolVersion};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Metric category. Each category has an independent sampling schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Capabilities,
    Statements,
    Database,
    Relations,
    Activity,
    Locks,
    Wal,
    Io,
    Replication,
    VacuumProgress,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::Capabilities,
        Category::Statements,
        Category::Database,
        Category::Relations,
        Category::Activity,
        Category::Locks,
        Category::Wal,
        Category::Io,
        Category::Replication,
        Category::VacuumProgress,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Capabilities => "capabilities",
            Category::Statements => "statements",
            Category::Database => "database",
            Category::Relations => "relations",
            Category::Activity => "activity",
            Category::Locks => "locks",
            Category::Wal => "wal",
            Category::Io => "io",
            Category::Replication => "replication",
            Category::VacuumProgress => "vacuum_progress",
        }
    }
}

/// Identity of the collector process that produced a batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorIdentity {
    /// Operator-configured, stable identifier of this collector deployment.
    pub collector_id: String,
    /// Random identifier generated at process start. Together with `sequence`
    /// it forms the idempotency key of a batch.
    pub instance_id: String,
    /// Collector build version.
    pub version: String,
}

/// Identity of the monitored PostgreSQL database.
///
/// `system_identifier` distinguishes clusters (physical replicas share it).
/// `database_oid` distinguishes a dropped-and-recreated database with the same
/// name. Names are only present when the operator opted in to object names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIdentity {
    /// Operator-chosen label for the target (never derived from the URL).
    pub target: String,
    /// `pg_control_system().system_identifier`, as a decimal string (u64).
    pub system_identifier: Option<String>,
    pub database_oid: u32,
    pub database_name: Option<String>,
    pub server_version_num: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub postmaster_start_time: OffsetDateTime,
    pub in_recovery: bool,
}

impl SourceIdentity {
    pub fn server_major(&self) -> u32 {
        self.server_version_num / 10_000
    }
}

/// How the start of an interval was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntervalStartBasis {
    /// The start is the server timestamp of the previous successful sample.
    PreviousSample,
    /// Counters were reset after the previous sample; the interval starts at the
    /// server-reported reset time and covers only activity since then.
    StatsReset,
    /// The entry was (re)created after the previous sample; the interval starts
    /// at the entry's own `stats_since`.
    EntryStatsSince,
}

/// A half-open interval `(start, end]` on the **server** clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interval {
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub end: OffsetDateTime,
    pub start_basis: IntervalStartBasis,
}

impl Interval {
    pub fn new(start: OffsetDateTime, end: OffsetDateTime, start_basis: IntervalStartBasis) -> Result<Self, InvalidValue> {
        if end < start {
            return Err(InvalidValue("interval end precedes start"));
        }
        Ok(Interval { start, end, start_basis })
    }

    /// Interval length in microseconds (saturating at u64::MAX; never negative).
    pub fn duration_us(&self) -> u64 {
        // OffsetDateTime subtraction yields a Duration and cannot overflow.
        #[allow(clippy::arithmetic_side_effects)]
        let d = self.end - self.start;
        u64::try_from(d.whole_microseconds()).unwrap_or(0)
    }
}

/// Category-specific payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "category", content = "data", rename_all = "snake_case")]
pub enum Payload {
    Capabilities(CapabilityReport),
    Statements(StatementsSample),
    Database(DatabaseSample),
    Relations(RelationsSample),
    Activity(ActivitySample),
    Locks(LockSample),
    Wal(WalSample),
    Io(IoSample),
    Replication(ReplicationSample),
    VacuumProgress(VacuumProgressSample),
}

impl Payload {
    pub fn category(&self) -> Category {
        match self {
            Payload::Capabilities(_) => Category::Capabilities,
            Payload::Statements(_) => Category::Statements,
            Payload::Database(_) => Category::Database,
            Payload::Relations(_) => Category::Relations,
            Payload::Activity(_) => Category::Activity,
            Payload::Locks(_) => Category::Locks,
            Payload::Wal(_) => Category::Wal,
            Payload::Io(_) => Category::Io,
            Payload::Replication(_) => Category::Replication,
            Payload::VacuumProgress(_) => Category::VacuumProgress,
        }
    }
}

/// One telemetry batch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    pub protocol_version: ProtocolVersion,
    /// Idempotency key: `"{instance_id}:{sequence}"`. Re-sending the same batch
    /// must produce the same key so ingestion can deduplicate.
    pub batch_id: String,
    pub collector: CollectorIdentity,
    /// Strictly increasing per `collector.instance_id`, across all categories.
    /// Gaps indicate batches that were produced but lost before export.
    pub sequence: u64,
    pub source: SourceIdentity,
    /// Server clock (`clock_timestamp()`) at the moment the sample was taken.
    #[serde(with = "time::serde::rfc3339")]
    pub collected_at: OffsetDateTime,
    /// Collector wall clock when the sample was taken (for skew analysis).
    #[serde(with = "time::serde::rfc3339")]
    pub collector_time: OffsetDateTime,
    /// Wall time spent collecting this sample, measured on a monotonic clock.
    pub collection_duration_us: u64,
    /// Fingerprint of the full capability report in force for this sample.
    /// The full report is emitted as a `capabilities` batch at start-up, after
    /// every reconnection and whenever the fingerprint changes.
    pub capabilities_fingerprint: String,
    /// Fields of this category that are unavailable, with reasons.
    /// Fields not listed are available.
    pub availability: Vec<FieldAvailability>,
    pub quality: DataQuality,
    #[serde(flatten)]
    pub payload: Payload,
}

impl Batch {
    pub fn category(&self) -> Category {
        self.payload.category()
    }

    pub fn make_batch_id(instance_id: &str, sequence: u64) -> String {
        format!("{instance_id}:{sequence}")
    }

    /// Structural invariants that every producer must uphold.
    pub fn validate(&self) -> Result<(), InvalidValue> {
        if self.batch_id != Batch::make_batch_id(&self.collector.instance_id, self.sequence) {
            return Err(InvalidValue("batch_id does not match instance_id:sequence"));
        }
        if self.sequence == 0 {
            return Err(InvalidValue("sequence must start at 1"));
        }
        match &self.payload {
            Payload::Capabilities(r)
                if r.collection.as_ref().is_some_and(|c| {
                    c.enabled.len() > Category::ALL.len() || c.enabled.iter().enumerate().any(|(i, v)| c.enabled[..i].contains(v))
                }) =>
            {
                Err(InvalidValue("invalid collection category set"))
            }
            Payload::Statements(s) => s.validate(),
            Payload::Database(s) => s.interval.map_or(Ok(()), |i| check_interval(&i)),
            Payload::Wal(s) => {
                if let Some(checkpoints) = &s.checkpoints {
                    check_interval(&checkpoints.interval)?;
                    if checkpoints.interval.end != self.collected_at || checkpoints.interval.start >= checkpoints.interval.end {
                        return Err(InvalidValue("invalid checkpoint interval"));
                    }
                }
                s.interval.map_or(Ok(()), |i| check_interval(&i))
            }
            Payload::Replication(s) if s.senders_truncated.is_some() && s.replicas.len() > crate::metrics::MAX_REPLICA_SENDERS => {
                Err(InvalidValue("excessive replication senders"))
            }
            Payload::Locks(s)
                if s.coverage.is_some()
                    && (s.sessions.len() > 900
                        || s.sessions.iter().map(|r| r.pid).collect::<std::collections::BTreeSet<_>>().len() != s.sessions.len()
                        || s.sessions.iter().any(|s| {
                            s.pid <= 0
                                || s.blocked_by.len() > crate::metrics::MAX_BLOCKERS_PER_WAITER
                                || s.blocked_by.iter().collect::<std::collections::BTreeSet<_>>().len() != s.blocked_by.len()
                                || s.blocked_by.iter().any(|p| *p < 0)
                        })) =>
            {
                Err(InvalidValue("excessive sampled lock graph"))
            }
            Payload::Io(s) => s.interval.map_or(Ok(()), |i| check_interval(&i)),
            Payload::Relations(s) => {
                if let Some(rows) = &s.schema_sample {
                    let mut unique = std::collections::BTreeSet::new();
                    if rows.len() > 16
                        || rows.iter().any(|r| {
                            r.relation_oid == 0
                                || !unique.insert(r.relation_oid)
                                || r.columns.len() > 16
                                || r.constraints.len() > 8
                                || !s.tables.iter().any(|t| t.relid == r.relation_oid)
                                || r.columns.iter().any(|c| c.attnum <= 0 || c.type_oid == 0)
                                || !r.columns.windows(2).all(|w| w[0].attnum < w[1].attnum)
                                || !r.constraints.windows(2).all(|w| w[0].oid < w[1].oid)
                        })
                    {
                        return Err(InvalidValue("invalid schema sample"));
                    }
                }
                if let Some(i) = s.interval {
                    check_interval(&i)?;
                }
                if let Some(c) = &s.maintenance_context
                    && (c.vacuum.as_ref().is_some_and(|v| v.len() > 8)
                        || c.analyze.as_ref().is_some_and(|v| v.len() > 8)
                        || (!c.backend_visible && c.backend_xmin_age.is_some())
                        || (!c.slots_visible && c.slot_xmin_age.is_some())
                        || (!c.prepared_visible && c.prepared_xid_age.is_some()))
                {
                    return Err(InvalidValue("invalid maintenance context"));
                }
                let mut heaps = std::collections::BTreeSet::new();
                for row in &s.tables {
                    if let Some(m) = &row.gauges.maintenance
                        && (row.relid == 0
                            || m.filenode == 0
                            || !heaps.insert(row.relid)
                            || heaps.len() > 64
                            || m.xid_limit == 0
                            || m.mxid_limit == 0
                            || m.insert_base < -1
                            || m.vacuum_cap.is_some_and(|c| c < -1)
                            || [m.reltuples, m.vacuum_scale, m.insert_scale, m.analyze_scale].into_iter().any(|v| !v.is_finite() || v < 0.))
                    {
                        return Err(InvalidValue("invalid maintenance relation evidence"));
                    }
                }
                let mut detailed = std::collections::BTreeSet::new();
                for index in &s.indexes {
                    if let Some(d) = &index.definition
                        && d.semantics.is_some()
                    {
                        d.validate_semantics()?;
                        if !detailed.insert(index.indexrelid) || detailed.len() > crate::metrics::MAX_DETAILED_INDEXES {
                            return Err(InvalidValue("duplicate or excessive detailed indexes"));
                        }
                    }
                }
                if !detailed.is_empty()
                    && s.indexes.iter().any(|index| {
                        index.definition.as_ref().is_none_or(|d| d.semantics.is_none()) && detailed.contains(&index.indexrelid)
                    })
                {
                    return Err(InvalidValue("conflicting index identities"));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

pub(crate) fn check_interval(i: &Interval) -> Result<(), InvalidValue> {
    if i.end < i.start {
        return Err(InvalidValue("interval end precedes start"));
    }
    Ok(())
}
