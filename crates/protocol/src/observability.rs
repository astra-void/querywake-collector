//! Customer-side projection of one native PostgreSQL JSON log record.
//! The tenant, source and ingestion clock are assigned by the receiver.
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

pub const MEDIA_TYPE: &str = "application/vnd.querywake.native-event.v1+json";
pub const MAX_BODY_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NativeLogFormat {
    #[default]
    Jsonlog,
    Csvlog,
    Text,
}
impl NativeLogFormat {
    pub fn key(self) -> &'static str {
        match self {
            Self::Jsonlog => "jsonlog",
            Self::Csvlog => "csvlog",
            Self::Text => "text",
        }
    }
    pub fn is_jsonlog(&self) -> bool {
        *self == Self::Jsonlog
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeEvent {
    pub version: u8,
    #[serde(default, skip_serializing_if = "NativeLogFormat::is_jsonlog")]
    pub log_format: NativeLogFormat,
    pub target: String,
    pub system_identifier: String,
    pub database_oid: u32,
    pub server_version_num: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub source_epoch: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    pub event_id: String,
    pub context_query_id: Option<i64>,
    pub payload: LogSignal,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LogSignal {
    Deadlock { cycle_participants: Option<u8> },
    LockTimeout {},
    TooManyConnections {},
    SlowStatement { duration_us: u64 },
    TemporaryFile { bytes: u64 },
    ExecutionProvenance { summary: ProvenanceSummary },
}

/// Collector-reported xmin-horizon results for one execution. Counts refer
/// only to the recorded nodes. No object, query, session, role or XID leaves
/// the collector in this payload.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceSummary {
    pub record_digest: String,
    pub recorded_nodes: u8,
    pub executed_nodes: u8,
    pub skipped_nodes: u8,
    pub unknown_nodes: u8,
    pub bound_executed_indexes: u8,
    pub bound_nodes: u8,
    pub truncated: bool,
    pub sampled_records_dropped: u32,
    pub instance_refusals: Option<u64>,
}

impl ProvenanceSummary {
    fn valid(&self) -> bool {
        self.record_digest.len() == 64
            && self.record_digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && self.recorded_nodes <= 64
            && self.recorded_nodes == self.executed_nodes.saturating_add(self.skipped_nodes).saturating_add(self.unknown_nodes)
            && self.bound_nodes <= self.recorded_nodes.saturating_sub(self.unknown_nodes)
            && self.bound_executed_indexes <= self.bound_nodes.min(self.executed_nodes)
    }
}

impl LogSignal {
    pub fn columns(&self) -> (&'static str, Option<u64>) {
        match *self {
            Self::Deadlock { cycle_participants } => ("deadlock", cycle_participants.map(u64::from)),
            Self::LockTimeout {} => ("lock_timeout", None),
            Self::TooManyConnections {} => ("too_many_connections", None),
            Self::SlowStatement { duration_us } => ("slow_statement", Some(duration_us)),
            Self::TemporaryFile { bytes } => ("temporary_file", Some(bytes)),
            Self::ExecutionProvenance { .. } => ("execution_provenance", None),
        }
    }
}

impl std::fmt::Debug for NativeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeEvent").field("version", &self.version).field("kind", &self.payload.columns().0).finish_non_exhaustive()
    }
}

impl NativeEvent {
    pub fn valid_at(&self, now: OffsetDateTime) -> bool {
        self.version == 1
            && !self.target.is_empty()
            && self.target.len() <= 200
            && self.system_identifier.parse::<u64>().is_ok()
            && self.database_oid != 0
            && crate::postgres_version::jsonlog_verified(self.server_version_num)
            && self.event_id.len() == 64
            && self.event_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && self.source_epoch <= self.occurred_at
            && self.occurred_at <= self.observed_at.saturating_add(Duration::minutes(1))
            && self.observed_at <= now.saturating_add(Duration::minutes(1))
            && self.occurred_at <= now.saturating_add(Duration::minutes(1))
            && !matches!(self.payload, LogSignal::Deadlock { cycle_participants: Some(n) } if !(2..=16).contains(&n))
            && self.payload.columns().1.is_none_or(|n| i64::try_from(n).is_ok())
            && match &self.payload {
                LogSignal::ExecutionProvenance { summary } => {
                    self.log_format.is_jsonlog() && self.context_query_id.is_none() && summary.valid()
                }
                _ => true,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::LogSignal;

    #[test]
    fn raw_message_sql_and_unknown_families_are_rejected() {
        for payload in [
            r#"{"kind":"deadlock","detail":"private"}"#,
            r#"{"kind":"slow_statement","duration_us":1,"statement":"private"}"#,
            r#"{"kind":"other"}"#,
            r#"{"kind":"temporary_file","bytes":-1}"#,
        ] {
            assert!(serde_json::from_str::<LogSignal>(payload).is_err());
        }
    }
}
