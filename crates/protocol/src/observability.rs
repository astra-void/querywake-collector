//! Customer-side projection of one native PostgreSQL JSON log record.
//! The tenant, source and ingestion clock are assigned by the receiver.
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

pub const MEDIA_TYPE: &str = "application/vnd.querywake.native-event.v1+json";
pub const MAX_BODY_BYTES: usize = 2048;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeEvent {
    pub version: u8,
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
}

impl LogSignal {
    pub fn columns(&self) -> (&'static str, Option<u64>) {
        match *self {
            Self::Deadlock { cycle_participants } => ("deadlock", cycle_participants.map(u64::from)),
            Self::LockTimeout {} => ("lock_timeout", None),
            Self::TooManyConnections {} => ("too_many_connections", None),
            Self::SlowStatement { duration_us } => ("slow_statement", Some(duration_us)),
            Self::TemporaryFile { bytes } => ("temporary_file", Some(bytes)),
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
            && (150000..190000).contains(&self.server_version_num)
            && self.event_id.len() == 64
            && self.event_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && self.source_epoch <= self.occurred_at
            && self.occurred_at <= self.observed_at.saturating_add(Duration::minutes(1))
            && self.observed_at <= now.saturating_add(Duration::minutes(1))
            && self.occurred_at <= now.saturating_add(Duration::minutes(1))
            && !matches!(self.payload, LogSignal::Deadlock { cycle_participants: Some(n) } if !(2..=16).contains(&n))
            && self.payload.columns().1.is_none_or(|n| i64::try_from(n).is_ok())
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
