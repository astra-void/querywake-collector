//! Separate media type on the existing authenticated telemetry endpoint.
//! Does not change the 1.x NDJSON metric envelope.
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub const MEDIA_TYPE: &str = "application/vnd.querywake.plan-capture.v1+json";
pub const MAX_PLAN_BYTES: usize = 256 * 1024;
pub const MAX_BODY_BYTES: usize = MAX_PLAN_BYTES + 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCapture {
    pub version: u8,
    /// Digest of source epoch, cluster/database identity, log session ID and line number.
    pub capture_id: String,
    pub target: String,
    pub system_identifier: String,
    pub database_oid: u32,
    pub server_version_num: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub source_epoch: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub captured_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    /// Outer PostgreSQL log query ID. A nested plan may have a different identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_query_id: Option<i64>,
    pub log_duration_ms: f64,
    pub names_included: bool,
    pub plan: serde_json::Value,
}

impl std::fmt::Debug for PlanCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanCapture").field("version", &self.version).finish_non_exhaustive()
    }
}
