//! OF4 log envelope. PostgreSQL records never travel on this generic transport.
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

pub const MEDIA_TYPE: &str = "application/vnd.querywake.logs.v1+json";
pub const MAX_BODY: usize = 128 * 1024;
pub const MAX_EVENTS: usize = 64;
pub const MAX_MESSAGE: usize = 768;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    File,
    Json,
    Journal,
    Docker,
    Syslog,
    External,
    Otel,
}

impl Source {
    pub fn key(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Json => "json",
            Self::Journal => "journal",
            Self::Docker => "docker",
            Self::Syslog => "syslog",
            Self::External => "external",
            Self::Otel => "otel",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    #[default]
    Unknown,
}

impl Severity {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "trace" => Self::Trace,
            "debug" => Self::Debug,
            "info" | "notice" | "log" => Self::Info,
            "warn" | "warning" => Self::Warn,
            "error" | "err" => Self::Error,
            "fatal" | "critical" | "alert" | "emergency" | "panic" => Self::Fatal,
            _ => Self::Unknown,
        }
    }
    pub fn syslog(n: u8) -> Self {
        match n % 8 {
            0..=2 => Self::Fatal,
            3 => Self::Error,
            4 => Self::Warn,
            5..=6 => Self::Info,
            _ => Self::Debug,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
            Self::Unknown => "unknown",
        }
    }
}

/// A finite, source-asserted event taxonomy, never a diagnosis.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    ApplicationException,
    SlowStatement,
    LockWait,
    Deadlock,
    ConnectionFailure,
    Checkpoint,
    ReplicationInterruption,
    Maintenance,
    ResourceExhaustion,
    Restart,
    Deployment,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Parsing {
    Parsed,
    #[default]
    Partial,
    Malformed,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Attributes {
    pub family: Option<Family>,
    pub http_status: Option<u16>,
    pub stream: Option<Stream>,
    pub severity_number: Option<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Quality {
    pub parsing: Parsing,
    pub truncated: bool,
    pub message_omitted: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Report {
    pub malformed: u32,
    pub dropped: u32,
    pub truncated: u32,
    pub excluded: u32,
    pub gaps: u32,
}

impl Report {
    pub fn nonzero(&self) -> bool {
        self.malformed > 0 || self.dropped > 0 || self.truncated > 0 || self.excluded > 0 || self.gaps > 0
    }
    fn valid(&self) -> bool {
        [self.malformed, self.dropped, self.truncated, self.excluded, self.gaps].into_iter().all(|n| n <= 65536)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub event_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub attributes: Attributes,
    pub message: Option<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub quality: Quality,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub version: u8,
    pub id: String,
    pub source: String,
    pub format: Source,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    #[serde(default)]
    pub report: Report,
    pub records: Vec<Record>,
}

impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogRecord").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for Batch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogBatch").field("records", &self.records.len()).finish_non_exhaustive()
    }
}

pub fn hex_id(id: &str, len: usize) -> bool {
    id.len() == len && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && id.bytes().any(|b| b != b'0')
}

pub fn slug(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Batch {
    pub fn valid(&self, now: OffsetDateTime) -> bool {
        let max = now.saturating_add(Duration::minutes(1));
        let mut ids = std::collections::BTreeSet::new();
        self.version == 1
            && hex_id(&self.id, 64)
            && slug(&self.source)
            && self.observed_at <= max
            && self.records.len() <= MAX_EVENTS
            && (!self.records.is_empty() || self.report.nonzero())
            && self.report.valid()
            && self.records.iter().all(|r| {
                hex_id(&r.id, 64)
                    && ids.insert(&r.id)
                    && r.observed_at <= max
                    && r.event_at.is_none_or(|at| at <= max)
                    && r.message.as_ref().is_none_or(|s| s.len() <= MAX_MESSAGE)
                    && r.trace_id.as_ref().is_none_or(|v| hex_id(v, 32))
                    && r.span_id.as_ref().is_none_or(|v| r.trace_id.is_some() && hex_id(v, 16))
                    && r.correlation_id.as_ref().is_none_or(|v| hex_id(v, 32))
                    && r.attributes.http_status.is_none_or(|s| (100..=599).contains(&s))
                    && r.attributes.severity_number.is_none_or(|n| (1..=24).contains(&n) && self.format == Source::Otel)
            })
    }
}

/// Defense in depth, not DLP. Withhold the whole message on a match; retaining
/// text around a multiline or quoted secret is unsafe. Rules are literal,
/// bounded and case-insensitive. Never apply this to raw PostgreSQL logs.
pub fn sanitize(raw: &str, reviewed: bool, exclusions: &[String]) -> Option<String> {
    if !reviewed || raw.is_empty() || raw.len() > MAX_MESSAGE || raw.chars().any(char::is_control) {
        return None;
    }
    let lower = raw.to_lowercase();
    const BLOCK: &[&str] = &[
        "authorization",
        "bearer",
        "password",
        "passwd",
        "secret",
        "token",
        "cookie",
        "credential",
        "api_key",
        "apikey",
        "api-key",
        "private key",
        "://",
        "@",
        "parameter",
        "params",
        "bind ",
        "select ",
        "insert ",
        "update ",
        "delete ",
        "statement:",
        " values ",
        "request body",
        "request_body",
        "payload",
        "ssn",
        "email",
        "phone",
        "address",
        "card",
        "access_key",
        "x-amz",
        "ghp_",
        "sk-",
        "eyj",
        "session",
        "basic ",
    ];
    // Suppress digit-heavy fragments (phones, payment IDs, IP addresses).
    if raw.contains("::") || raw.contains('{') || raw.contains('}') || raw.contains('=') {
        return None;
    }
    for token in raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
        let mut octets = token.split('.').peekable();
        if (0..4).all(|_| octets.next().is_some_and(|s| !s.is_empty() && s.len() <= 3 && s.parse::<u8>().is_ok()))
            && octets.peek().is_none()
        {
            return None;
        }
        if token.len() >= 24 && token.bytes().any(|b| b.is_ascii_digit()) && token.bytes().any(|b| b.is_ascii_alphabetic()) {
            return None;
        }
    }
    let mut digits = 0u8;
    for b in raw.bytes() {
        if b.is_ascii_digit() {
            digits = digits.saturating_add(1);
            if digits >= 7 {
                return None;
            }
        } else if !matches!(b, b' ' | b'-' | b'+' | b'(' | b')' | b'.') {
            digits = 0;
        }
    }
    if BLOCK.iter().any(|p| lower.contains(p)) || exclusions.iter().any(|p| !p.is_empty() && lower.contains(&p.to_lowercase())) {
        return None;
    }
    Some(raw.trim().to_owned()).filter(|s| !s.is_empty())
}

pub fn normalized(text: &str) -> String {
    let mut out = String::new();
    let mut number = false;
    for c in text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase().chars() {
        if c.is_ascii_digit() {
            if !number {
                out.push('#');
            }
            number = true;
        } else {
            number = false;
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_default_and_reviewed_canaries() {
        assert_eq!(sanitize("Worker stopped", false, &[]), None);
        assert_eq!(sanitize("Worker stopped", true, &[]).as_deref(), Some("Worker stopped"));
        for secret in [
            "aUtHoRiZaTiOn: abc",
            "postgres://x:y@host",
            "access_token test",
            "x@example.com",
            "call +1 (888) 555-0199",
            "query parameters: id=5",
            "request body foo",
            "client secret=value",
            "client 127.0.0.1",
            "peer fd00::1",
            "connection DSN user=test",
            "contract Canary",
            "password:\nprivate",
        ] {
            assert_eq!(sanitize(secret, true, &["CANARY".into()]), None);
        }
        assert_eq!(normalized("Failed 125 after  73 ms"), "failed # after # ms");
    }

    #[test]
    fn unknown_fields_rejected() {
        assert!(serde_json::from_str::<Attributes>(r#"{"secret":"canary"}"#).is_err());
        assert!(serde_json::from_str::<Attributes>(r#"{"family":"invented"}"#).is_err());
    }
}
