//! Project only native verbose jsonlog origins. Diagnostic text is never returned.
use crate::plan_capture::pg_time;
use querywake_postgres::sources::EpochRead;
use querywake_protocol::observability::{LogSignal, NativeEvent};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

#[derive(Deserialize)]
struct Record {
    timestamp: String,
    session_start: String,
    session_id: String,
    pid: u32,
    line_num: u64,
    dbname: Option<String>,
    application_name: Option<String>,
    backend_type: Option<String>,
    file_name: Option<String>,
    func_name: Option<String>,
    state_code: Option<String>,
    error_severity: String,
    message: String,
    detail: Option<String>,
    query_id: Option<serde_json::Number>,
}

// Native English DETAIL lists edges first, followed optionally by statement text.
// Only the count of a closed ring containing the reporting process leaves the collector.
fn cycle_size(detail: &str, victim: u32) -> Option<u8> {
    let mut edges = BTreeMap::new();
    for line in detail.lines() {
        let (Some(dependency), Some((_, blocker))) = (line.strip_prefix("Process "), line.rsplit_once("; blocked by process ")) else {
            break;
        };
        let (waiter, lock) = dependency.split_once(" waits for ")?;
        if !lock.contains(" on ") || edges.len() == 16 {
            return None;
        }
        let waiter: u32 = waiter.parse().ok()?;
        let blocker: u32 = blocker.strip_suffix('.')?.parse().ok()?;
        if waiter == 0 || blocker == 0 || edges.insert(waiter, blocker).is_some() {
            return None;
        }
    }
    let mut visited = BTreeSet::new();
    let mut current = victim;
    while visited.insert(current) {
        current = *edges.get(&current)?;
    }
    (current == victim && visited.len() >= 2 && visited.len() == edges.len()).then_some(visited.len() as u8)
}

fn duration_us(message: &str) -> Option<u64> {
    let (number, suffix) = message.strip_prefix("duration: ")?.split_once(" ms")?;
    if !(suffix.is_empty() || suffix.starts_with("  statement: ")) {
        return None;
    }
    let (ms, fraction) = number.split_once('.')?;
    if !ms.bytes().all(|b| b.is_ascii_digit()) || fraction.len() != 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    ms.parse::<u64>().ok()?.checked_mul(1000)?.checked_add(fraction.parse().ok()?)
}

impl Record {
    fn signal(&self) -> Option<LogSignal> {
        match (self.file_name.as_deref()?, self.func_name.as_deref()?, self.state_code.as_deref(), self.error_severity.as_str()) {
            ("deadlock.c", "DeadLockReport", Some("40P01"), "ERROR") => {
                Some(LogSignal::Deadlock { cycle_participants: self.detail.as_deref().and_then(|detail| cycle_size(detail, self.pid)) })
            }
            ("postgres.c", "ProcessInterrupts", Some("55P03"), "ERROR") if self.message == "canceling statement due to lock timeout" => {
                Some(LogSignal::LockTimeout {})
            }
            ("postinit.c", "InitPostgres" | "CheckMyDatabase", Some("53300"), "FATAL") => Some(LogSignal::TooManyConnections {}),
            ("postgres.c", "exec_simple_query", Some("00000") | None, "LOG") => {
                Some(LogSignal::SlowStatement { duration_us: duration_us(&self.message)? })
            }
            ("fd.c", "ReportTemporaryFileUsage", Some("00000") | None, "LOG") => {
                let (_, size) = self.message.strip_prefix("temporary file: path \"")?.rsplit_once("\", size ")?;
                Some(LogSignal::TemporaryFile { bytes: size.parse().ok()? })
            }
            _ => None,
        }
    }
}

pub(super) fn project(raw: &[u8], epoch: &EpochRead, target: &str, observed_at: OffsetDateTime) -> Result<Option<NativeEvent>, ()> {
    let r: Record = serde_json::from_slice(raw).map_err(|_| ())?;
    if r.application_name.as_deref() == Some("querywake-collector")
        || r.dbname.as_deref() != Some(&epoch.database_name)
        || r.backend_type.as_deref() != Some("client backend")
    {
        return Ok(None);
    }
    let Some(payload) = r.signal() else { return Ok(None) };
    let occurred_at = pg_time(&r.timestamp).ok_or(())?;
    let session_start = pg_time(&r.session_start).ok_or(())?;
    if r.pid == 0
        || r.line_num == 0
        || occurred_at < epoch.postmaster_start
        || occurred_at > epoch.sampled_at
        || session_start.unix_timestamp() < epoch.postmaster_start.unix_timestamp()
        || session_start > occurred_at
        || r.session_id != format!("{:x}.{:x}", session_start.unix_timestamp(), r.pid)
    {
        return Err(());
    }
    let system_identifier = epoch.system_identifier.ok_or(())?.to_string();
    let identity = serde_json::json!([
        system_identifier,
        epoch.database_oid,
        epoch.postmaster_start.unix_timestamp_nanos().to_string(),
        r.session_id,
        r.line_num
    ]);
    let event = NativeEvent {
        version: 1,
        target: target.to_owned(),
        system_identifier,
        database_oid: epoch.database_oid,
        server_version_num: epoch.server_version_num,
        source_epoch: epoch.postmaster_start,
        occurred_at,
        observed_at,
        event_id: hex::encode(Sha256::digest(identity.to_string())),
        context_query_id: r
            .query_id
            .and_then(|n| n.as_i64().or_else(|| n.as_u64().map(|v| i64::from_ne_bytes(v.to_ne_bytes()))))
            .filter(|&n| n != 0),
        payload,
    };
    if !event.valid_at(observed_at) {
        return Err(());
    }
    Ok(Some(event))
}
