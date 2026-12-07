//! Customer-side adapter for native PostgreSQL JSON log records. No SQL text
//! from a log is used to construct a database query.
use crate::{cloud, config::Config};
use querywake_plans::parse::{Limits, structural_document};
use querywake_postgres::{PgClient, sources::EpochRead};
use querywake_protocol::plan_capture::{MAX_PLAN_BYTES, MEDIA_TYPE, PlanCapture};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::Error,
    path::Path,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) fn pg_time(input: &str) -> Option<OffsetDateTime> {
    let (date, clock) = input.strip_suffix(" UTC")?.split_once(' ')?;
    OffsetDateTime::parse(&format!("{date}T{clock}Z"), &Rfc3339).ok()
}

/// Drain oversized lines in bounded pieces, including a final line without a newline.
async fn read_record(reader: &mut (impl AsyncBufRead + Unpin), line: &mut Vec<u8>, limit: usize) -> std::io::Result<Option<bool>> {
    line.clear();
    let mut fits = true;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok((!line.is_empty() || !fits).then_some(fits));
        }
        let newline = chunk.iter().position(|&b| b == b'\n');
        let len = newline.unwrap_or(chunk.len());
        if line.len().saturating_add(len) > limit {
            fits = false
        }
        if fits {
            line.extend_from_slice(&chunk[..len]);
        }
        reader.consume(len.saturating_add(usize::from(newline.is_some())));
        if newline.is_some() {
            return Ok(Some(fits));
        }
    }
}

fn project(record: &[u8], epoch: &EpochRead, target: &str, keep_names: bool, limit: usize, sample: u16) -> Option<PlanCapture> {
    let log: Value = serde_json::from_slice(record).ok()?;
    // Restrict by database, backend and native origin. A user-generated LOG
    // message can use the same text prefix but has a different source location.
    if log["file_name"] != "auto_explain.c"
        || log["func_name"] != "explain_ExecutorEnd"
        || log["error_severity"] != "LOG"
        || log["backend_type"] != "client backend"
        || log["dbname"].as_str()? != epoch.database_name
    {
        return None;
    }
    let captured_at = pg_time(log["timestamp"].as_str()?)?;
    let session_start = pg_time(log["session_start"].as_str()?)?;
    if captured_at < epoch.postmaster_start
        || session_start.unix_timestamp() < epoch.postmaster_start.unix_timestamp()
        || session_start > captured_at
    {
        return None;
    }
    let session = log["session_id"].as_str()?;
    if session.is_empty() || session.len() > 32 || !session.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.') {
        return None;
    }
    let sequence = log["line_num"].as_u64().filter(|n| *n > 0)?;
    let system = epoch.system_identifier?.to_string();
    let fields =
        serde_json::json!([system, epoch.database_oid, epoch.postmaster_start.unix_timestamp_nanos().to_string(), session, sequence]);
    let digest = Sha256::digest(fields.to_string().as_bytes());
    if u32::from(u16::from_be_bytes([digest[0], digest[1]])) * 1000 >= u32::from(sample) * 65536 {
        return None;
    }
    let (elapsed, raw) = log["message"]
        .as_str()?
        .strip_prefix("duration: ")?
        .split_once(" ms  plan:\n")
        .or_else(|| log["message"].as_str()?.strip_prefix("duration: ")?.split_once(" ms plan:\n"))?;
    let duration: f64 = elapsed.parse().ok()?;
    if !duration.is_finite() || duration < 0.0 {
        return None;
    }
    let plan = structural_document(raw, Limits { max_input_bytes: limit, max_depth: 48, max_nodes: 1024 }, keep_names).ok()?;
    let capture = PlanCapture {
        version: 1,
        capture_id: hex::encode(digest),
        target: target.to_owned(),
        system_identifier: system,
        server_version_num: epoch.server_version_num,
        database_oid: epoch.database_oid,
        source_epoch: epoch.postmaster_start,
        captured_at,
        observed_at: OffsetDateTime::now_utc(),
        context_query_id: log["query_id"]
            .as_i64()
            .or_else(|| log["query_id"].as_u64().map(|n| i64::from_ne_bytes(n.to_ne_bytes())))
            .filter(|n| *n != 0),
        log_duration_ms: duration,
        names_included: keep_names,
        plan,
    };
    Some(capture)
}

pub(crate) async fn epoch(client: &PgClient) -> Result<EpochRead> {
    let mut conn = client.acquire().await?;
    let caps = querywake_postgres::discover(&mut conn).await?;
    let epoch = querywake_postgres::sources::read_epoch(&mut conn, &caps).await?;
    if epoch.system_identifier.is_none() || !querywake_protocol::postgres_version::jsonlog_verified(epoch.server_version_num) {
        return Err(format!(
            "capture needs a JSON log source on a certified PostgreSQL major (PG{}–{}) and readable cluster identity",
            querywake_protocol::postgres_version::OLDEST_JSONLOG_MAJOR,
            querywake_protocol::postgres_version::NEWEST_CERTIFIED_MAJOR
        )
        .into());
    }
    Ok(epoch)
}

async fn send(client: &reqwest::Client, cfg: &cloud::CloudConfig, bytes: &[u8]) -> Result<()> {
    for attempt in 0..3 {
        let token = cfg.token().ok_or("missing collector credential")?;
        let response = client.post(&cfg.endpoint).bearer_auth(token).header("content-type", MEDIA_TYPE).body(bytes.to_vec()).send().await;
        let wait = match response {
            Ok(r) if matches!(r.status().as_u16(), 200 | 202) => return Ok(()),
            Ok(r) if matches!(r.status().as_u16(), 429 | 503) => {
                r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok()).unwrap_or(5).clamp(1, 60)
            }
            Ok(r) => {
                return Err(
                    format!("capture rejected (HTTP {}); replay the source after resolving the rejection", r.status().as_u16()).into()
                );
            }
            Err(_) => 5,
        };
        if attempt < 2 {
            tokio::time::sleep(Duration::from_secs(wait)).await
        }
    }
    Err("capture acknowledgement unavailable; replay the source".into())
}

/// Read one newline-delimited stream. The source shipper owns rotation and
/// durable replay. Inspect mode executes the same local projection with no upload.
pub async fn run(path: &Path, limit: usize, sample: u16, per_minute: u8, inspect: bool) -> Result<()> {
    if !(4096..=MAX_PLAN_BYTES).contains(&limit) || !(1..=1000).contains(&sample) || !(1..=6).contains(&per_minute) {
        return Err("invalid capture budget".into());
    }
    let cfg = Config::load(path)?;
    let sink = if inspect {
        None
    } else {
        let cc = cfg.cloud.as_ref().ok_or("capture requires a configured cloud output")?;
        Some((cc, cloud::http_client(cc)?))
    };
    let db = PgClient::new(&cfg.connection()?)?;
    let mut context = epoch(&db).await?;
    let mut refreshed = Instant::now();
    let mut recent = std::collections::VecDeque::<Instant>::new();
    let mut input = BufReader::new(tokio::io::stdin());
    let mut line = Vec::new();
    let mut counts = [0_u64; 5];
    while let Some(fits) = read_record(&mut input, &mut line, limit.saturating_mul(2).saturating_add(8192)).await? {
        counts[0] = counts[0].saturating_add(1);
        if !fits {
            counts[1] = counts[1].saturating_add(1);
            continue;
        }
        if refreshed.elapsed() >= Duration::from_secs(60) {
            context = epoch(&db).await?;
            refreshed = Instant::now();
        }
        while recent.front().is_some_and(|i| i.elapsed() >= Duration::from_secs(60)) {
            recent.pop_front();
        }
        if recent.len() >= usize::from(per_minute) {
            counts[2] = counts[2].saturating_add(1);
            continue;
        }
        let Some(c) = project(&line, &context, &cfg.target.name, cfg.privacy.include_object_names, limit, sample) else { continue };
        let bytes = serde_json::to_vec(&c).map_err(|_| Error::other("cannot encode capture"))?;
        if let Some((cc, http)) = &sink {
            send(http, cc, &bytes).await?
        }
        recent.push_back(Instant::now());
        counts[3] = counts[3].saturating_add(1);
        counts[4] = counts[4].saturating_add(bytes.len() as u64);
    }
    println!(
        "{}",
        serde_json::json!({"records":counts[0],"oversize":counts[1],"rate_limited_records":counts[2],
        "selected":counts[3],"wire_bytes":counts[4],"uploaded":if inspect {0}else{counts[3]}})
    );
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn discards_long_records_and_recovers_at_newline() {
        let mut data = BufReader::with_capacity(2, b"0123456789\nok\nend".as_slice());
        let mut out = Vec::new();
        assert_eq!(read_record(&mut data, &mut out, 3).await.unwrap(), Some(false));
        assert!(out.len() <= 3);
        assert_eq!(read_record(&mut data, &mut out, 3).await.unwrap(), Some(true));
        assert_eq!(&out, b"ok");
        assert_eq!(read_record(&mut data, &mut out, 3).await.unwrap(), Some(true));
        assert_eq!(&out, b"end");
        assert_eq!(read_record(&mut data, &mut out, 3).await.unwrap(), None);
    }
}
