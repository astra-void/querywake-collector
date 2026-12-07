//! Optional OF4 adapter for explicitly selected, line-delimited, regular files.
use super::{Cursor, FILE_LIMIT, Result, Store};
use crate::{cloud, config::Config};
use querywake_protocol::logs::{self, Attributes, Batch, Parsing, Quality, Record, Report, Severity, Source, Stream};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const READ_LIMIT: u64 = 128 * 1024;
const LINE_LIMIT: usize = 16 * 1024;
const STATE_LIMIT: u64 = 144 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    source: String,
    format: Source,
    #[serde(default)]
    reviewed_text: bool,
    #[serde(default)]
    retain_ids: bool,
    #[serde(default)]
    exclude_contains: Vec<String>,
    #[serde(default)]
    exclude_severities: Vec<Severity>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileState {
    cursor: Cursor,
    generation: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    binding: String,
    files: BTreeMap<String, FileState>,
    turn: usize,
    pending: Option<Batch>,
    unreported: Report,
}

fn hash(s: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(s))
}

fn open(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|e| format!("unable to open selected log input ({:?})", e.kind()))?;
    if !file.metadata()?.is_file() {
        return Err("log input must be a selected regular file".into());
    }
    Ok(file)
}

fn load(store: &Store, binding: String) -> Result<State> {
    let f = match File::open(store.dir.join("state.json")) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(State { binding, files: BTreeMap::new(), turn: 0, pending: None, unreported: Report::default() });
        }
        Err(e) => return Err(e.into()),
    };
    if f.metadata()?.len() > STATE_LIMIT {
        return Err("invalid log forwarder state".into());
    }
    let state: State = serde_json::from_reader(f.take(STATE_LIMIT)).map_err(|_| "invalid log forwarder state")?;
    if state.binding != binding || state.files.len() > FILE_LIMIT {
        return Err("log state belongs to another source or rule set; use a new source key".into());
    }
    Ok(state)
}

fn save(store: &Store, state: &State) -> Result<()> {
    let bytes = serde_json::to_vec(state)?;
    if bytes.len() as u64 > STATE_LIMIT {
        return Err("log forwarder state limit reached".into());
    }
    let next = store.dir.join("state.next");
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&next)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    fs::rename(next, store.dir.join("state.json"))?;
    File::open(&store.dir)?.sync_all()?;
    Ok(())
}

struct Parsed<'a> {
    at: Option<OffsetDateTime>,
    observed: Option<OffsetDateTime>,
    severity: Severity,
    attributes: Attributes,
    message: Option<&'a str>,
    trace: Option<&'a str>,
    span: Option<&'a str>,
    correlation: Option<&'a str>,
    partial: bool,
}

fn timestamp(v: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(v, &Rfc3339).ok()
}
fn unix_time(n: &Value, multiplier: i128) -> Option<OffsetDateTime> {
    let raw = n.as_str().and_then(|s| s.parse::<i128>().ok()).or_else(|| n.as_u64().map(i128::from))?;
    OffsetDateTime::from_unix_timestamp_nanos(raw.checked_mul(multiplier)?).ok()
}

fn structured(v: &Value, format: Source) -> Option<Parsed<'_>> {
    if !v.is_object() {
        return None;
    }
    let text = |k: &str| v[k].as_str();
    let mut p = Parsed {
        at: None,
        observed: None,
        severity: Severity::Unknown,
        attributes: Attributes::default(),
        message: None,
        trace: None,
        span: None,
        correlation: None,
        partial: false,
    };
    match format {
        Source::Json => {
            p.at = text("timestamp").and_then(timestamp);
            p.severity = text("severity").or_else(|| text("level")).map(Severity::parse).unwrap_or_default();
            p.message = text("message");
            p.attributes.family = serde_json::from_value(v["family"].clone()).ok();
            p.attributes.http_status = v["http_status"].as_u64().and_then(|n| u16::try_from(n).ok()).filter(|n| (100..=599).contains(n));
            p.trace = text("trace_id");
            p.span = text("span_id");
            p.correlation = text("correlation_id");
        }
        Source::Journal => {
            p.at = unix_time(&v["__REALTIME_TIMESTAMP"], 1000);
            p.severity = text("PRIORITY").and_then(|s| s.parse::<u8>().ok()).filter(|n| *n < 8).map(Severity::syslog).unwrap_or_default();
            p.message = text("MESSAGE");
        }
        Source::Docker => {
            p.at = text("time").and_then(timestamp);
            p.message = text("log").map(|s| s.trim_end_matches(['\r', '\n']));
            p.attributes.stream = match text("stream") {
                Some("stdout") => Some(Stream::Stdout),
                Some("stderr") => Some(Stream::Stderr),
                _ => None,
            };
        }
        Source::Otel => {
            p.at = unix_time(&v["timeUnixNano"], 1);
            p.observed = unix_time(&v["observedTimeUnixNano"], 1);
            p.attributes.severity_number = v["severityNumber"].as_u64().and_then(|n| u8::try_from(n).ok()).filter(|n| (1..=24).contains(n));
            p.severity = match p.attributes.severity_number {
                Some(1..=4) => Severity::Trace,
                Some(5..=8) => Severity::Debug,
                Some(9..=12) => Severity::Info,
                Some(13..=16) => Severity::Warn,
                Some(17..=20) => Severity::Error,
                Some(21..=24) => Severity::Fatal,
                _ => text("severityText").map(Severity::parse).unwrap_or_default(),
            };
            p.message = v["body"]["stringValue"].as_str();
            p.trace = text("traceId");
            p.span = text("spanId");
        }
        _ => return None,
    }
    p.partial = p.at.is_none() || p.severity == Severity::Unknown || p.message.is_none();
    Some(p)
}

/// Single-line RFC5424 subset; structured data is never retained, including in reviewed mode.
fn syslog(line: &str) -> Option<Parsed<'_>> {
    let (priority, rest) = line.strip_prefix('<')?.split_once('>')?;
    let n: u8 = priority.parse().ok()?;
    let mut fields = rest.splitn(7, ' ');
    if n > 191 || fields.next()? != "1" {
        return None;
    }
    let at = timestamp(fields.next()?);
    for _ in 0..4 {
        if fields.next()?.is_empty() {
            return None;
        }
    }
    let data = fields.next()?;
    if data != "-" && !data.starts_with("- ") && !data.starts_with('[') {
        return None;
    }
    let message = data.strip_prefix("- ");
    Some(Parsed {
        at,
        observed: None,
        severity: Severity::syslog(n),
        attributes: Attributes::default(),
        message,
        trace: None,
        span: None,
        correlation: None,
        partial: at.is_none() || data.starts_with('['),
    })
}

fn record(id: String, bytes: &[u8], rules: &Rules, now: OffsetDateTime, report: &mut Report) -> Option<Record> {
    let parsed_json;
    let parsed = match std::str::from_utf8(bytes) {
        Ok(raw) => {
            let line = raw.trim_end_matches(['\r', '\n']);
            match rules.format {
                Source::File => {
                    let (label, message) = line.split_once(' ').unwrap_or(("", line));
                    let severity = Severity::parse(label);
                    Some(Parsed {
                        at: None,
                        observed: None,
                        severity,
                        attributes: Attributes::default(),
                        message: Some(if severity == Severity::Unknown { line } else { message }),
                        trace: None,
                        span: None,
                        correlation: None,
                        partial: true,
                    })
                }
                Source::Syslog => syslog(line),
                _ => {
                    parsed_json = serde_json::from_str::<Value>(line).ok();
                    parsed_json.as_ref().and_then(|v| structured(v, rules.format))
                }
            }
        }
        Err(_) => None,
    };
    let Some(p) = parsed else {
        report.malformed = report.malformed.saturating_add(1);
        report.dropped = report.dropped.saturating_add(1);
        return None;
    };
    if rules.exclude_severities.contains(&p.severity)
        || p.message.is_some_and(|m| rules.exclude_contains.iter().any(|x| m.to_lowercase().contains(x)))
    {
        report.excluded = report.excluded.saturating_add(1);
        return None;
    }
    let truncated = p.message.is_some_and(|s| s.len() > logs::MAX_MESSAGE);
    if truncated {
        report.truncated = report.truncated.saturating_add(1);
    }
    let trace_id = p.trace.filter(|id| rules.retain_ids && logs::hex_id(id, 32)).map(str::to_owned);
    let span_id = p.span.filter(|id| trace_id.is_some() && logs::hex_id(id, 16)).map(str::to_owned);
    let correlation_id = p.correlation.filter(|id| rules.retain_ids && logs::hex_id(id, 32)).map(str::to_owned);
    let message = p.message.and_then(|s| logs::sanitize(s, rules.reviewed_text, &[]));
    let observed_at = p.observed.filter(|at| *at <= now).unwrap_or(now);
    let event_at = p.at.filter(|at| *at <= now);
    Some(Record {
        id,
        event_at,
        observed_at,
        severity: p.severity,
        attributes: p.attributes,
        quality: Quality {
            parsing: if p.partial || event_at.is_none() { Parsing::Partial } else { Parsing::Parsed },
            truncated,
            message_omitted: message.is_none(),
        },
        message,
        trace_id,
        span_id,
        correlation_id,
    })
}

fn consume(bytes: &[u8], file: &mut FileState, rules: &Rules, now: OffsetDateTime, report: &mut Report) -> Vec<Record> {
    let mut records = Vec::new();
    let mut used = 0usize;
    for (n, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        if n == 512 || records.len() == 48 {
            break;
        }
        let complete = line.ends_with(b"\n");
        if file.cursor.skipping_oversize || line.len() > LINE_LIMIT {
            if !file.cursor.skipping_oversize {
                report.truncated = report.truncated.saturating_add(1);
                report.dropped = report.dropped.saturating_add(1);
            }
            file.cursor.skipping_oversize = !complete;
        } else if !complete {
            break;
        } else {
            let id = hash(format!("{}:{}", file.generation, file.cursor.position.saturating_add(used as u64)));
            if let Some(r) = record(id, line, rules, now, report) {
                records.push(r);
            }
        }
        used = used.saturating_add(line.len());
    }
    file.cursor.advance(&bytes[..used]);
    records
}

async fn flush(store: &Store, state: &mut State, cfg: &cloud::CloudConfig, http: &reqwest::Client) -> Result<()> {
    let Some(batch) = &state.pending else { return Ok(()) };
    let token = cfg.token().ok_or("missing collector credential")?;
    let mut response = http
        .post(&cfg.endpoint)
        .bearer_auth(token)
        .header("content-type", logs::MEDIA_TYPE)
        .body(serde_json::to_vec(batch)?)
        .send()
        .await
        .map_err(|_| "log acknowledgement unavailable; pending batch kept")?;
    let status = response.status().as_u16();
    if !matches!(status, 200 | 202 | 422) {
        return Err(format!("log endpoint HTTP {status}; pending batch kept").into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "unreadable log acknowledgement")? {
        if body.len().saturating_add(chunk.len()) > 1024 {
            return Err("invalid log acknowledgement".into());
        }
        body.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&body).map_err(|_| "invalid log acknowledgement")?;
    let confirmed =
        value["version"] == 1 && ((status == 200 && value["status"] == "duplicate") || (status == 202 && value["status"] == "accepted"));
    let expired = status == 422 && value["error"]["code"] == "log_batch_expired";
    if !confirmed && !expired {
        return Err("invalid log acknowledgement".into());
    }
    if expired {
        state.unreported.dropped = batch.report.dropped.saturating_add(batch.records.len() as u32).min(65536);
        state.unreported.gaps = batch.report.gaps.saturating_add(1).min(65536);
        state.unreported.truncated = batch.report.truncated;
        state.unreported.malformed = batch.report.malformed;
        eprintln!("Log batch expired during delivery; dropped records will be included in the next report.");
    }
    state.pending = None;
    save(store, state)
}

#[allow(clippy::arithmetic_side_effects, reason = "the file count is nonzero before computing round-robin remainders")]
fn collect_pass(state: &mut State, paths: &[PathBuf], rules: &Rules, now: OffsetDateTime) -> Result<()> {
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    for path in paths {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("unable to stat selected log input ({:?})", e.kind()).into()),
            Ok(_) => {}
        }
        let file = open(path)?;
        let meta = file.metadata()?;
        let id = format!("{}-{}", meta.dev(), meta.ino());
        if !seen.insert(id.clone()) {
            return Err("duplicate selected log segment".into());
        }
        files.push((id, file, meta.len()));
    }
    if files.is_empty() {
        return Err("none of the selected log paths is available; checkpoints kept".into());
    }
    let mut report = std::mem::take(&mut state.unreported);
    let missing = state.files.keys().filter(|id| !seen.contains(*id)).count();
    report.gaps = report.gaps.saturating_add(missing as u32).min(65536);
    state.files.retain(|id, _| seen.contains(id));
    let mut records = Vec::new();
    let mut selected = state.turn;
    let count = files.len();
    let start = state.turn % count;
    files.rotate_left(start);
    for (offset, (id, mut file, len)) in files.into_iter().enumerate() {
        let index = start.saturating_add(offset) % count;
        let f = state.files.entry(id.clone()).or_default();
        if f.generation.is_empty() || !f.cursor.resume(&mut file, len)? {
            if !f.generation.is_empty() {
                report.gaps = report.gaps.saturating_add(1).min(65536);
            }
            f.generation = hash(format!("{}:{id}:{}", state.binding, now.unix_timestamp_nanos()));
            f.cursor = Cursor::default();
        }
        let pos = f.cursor.position;
        file.seek(SeekFrom::Start(pos))?;
        let mut bytes = Vec::new();
        file.take(len.saturating_sub(pos).min(READ_LIMIT)).read_to_end(&mut bytes)?;
        records = consume(&bytes, f, rules, now, &mut report);
        selected = index;
        if f.cursor.position != pos {
            break;
        }
    }
    state.turn = selected.saturating_add(1) % count;
    if !records.is_empty() || report.nonzero() {
        state.pending = Some(Batch {
            version: 1,
            id: hash(format!("{}:{}", state.binding, now.unix_timestamp_nanos())),
            source: rules.source.clone(),
            format: rules.format,
            observed_at: now,
            report,
            records,
        });
    }
    Ok(())
}

pub async fn run(config: &Path, rules_path: &Path, paths: &[PathBuf], inspect: bool, watch: bool) -> Result<()> {
    if paths.is_empty() || paths.len() > FILE_LIMIT {
        return Err("select one to eight log input files".into());
    }
    let cfg = Config::load(config)?;
    let mut data = String::new();
    open(rules_path)?.take(8193).read_to_string(&mut data).map_err(|_| "invalid log source configuration")?;
    if data.len() > 8192 {
        return Err("log source configuration too large".into());
    }
    let mut rules: Rules = toml::from_str(&data).map_err(|_| "invalid log source configuration")?;
    if !logs::slug(&rules.source)
        || rules.format == Source::External
        || rules.exclude_severities.len() > 7
        || rules.exclude_contains.len() > 16
        || rules.exclude_contains.iter().any(|x| x.is_empty() || x.len() > 64)
    {
        return Err("invalid log source configuration".into());
    }
    for x in &mut rules.exclude_contains {
        *x = x.to_lowercase();
    }
    let cc = cfg.cloud.as_ref();
    let binding = hash(format!("{}:{}:{}", cfg.collector_id, cc.map(|c| c.endpoint.as_str()).unwrap_or(""), data));
    if inspect {
        let mut state = State { binding, files: BTreeMap::new(), turn: 0, pending: None, unreported: Report::default() };
        collect_pass(&mut state, paths, &rules, OffsetDateTime::now_utc())?;
        if let Some(b) = state.pending {
            println!("{}", serde_json::json!({"selected":b.records.len(),"report":b.report,"wire_bytes":serde_json::to_vec(&b)?.len()}));
        } else {
            println!("{}", serde_json::json!({"selected":0}));
        }
        return Ok(());
    }
    let cc = cc.ok_or("log upload requires configured cloud output")?;
    let store = Store::open(cc.spool_dir.join(format!("log-forward-v1-{}", rules.source)))?;
    let mut state = load(&store, binding)?;
    let http = cloud::http_client(cc)?;
    let mut retry = 15u64;
    loop {
        let pass = async {
            flush(&store, &mut state, cc, &http).await?;
            collect_pass(&mut state, paths, &rules, OffsetDateTime::now_utc())?;
            save(&store, &state)?;
            flush(&store, &mut state, cc, &http).await
        }
        .await;
        if !watch {
            return pass;
        }
        let wait = if let Err(e) = pass {
            tracing::warn!(error=%e, "log forwarding paused");
            let delay = retry;
            retry = retry.saturating_mul(2).min(120);
            // Reload committed state after any failed save.
            state = load(&store, state.binding.clone())?;
            delay
        } else {
            retry = 15;
            60
        };
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn rules(format: Source) -> Rules {
        Rules {
            source: "demo".into(),
            format,
            reviewed_text: true,
            retain_ids: false,
            exclude_contains: vec!["private".into()],
            exclude_severities: vec![],
        }
    }

    #[test]
    fn framed_adapters_never_attach_unknown_fields_or_escalate_stderr() {
        let at = OffsetDateTime::now_utc();
        for (format, input, expected) in [
            (Source::Json, br#"{"level":"ERROR","message":"Worker failed","detail":"PRIVATE"}"#.as_slice(), Severity::Error),
            (Source::Journal, br#"{"PRIORITY":"4","MESSAGE":"File missing","_CMDLINE":"PRIVATE"}"#.as_slice(), Severity::Warn),
            (Source::Docker, br#"{"stream":"stderr","log":"Listening\n","labels":{"user":"PRIVATE"}}"#.as_slice(), Severity::Unknown),
            (Source::Syslog, b"<11>1 2025-01-01T00:00:00Z PRIVATE app 413 MSG - Operation failed".as_slice(), Severity::Error),
            (
                Source::Otel,
                br#"{"severityNumber":21,"body":{"stringValue":"Worker stopped"},"attributes":{"private":"PRIVATE"}}"#.as_slice(),
                Severity::Fatal,
            ),
        ] {
            let mut report = Report::default();
            let r = record("a".repeat(64), input, &rules(format), at, &mut report).unwrap();
            assert_eq!(r.severity, expected);
            assert!(!serde_json::to_string(&r).unwrap().contains("PRIVATE"));
        }
        let mut report = Report::default();
        assert!(record("a".repeat(64), b"{", &rules(Source::Json), at, &mut report).is_none());
        assert_eq!(report.malformed, 1);
        assert!(record("a".repeat(64), br#"{"message":"Please hide PRIVATE"}"#, &rules(Source::Json), at, &mut report).is_none());
        assert_eq!(report.excluded, 1);
    }

    #[test]
    fn partial_rotation_truncation_and_pending_batch_round_trip() {
        let now = OffsetDateTime::now_utc();
        let dir = std::env::temp_dir().join(format!("qw-of4-test-{}", now.unix_timestamp_nanos()));
        fs::create_dir(&dir).unwrap();
        let store = Store::open(dir.join("state")).unwrap();
        let a = dir.join("app");
        let b = dir.join("app.1");
        fs::write(&a, b"ERROR Startup complete\nINFO half").unwrap();
        let mut state = load(&store, "fixture".into()).unwrap();
        collect_pass(&mut state, std::slice::from_ref(&a), &rules(Source::File), now).unwrap();
        let first = state.pending.as_ref().unwrap().records[0].id.clone();
        assert_eq!(state.files.values().next().unwrap().cursor.position, 23);
        save(&store, &state).unwrap();
        state = load(&store, "fixture".into()).unwrap();
        assert_eq!(state.pending.as_ref().unwrap().records[0].id, first);
        state.pending = None;
        OpenOptions::new().append(true).open(&a).unwrap().write_all(b" ready\n").unwrap();
        fs::rename(&a, &b).unwrap();
        fs::write(&a, b"INFO rotated\n").unwrap();
        collect_pass(&mut state, &[b.clone(), a.clone()], &rules(Source::File), now + time::Duration::seconds(1)).unwrap();
        let rotated = state.pending.take().unwrap();
        assert_eq!(rotated.records[0].message.as_deref(), Some("half ready"));
        assert_ne!(rotated.records[0].id, first);
        collect_pass(&mut state, &[b, a.clone()], &rules(Source::File), now + time::Duration::seconds(2)).unwrap();
        assert_eq!(state.pending.take().unwrap().records[0].message.as_deref(), Some("rotated"));
        fs::write(&a, b"WARN reset\n").unwrap();
        collect_pass(&mut state, &[a], &rules(Source::File), now + time::Duration::seconds(3)).unwrap();
        let reset = state.pending.take().unwrap();
        assert!(reset.report.gaps >= 1 && reset.records[0].id != first);
        fs::remove_dir_all(dir).unwrap();
    }
}
