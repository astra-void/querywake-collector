//! Bounded one-pass reader for operator-selected PostgreSQL jsonlog segments.
//! Renames retain inode identity. Keep originals until acknowledged.
mod formats;
pub mod forward;
mod project;
mod provenance;

use crate::qw_provenance::HorizonProbe;
use crate::{cloud, config::Config, plan_capture};
use querywake_postgres::{PgClient, sources::EpochRead};
use querywake_protocol::observability::{LogSignal, MEDIA_TYPE, NativeLogFormat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use time::OffsetDateTime;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const SEGMENT_WINDOW: u64 = 1024 * 1024;
const RECORD_LIMIT: usize = 64 * 1024;
const FILE_LIMIT: usize = 8;
const SIGNAL_LIMIT: u32 = 32;
const RECORD_COUNT_LIMIT: u32 = 8192;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    position: u64,
    anchor_len: u8,
    anchor: String,
    skipping_oversize: bool,
}

impl Cursor {
    fn resume(&self, file: &mut File, len: u64) -> Result<bool> {
        if self.position == 0 {
            return Ok(true);
        }
        let n = u64::from(self.anchor_len);
        if self.position > len || n == 0 || n > 64 || n > self.position {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(self.position.saturating_sub(n)))?;
        let mut buf = [0; 64];
        file.read_exact(&mut buf[..usize::from(self.anchor_len)])?;
        Ok(hex::encode(Sha256::digest(&buf[..usize::from(self.anchor_len)])) == self.anchor)
    }
    fn advance(&mut self, prefix: &[u8]) {
        if prefix.is_empty() {
            return;
        }
        let tail = &prefix[prefix.len().saturating_sub(64)..];
        self.anchor_len = tail.len() as u8;
        self.anchor = hex::encode(Sha256::digest(tail));
        self.position = self.position.saturating_add(prefix.len() as u64);
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoints {
    binding: String,
    files: BTreeMap<String, Cursor>,
    continuity_gaps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    horizon: Option<HorizonProbe>,
}

struct Store {
    dir: PathBuf,
    _lock: File,
}

impl Store {
    fn open(dir: PathBuf) -> Result<Self> {
        fs::DirBuilder::new().mode(0o700).recursive(true).create(&dir)?;
        let m = fs::symlink_metadata(&dir)?;
        if !m.is_dir() || m.mode() & 0o077 != 0 {
            return Err("log checkpoint directory must be private (0700)".into());
        }
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(dir.join("lock"))?;
        lock.try_lock().map_err(|_| "another log reader holds the checkpoint lock")?;
        Ok(Self { dir, _lock: lock })
    }
    fn load(&self, binding: &str) -> Result<Checkpoints> {
        let file = match File::open(self.dir.join("offsets.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Checkpoints { binding: binding.into(), ..Default::default() }),
            res => res?,
        };
        if file.metadata()?.len() > 8192 {
            return Err("invalid log checkpoints".into());
        }
        let state: Checkpoints = serde_json::from_reader(file.take(8193)).map_err(|_| "invalid log checkpoints")?;
        if state.binding != binding || state.files.len() > FILE_LIMIT {
            return Err("log checkpoints belong to another source or are invalid".into());
        }
        Ok(state)
    }
    fn save(&self, state: &Checkpoints) -> Result<()> {
        let next = self.dir.join("offsets.next");
        let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&next)?;
        file.write_all(&serde_json::to_vec(state)?)?;
        file.sync_all()?;
        fs::rename(next, self.dir.join("offsets.json"))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

#[derive(Debug, Default, Serialize)]
struct Counts {
    records: u32,
    unsupported_or_out_of_scope: u32,
    invalid: u32,
    oversize: u32,
    incomplete_tails: u32,
    selected: u32,
    acknowledged: u32,
    conflicts: u32,
    expired: u32,
    provenance_disabled: u32,
    wire_bytes: usize,
    deferred_files: u32,
    coverage_gaps_total: u64,
    families: BTreeMap<&'static str, u32>,
}

struct Sink<'a> {
    config: &'a cloud::CloudConfig,
    http: reqwest::Client,
}
enum Receipt {
    Accepted,
    Conflict,
    Expired,
    ProvenanceDisabled,
}

impl Sink<'_> {
    async fn send(&self, bytes: Vec<u8>) -> Result<Receipt> {
        let token = self.config.token().ok_or("missing collector credential")?;
        let mut response = self
            .http
            .post(&self.config.endpoint)
            .bearer_auth(token)
            .header("content-type", MEDIA_TYPE)
            .body(bytes)
            .send()
            .await
            .map_err(|_| "native event acknowledgement unavailable; replay the retained segment")?;
        let status = response.status().as_u16();
        if matches!(status, 200 | 202 | 403 | 409 | 422) {
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| "unreadable native event acknowledgement")? {
                if body.len().saturating_add(chunk.len()) > 1024 {
                    return Err("invalid native event acknowledgement".into());
                }
                body.extend_from_slice(&chunk);
            }
            let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| "invalid native event acknowledgement")?;
            match (status, value["status"].as_str(), value["error"]["code"].as_str()) {
                (200, Some("duplicate"), None) | (202, Some("accepted"), None) => return Ok(Receipt::Accepted),
                (409, None, Some("event_conflict")) => return Ok(Receipt::Conflict),
                (422, None, Some("event_expired")) => return Ok(Receipt::Expired),
                (403, None, Some("provenance_disabled")) => return Ok(Receipt::ProvenanceDisabled),
                _ => {}
            }
        }
        Err(format!("native event rejected (HTTP {status}); offset retained for retry").into())
    }
}

fn increment(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

async fn consume(
    data: &[u8],
    cursor: &mut Cursor,
    epoch: &EpochRead,
    (target, format): (&str, NativeLogFormat),
    sink: Option<&Sink<'_>>,
    counts: &mut Counts,
    binding: Option<(&PgClient, Option<&HorizonProbe>)>,
) -> Result<()> {
    let mut consumed = 0_usize;
    let mut outcome = Ok(());
    while consumed < data.len() {
        if counts.selected >= SIGNAL_LIMIT || counts.records >= RECORD_COUNT_LIMIT {
            break;
        }
        let Some(frame) = formats::frame(&data[consumed..], format) else {
            increment(&mut counts.incomplete_tails);
            if data.len().saturating_sub(consumed) >= SEGMENT_WINDOW as usize {
                increment(&mut counts.oversize);
                outcome = Err("native record boundary is outside the read limit; retain the segment and review it".into());
            }
            break;
        };
        let complete = frame.ends_with(b"\n");
        if cursor.skipping_oversize || frame.len() > RECORD_LIMIT {
            if !cursor.skipping_oversize {
                increment(&mut counts.oversize);
            }
            cursor.skipping_oversize = !complete;
        } else if !complete {
            increment(&mut counts.incomplete_tails);
            break;
        } else {
            let converted;
            let projected = if format.is_jsonlog() {
                Some(frame)
            } else {
                converted = formats::json_projection(frame, format);
                converted.as_deref()
            };
            match projected
                .ok_or(())
                .and_then(|raw| project::project_record(raw, epoch, target, OffsetDateTime::now_utc(), binding.is_some()))
            {
                Err(()) => increment(&mut counts.invalid),
                Ok(None) => increment(&mut counts.unsupported_or_out_of_scope),
                Ok(Some(mut projected)) => {
                    projected.event.log_format = format;
                    if let (Some(record), Some((db, prior)), LogSignal::ExecutionProvenance { summary }) =
                        (projected.provenance, binding, &mut projected.event.payload)
                    {
                        if counts.families.get("execution_provenance").copied().unwrap_or(0) >= provenance::MAX_PER_PASS {
                            break;
                        }
                        provenance::bind(db, &record, prior, summary).await;
                    }
                    let event = projected.event;
                    increment(&mut counts.selected);
                    increment(counts.families.entry(event.payload.columns().0).or_default());
                    let bytes = serde_json::to_vec(&event)?;
                    counts.wire_bytes = counts.wire_bytes.saturating_add(bytes.len());
                    if let Some(sink) = sink {
                        match sink.send(bytes).await {
                            Ok(Receipt::Accepted) => increment(&mut counts.acknowledged),
                            Ok(Receipt::Conflict) => increment(&mut counts.conflicts),
                            Ok(Receipt::Expired) => increment(&mut counts.expired),
                            Ok(Receipt::ProvenanceDisabled) => increment(&mut counts.provenance_disabled),
                            Err(e) => {
                                outcome = Err(e);
                                break;
                            }
                        }
                    }
                }
            }
        }
        consumed = consumed.saturating_add(frame.len());
        if complete {
            increment(&mut counts.records);
        }
    }
    cursor.advance(&data[..consumed]);
    outcome
}

/// Snapshot the file lengths before reading the server clock. Events from a new epoch
/// or a different database cannot acquire the current epoch merely by arriving late.
pub async fn run(config: &Path, paths: &[PathBuf], inspect: bool, enable_provenance: bool, format: NativeLogFormat) -> Result<()> {
    if enable_provenance && !format.is_jsonlog() {
        return Err("execution provenance requires jsonlog".into());
    }
    if paths.is_empty() || paths.len() > FILE_LIMIT {
        return Err("supply one to eight native log segments of the same format".into());
    }
    let cfg = Config::load(config)?;
    let mut segments = Vec::new();
    let mut ids = BTreeSet::new();
    for path in paths {
        let m = fs::symlink_metadata(path)?;
        if !m.is_file() {
            return Err("log input must be an explicitly selected regular file".into());
        }
        let file = File::open(path)?;
        let opened = file.metadata()?;
        if !opened.is_file() || (m.dev(), m.ino()) != (opened.dev(), opened.ino()) {
            return Err("log segment changed during open; retry".into());
        }
        let id = format!("{}-{}", opened.dev(), opened.ino());
        if !ids.insert(id.clone()) {
            return Err("duplicate log segment in input".into());
        }
        segments.push((id, file, opened.len()));
    }
    let db = PgClient::new(&cfg.connection()?)?;
    let epoch = plan_capture::epoch(&db).await?;
    let mut store = None;
    let mut state = Checkpoints::default();
    let mut sink = None;
    if !inspect {
        let cc = cfg.cloud.as_ref().ok_or("log upload requires a configured cloud output")?;
        let db_binding = serde_json::json!([cfg.collector_id, cfg.target.name, epoch.system_identifier, epoch.database_oid, cc.endpoint]);
        let binding = hex::encode(Sha256::digest(db_binding.to_string()));
        let dir = if format.is_jsonlog() { "native-events-v1".into() } else { format!("native-events-v1-{}", format.key()) };
        let opened = Store::open(cc.spool_dir.join(dir))?;
        state = opened.load(&binding)?;
        let missing = state.files.keys().filter(|key| !ids.contains(*key)).count();
        state.continuity_gaps = state.continuity_gaps.saturating_add(missing as u64);
        state.files.retain(|key, _| ids.contains(key));
        store = Some(opened);
        sink = Some(Sink { config: cc, http: cloud::http_client(cc)? });
    }
    let prior = state.horizon.take();
    if enable_provenance {
        state.horizon = tokio::time::timeout(std::time::Duration::from_secs(1), provenance::probe(&db, &epoch))
            .await
            .ok()
            .flatten()
            .or_else(|| prior.clone());
    }
    let binding = enable_provenance.then_some((&db, prior.as_ref()));
    let mut counts = Counts::default();
    for (id, mut file, len) in segments {
        let cursor = state.files.entry(id).or_default();
        if !cursor.resume(&mut file, len)? {
            *cursor = Cursor::default();
            file.seek(SeekFrom::Start(0))?;
            state.continuity_gaps = state.continuity_gaps.saturating_add(1);
        }
        let mut bytes = Vec::new();
        file.take(len.saturating_sub(cursor.position).min(SEGMENT_WINDOW)).read_to_end(&mut bytes)?;
        let result = consume(&bytes, cursor, &epoch, (&cfg.target.name, format), sink.as_ref(), &mut counts, binding).await;
        if cursor.position < len {
            increment(&mut counts.deferred_files);
        }
        counts.coverage_gaps_total = state.continuity_gaps;
        if let Some(store) = &store {
            store.save(&state)?;
        }
        if result.is_err() {
            eprintln!("{}", serde_json::to_string(&counts)?);
        }
        result?;
    }
    println!("{}", serde_json::to_string(&counts)?);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use time::macros::datetime;

    fn epoch() -> EpochRead {
        EpochRead {
            sampled_at: datetime!(2026-01-02 00:00 UTC),
            postmaster_start: datetime!(2026-01-01 00:00 UTC),
            system_identifier: Some(8),
            server_version_num: 170011,
            database_oid: 5,
            database_name: "db".into(),
            in_recovery: false,
            server_addr: None,
            session_safe: true,
            pgss_stats_reset: None,
            pgss_dealloc: None,
        }
    }
    fn fixture() -> Value {
        let started = datetime!(2026-01-01 00:01 UTC);
        json!({"timestamp":"2026-01-01 00:01:20.001 UTC","session_start":"2026-01-01 00:01:00 UTC","session_id":format!("{:x}.a",started.unix_timestamp()),
            "pid":10,"line_num":1,"dbname":"db","backend_type":"client backend","state_code":"00000","error_severity":"LOG","file_name":"postgres.c",
            "func_name":"exec_simple_query","message":"duration: 2.034 ms  statement: select 'PRIVATE_CANARY'","query_id":-3,
            "an_unknown_future_field":"PRIVATE_CANARY","user":"PRIVATE_CANARY","application_name":"PRIVATE_CANARY","detail":"PRIVATE_CANARY"})
    }
    #[test]
    fn rejects_lookalikes_and_keeps_native_identity_across_replay() {
        let epoch = epoch();
        let raw = fixture();
        let project = |v: &Value| project::project(&serde_json::to_vec(v).unwrap(), &epoch, "local", epoch.sampled_at);
        let first = project(&raw).unwrap().unwrap();
        let wire = serde_json::to_string(&first).unwrap();
        assert!(!wire.contains("PRIVATE_CANARY") && !wire.contains("postgres.c"));
        assert_eq!(first.payload.columns(), ("slow_statement", Some(2034)));
        for (key, value) in [
            ("dbname", "other"),
            ("func_name", "exec_stmt_raise"),
            ("file_name", "pl_exec.c"),
            ("backend_type", "parallel worker"),
            ("state_code", "P0001"),
            ("application_name", "querywake-collector"),
        ] {
            let mut wrong = raw.clone();
            wrong[key] = value.into();
            assert!(project(&wrong).unwrap().is_none());
        }
        let mut replay = raw.clone();
        replay["message"] = "duration: 3.001 ms  statement: private".into();
        let conflicting = project(&replay).unwrap().unwrap();
        assert_eq!(first.event_id, conflicting.event_id);
        assert_ne!(first.payload, conflicting.payload);
        replay["session_id"] = "deadbeef.a".into();
        assert!(project(&replay).is_err());
    }
    #[test]
    fn provenance_requires_opt_in_and_native_location_and_projects_only_counts() {
        let epoch = epoch();
        let mut raw = fixture();
        raw["file_name"] = "qw_provenance.c".into();
        raw["func_name"] = "qwp_emit".into();
        let pm = provenance::micros(epoch.postmaster_start);
        let be = provenance::micros(datetime!(2026-01-01 00:01 UTC));
        let end = be + 20_000_000;
        let record = json!({"v":2,"sys":"8","pgv":170011,"pm":pm,"db":5,"role":42,"suser":42,"pid":10,
          "be":be,"end":end,"dur_us":200,"lvl":0,"pl":0,"top":true,"qid":-3,"cmd":"select","dropped":1,"qdrop":0,"gq":4,
          "nodes":[{"k":"Index","r":111111,"rk":"r","i":222222,"x":true}], "n":1, "trunc":false});
        raw["message"] = format!("qw_provenance: {record}").into();
        let project = |r: &Value, on| project::project_record(&serde_json::to_vec(r).unwrap(), &epoch, "db", epoch.sampled_at, on);
        assert!(project(&raw, false).unwrap().is_none());
        let projected = project(&raw, true).unwrap().unwrap();
        let wire = serde_json::to_value(projected.event).unwrap();
        assert!(wire["context_query_id"].is_null());
        assert_eq!(wire["payload"]["summary"]["executed_nodes"], 1);
        assert_eq!(wire["payload"]["summary"]["bound_nodes"], 0);
        for private in ["111111", "222222", "PRIVATE_CANARY", "session_id", "qw_provenance.c"] {
            assert!(!wire.to_string().contains(private));
        }
        let mut forged = raw.clone();
        forged["file_name"] = "pl_exec.c".into();
        assert!(project(&forged, true).is_err());
        let mut record = record;
        record["db"] = 6.into();
        raw["message"] = format!("qw_provenance: {record}").into();
        assert!(project(&raw, true).is_err());
    }

    #[test]
    fn verifies_full_native_deadlock_cycle_before_projecting_count() {
        let mut v = fixture();
        v["state_code"] = "40P01".into();
        v["error_severity"] = "ERROR".into();
        v["file_name"] = "deadlock.c".into();
        v["func_name"] = "DeadLockReport".into();
        let edge = "Process 10 waits for ShareLock on transaction 5; blocked by process 20.";
        let e = epoch();
        let dep = |a, b| format!("Process {a} waits for ShareLock on transaction 5; blocked by process {b}.");
        let ring = |n: u32| (0..n).map(|i| dep(10 + i, 10 + (i + 1) % n)).collect::<Vec<_>>().join("\n");
        for (detail, expected) in [
            (edge.to_owned(), None),
            (dep(10, 10), None),
            ([dep(10, 20), dep(20, 10), dep(20, 11)].join("\n"), None),
            ([dep(10, 20), dep(20, 10), dep(30, 40), dep(40, 30)].join("\n"), None),
            ([dep(20, 21), dep(21, 20)].join("\n"), None),
            (ring(16), Some(16)),
            (ring(17), None),
            (
                format!("{edge}\nProcess 20 waits for ShareLock on transaction 4; blocked by process 10.\nProcess 10: PRIVATE_CANARY"),
                Some(2),
            ),
        ] {
            v["detail"] = detail.into();
            let p = project::project(&serde_json::to_vec(&v).unwrap(), &e, "db", e.sampled_at).unwrap().unwrap();
            assert_eq!(p.payload.columns(), ("deadlock", expected));
            assert!(!serde_json::to_string(&p).unwrap().contains("PRIVATE_CANARY"));
        }
    }
    #[tokio::test]
    async fn partial_and_oversized_records_resume_without_parsing_a_suffix() {
        let e = epoch();
        let mut c = Cursor::default();
        let mut n = Counts::default();
        let source = ("db", NativeLogFormat::Jsonlog);
        consume(b"{", &mut c, &e, source, None, &mut n, None).await.unwrap();
        assert_eq!(c.position, 0);
        consume(&vec![b'x'; RECORD_LIMIT + 1], &mut c, &e, source, None, &mut n, None).await.unwrap();
        assert!(c.skipping_oversize);
        consume(b"{\"foo\":1}\n\xff\n", &mut c, &e, source, None, &mut n, None).await.unwrap();
        assert!(!c.skipping_oversize);
        assert_eq!((n.oversize, n.incomplete_tails, n.invalid, n.selected), (1, 1, 1, 0));
    }
    #[test]
    fn truncation_replacement_and_concurrent_checkpoint_writers() {
        let p =
            std::env::temp_dir().join(format!("qw-log-test-{}-{}", std::process::id(), OffsetDateTime::now_utc().unix_timestamp_nanos()));
        let store = Store::open(p.clone()).unwrap();
        assert!(Store::open(p.clone()).is_err());
        let path = p.join("fixture");
        let mut c = Cursor::default();
        c.advance(b"before\n");
        fs::write(&path, b"before\nafter\n").unwrap();
        assert!(c.resume(&mut File::open(&path).unwrap(), 13).unwrap());
        assert!(!c.resume(&mut File::open(&path).unwrap(), 2).unwrap());
        fs::write(&path, b"replace\n").unwrap();
        assert!(!c.resume(&mut File::open(&path).unwrap(), 8).unwrap());
        let mut s = store.load("fixture").unwrap();
        s.files.insert("1-2".into(), c);
        store.save(&s).unwrap();
        assert_eq!(store.load("fixture").unwrap().files["1-2"].position, 7);
        assert!(store.load("other").is_err());
        drop(store);
        fs::remove_dir_all(p).unwrap();
    }
}
