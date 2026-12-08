//! Cloud export: a bounded on-disk spool and an authenticated HTTPS uploader.
//!
//! This is an additional, explicit output mode (`[cloud]` in the config); the
//! NDJSON file/stdout modes are unchanged and can run at the same time.
//!
//! Guarantees (docs/phase3/collector-enrollment.md#cloud-export):
//! * **Bounded resources.** Memory: the existing bounded channel plus one
//!   segment at a time (≤ `segment_max_bytes`). Disk: closed segments are
//!   kept below `max_spool_bytes`; rejected segments below
//!   `max_rejected_bytes`.
//! * **Deterministic overflow.** When the spool is full the *oldest* closed
//!   segment is deleted (fresh data matters most for regression detection).
//!   Every dropped batch is counted (`spool_overflow_batches`) and logged;
//!   sequence gaps make the loss visible to the server as well.
//! * **Removal only after durable acceptance.** A segment is deleted only
//!   after the server answered 2xx, which means the whole request was
//!   committed (atomic request policy). A lost response leads to a retry that
//!   the server acknowledges as `duplicate`: no double counting.
//! * **No commands from the server.** Responses are parsed for counters and
//!   one advisory limit only. Nothing the cloud returns can make the
//!   collector run SQL, change its configuration or touch the database. The
//!   one exception is bounded: the acknowledgement states the plan's
//!   `max_statements_per_batch`, and the statements category then reads at
//!   most min(local `max_statements`, that limit) rows, the top statements
//!   by total execution time, flagged `truncated` as before. The server can
//!   only lower the row count, never raise it above the local configuration
//!   (docs/phase5/resource-limits.md).
//! * **Sensitive files.** The spool directory is created 0700 and segments
//!   0600. Segments contain only telemetry (never connection credentials).

use crate::config::Dur;
use querywake_protocol::PROTOCOL_VERSION;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Compression {
    Zstd,
    Gzip,
    None,
}

/// A credential held in memory (hosted poller), replaceable while the
/// uploader runs. `Debug` never prints it; it is zeroed when cleared.
#[derive(Clone, Default)]
pub struct SharedToken(Arc<Mutex<zeroize::Zeroizing<String>>>);

impl SharedToken {
    pub fn new(token: &str) -> Self {
        SharedToken(Arc::new(Mutex::new(zeroize::Zeroizing::new(token.to_string()))))
    }
    pub fn set(&self, token: &str) {
        if let Ok(mut t) = self.0.lock() {
            *t = zeroize::Zeroizing::new(token.to_string());
        }
    }
    pub fn clear(&self) {
        self.set("");
    }
    fn get(&self) -> Option<String> {
        self.0.lock().ok().map(|t| t.as_str().to_string()).filter(|t| !t.is_empty())
    }
}

impl std::fmt::Debug for SharedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedToken(<redacted>)")
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudConfig {
    /// Full ingestion URL, e.g. `https://ingest.querywake.dev/v1/telemetry`.
    /// Plain `http://` is accepted only for loopback hosts (local testing).
    pub endpoint: String,
    /// Environment variable holding the collector credential.
    pub token_env: Option<String>,
    /// File holding the collector credential (re-read on every attempt, so a
    /// rotated credential is picked up without a restart).
    pub token_file: Option<PathBuf>,
    /// In-memory credential (hosted poller only; never read from a file).
    #[serde(skip)]
    pub token_value: Option<SharedToken>,
    pub spool_dir: PathBuf,
    #[serde(default = "d_spool")]
    pub max_spool_bytes: u64,
    #[serde(default = "d_segment")]
    pub segment_max_bytes: u64,
    /// A segment is closed (and becomes uploadable) after this age.
    #[serde(default = "d_flush")]
    pub flush_interval: Dur,
    #[serde(default = "d_compression")]
    pub compression: Compression,
    /// Additional trusted CA (PEM) for private test endpoints.
    pub tls_root_cert: Option<PathBuf>,
    #[serde(default = "d_timeout")]
    pub request_timeout: Dur,
    #[serde(default = "d_backoff")]
    pub max_backoff: Dur,
    #[serde(default = "d_rejected")]
    pub max_rejected_bytes: u64,
}

fn d_spool() -> u64 {
    256 * 1024 * 1024
}
fn d_segment() -> u64 {
    1024 * 1024
}
fn d_flush() -> Dur {
    Dur(Duration::from_secs(10))
}
fn d_compression() -> Compression {
    Compression::Zstd
}
fn d_timeout() -> Dur {
    Dur(Duration::from_secs(30))
}
fn d_backoff() -> Dur {
    Dur(Duration::from_secs(300))
}
fn d_rejected() -> u64 {
    16 * 1024 * 1024
}

impl CloudConfig {
    pub fn validate(&self) -> Result<(), String> {
        let sources = [self.token_env.is_some(), self.token_file.is_some(), self.token_value.is_some()].iter().filter(|s| **s).count();
        if sources != 1 {
            return Err("exactly one of cloud.token_env or cloud.token_file must be set".into());
        }
        let endpoint = reqwest::Url::parse(&self.endpoint).map_err(|_| "invalid cloud.endpoint")?;
        let loopback = matches!(endpoint.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if !endpoint.username().is_empty() || endpoint.password().is_some() || endpoint.host_str().is_none() {
            return Err("cloud.endpoint must identify a host without embedded credentials".into());
        }
        if !(endpoint.scheme() == "https" || (endpoint.scheme() == "http" && loopback)) {
            return Err("cloud.endpoint must use https:// (plain http only for loopback test endpoints)".into());
        }
        if self.segment_max_bytes < 4096 || self.segment_max_bytes > 3 * 1024 * 1024 {
            return Err("cloud.segment_max_bytes must be between 4 KiB and 3 MiB".into());
        }
        if self.max_spool_bytes < self.segment_max_bytes.saturating_mul(2) {
            return Err("cloud.max_spool_bytes must be at least twice segment_max_bytes".into());
        }
        Ok(())
    }

    pub(crate) fn token(&self) -> Option<String> {
        if let Some(t) = &self.token_value {
            return t.get();
        }
        let raw = if let Some(v) = &self.token_env {
            std::env::var(v).ok()
        } else {
            self.token_file.as_ref().and_then(|p| std::fs::read_to_string(p).ok())
        }?;
        let t = raw.lines().next().unwrap_or_default().trim().to_string();
        (!t.is_empty()).then_some(t)
    }
}

/// Counters for the health log and shutdown summary.
#[derive(Debug, Default)]
pub struct CloudStats {
    pub spooled_batches: AtomicU64,
    pub spool_bytes: AtomicU64,
    pub spool_write_errors: AtomicU64,
    pub spool_overflow_batches: AtomicU64,
    pub spool_corrupt_lines: AtomicU64,
    pub uploads_ok: AtomicU64,
    pub uploads_failed: AtomicU64,
    pub accepted: AtomicU64,
    pub duplicates: AtomicU64,
    pub conflicts: AtomicU64,
    pub rejected: AtomicU64,
    pub dead_lettered_batches: AtomicU64,
    pub dead_letter_evicted_batches: AtomicU64,
    pub auth_failures: AtomicU64,
    /// Unix seconds of the last committed upload (0 = none yet).
    pub last_accepted_unix: AtomicI64,
    pub consecutive_failures: AtomicU64,
    /// Unix seconds of the next upload attempt while the uploader waits out
    /// a backoff or pause (0 = not waiting). Shown by `querywake status` so
    /// a quiet uploader after an outage is explained, not mistaken for a hang.
    pub next_attempt_unix: AtomicI64,
    /// Category of the last failed upload; empty after a success.
    pub last_error: Mutex<&'static str>,
}

impl CloudStats {
    fn note_error(&self, category: &'static str) {
        if let Ok(mut e) = self.last_error.lock() {
            *e = category;
        }
    }

    pub fn last_error(&self) -> Option<&'static str> {
        self.last_error.lock().ok().map(|e| *e).filter(|e| !e.is_empty())
    }
}

#[derive(Debug, Default)]
struct Index {
    /// Closed segments: sequence → (bytes, batches).
    closed: BTreeMap<u64, (u64, u64)>,
    next_seq: u64,
}

/// The spool shared by the export writer (producer) and the uploader.
#[derive(Debug)]
pub struct Spool {
    dir: PathBuf,
    rejected_dir: PathBuf,
    max_bytes: u64,
    segment_max: u64,
    max_rejected: u64,
    index: Mutex<Index>,
    pub notify: Notify,
    pub stats: Arc<CloudStats>,
}

fn seg_name(seq: u64) -> String {
    format!("seg-{seq:020}.ndjson")
}

fn parse_seq(name: &str) -> Option<u64> {
    name.strip_prefix("seg-")?.split('.').next()?.parse().ok()
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}
#[cfg(not(unix))]
fn restrict(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

impl Spool {
    /// Opens (or creates) the spool. Segments left open by a crash are
    /// recovered: a trailing partial line is cut off and counted.
    pub fn open(cfg: &CloudConfig, stats: Arc<CloudStats>) -> std::io::Result<Spool> {
        let dir = cfg.spool_dir.clone();
        let rejected_dir = dir.join("rejected");
        std::fs::create_dir_all(&rejected_dir)?;
        restrict(&dir, 0o700)?;
        restrict(&rejected_dir, 0o700)?;
        let mut index = Index::default();
        let mut max_seq = 0u64;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(seq) = parse_seq(&name) else { continue };
            max_seq = max_seq.max(seq);
            let path = entry.path();
            if name.ends_with(".open") {
                let data = std::fs::read(&path)?;
                let keep = data.iter().rposition(|b| *b == b'\n').map_or(0, |p| p.saturating_add(1));
                if keep < data.len() {
                    stats.spool_corrupt_lines.fetch_add(1, Relaxed);
                }
                if keep == 0 {
                    std::fs::remove_file(&path)?;
                    continue;
                }
                std::fs::write(&path, &data[..keep])?;
                std::fs::rename(&path, dir.join(seg_name(seq)))?;
            }
            let path = dir.join(seg_name(seq));
            if let Ok(data) = std::fs::read(&path) {
                let lines = data.iter().filter(|b| **b == b'\n').count() as u64;
                index.closed.insert(seq, (data.len() as u64, lines));
            }
        }
        index.next_seq = max_seq.saturating_add(1);
        let total: u64 = index.closed.values().map(|v| v.0).sum();
        stats.spool_bytes.store(total, Relaxed);
        Ok(Spool {
            dir,
            rejected_dir,
            max_bytes: cfg.max_spool_bytes,
            segment_max: cfg.segment_max_bytes,
            max_rejected: cfg.max_rejected_bytes,
            index: Mutex::new(index),
            notify: Notify::new(),
            stats,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn pending_segments(&self) -> usize {
        self.index.lock().map(|i| i.closed.len()).unwrap_or(0)
    }

    /// Drops oldest closed segments until `extra` more bytes fit.
    fn make_room(&self, extra: u64) {
        loop {
            let victim = {
                let Ok(mut i) = self.index.lock() else { return };
                let total: u64 = i.closed.values().map(|v| v.0).sum();
                if total.saturating_add(extra) <= self.max_bytes {
                    return;
                }
                let Some((&seq, &(bytes, lines))) = i.closed.iter().next() else { return };
                i.closed.remove(&seq);
                (seq, bytes, lines)
            };
            let _ = std::fs::remove_file(self.dir.join(seg_name(victim.0)));
            self.stats.spool_overflow_batches.fetch_add(victim.2, Relaxed);
            self.stats.spool_bytes.fetch_sub(victim.1.min(self.stats.spool_bytes.load(Relaxed)), Relaxed);
            tracing::warn!(
                dropped_batches = victim.2,
                dropped_bytes = victim.1,
                "spool full: oldest segment dropped (counted as data loss)"
            );
        }
    }

    fn take_seq(&self) -> u64 {
        let Ok(mut i) = self.index.lock() else { return 0 };
        let s = i.next_seq;
        i.next_seq = s.saturating_add(1);
        s
    }

    fn register_closed(&self, seq: u64, bytes: u64, lines: u64) {
        if let Ok(mut i) = self.index.lock() {
            i.closed.insert(seq, (bytes, lines));
        }
        self.stats.spool_bytes.fetch_add(bytes, Relaxed);
        self.notify.notify_one();
    }

    fn oldest(&self) -> Option<(u64, u64)> {
        self.index.lock().ok()?.closed.iter().next().map(|(s, v)| (*s, v.1))
    }

    fn remove_closed(&self, seq: u64) {
        let removed = self.index.lock().ok().and_then(|mut i| i.closed.remove(&seq));
        if let Some((bytes, _)) = removed {
            self.stats.spool_bytes.fetch_sub(bytes.min(self.stats.spool_bytes.load(Relaxed)), Relaxed);
        }
        let _ = std::fs::remove_file(self.dir.join(seg_name(seq)));
    }

    /// Moves a permanently rejected segment to `rejected/` (bounded).
    fn dead_letter(&self, seq: u64, lines: u64) {
        let from = self.dir.join(seg_name(seq));
        let to = self.rejected_dir.join(seg_name(seq));
        let _ = std::fs::rename(&from, &to);
        if let Ok(mut i) = self.index.lock()
            && let Some((bytes, _)) = i.closed.remove(&seq)
        {
            self.stats.spool_bytes.fetch_sub(bytes.min(self.stats.spool_bytes.load(Relaxed)), Relaxed);
        }
        self.stats.dead_lettered_batches.fetch_add(lines, Relaxed);
        // Bound the dead-letter directory (oldest first).
        let mut files: Vec<(u64, PathBuf, u64)> = std::fs::read_dir(&self.rejected_dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter_map(|e| {
                        let n = e.file_name().to_string_lossy().to_string();
                        let len = e.metadata().ok()?.len();
                        Some((parse_seq(&n)?, e.path(), len))
                    })
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        let mut total: u64 = files.iter().map(|f| f.2).sum();
        for (_, p, len) in files {
            if total <= self.max_rejected {
                break;
            }
            let lines = std::fs::read(&p).map(|d| d.iter().filter(|b| **b == b'\n').count() as u64).unwrap_or(0);
            let _ = std::fs::remove_file(&p);
            self.stats.dead_letter_evicted_batches.fetch_add(lines, Relaxed);
            total = total.saturating_sub(len);
        }
    }
}

/// The open segment, owned by the export writer task.
#[derive(Debug)]
pub struct SegmentWriter {
    spool: Arc<Spool>,
    current: Option<(u64, tokio::fs::File, u64, u64, Instant)>,
    flush_after: Duration,
}

impl SegmentWriter {
    pub fn new(spool: Arc<Spool>, flush_after: Duration) -> SegmentWriter {
        SegmentWriter { spool, current: None, flush_after }
    }

    pub async fn append(&mut self, line: &str) {
        let len = u64::try_from(line.len()).unwrap_or(u64::MAX).saturating_add(1);
        if let Err(e) = self.append_inner(line, len).await {
            self.spool.stats.spool_write_errors.fetch_add(1, Relaxed);
            tracing::error!(error.kind = %e.kind(), "spool write failed; batch not spooled (counted)");
            // Drop the broken segment handle; the next append opens a new one.
            self.close().await;
        }
    }

    async fn append_inner(&mut self, line: &str, len: u64) -> std::io::Result<()> {
        if self.current.is_none() {
            // Keep closed + current below the cap before writing anything new.
            self.spool.make_room(self.spool.segment_max);
            let seq = self.spool.take_seq();
            let path = self.spool.dir.join(format!("{}.open", seg_name(seq)));
            let mut opts = tokio::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let f = opts.open(&path).await?;
            self.current = Some((seq, f, 0, 0, Instant::now()));
        }
        if let Some((_, f, size, lines, _)) = self.current.as_mut() {
            f.write_all(line.as_bytes()).await?;
            f.write_all(b"\n").await?;
            f.flush().await?;
            *size = size.saturating_add(len);
            *lines = lines.saturating_add(1);
            self.spool.stats.spooled_batches.fetch_add(1, Relaxed);
        }
        if self.current.as_ref().is_some_and(|c| c.2 >= self.spool.segment_max) {
            self.close().await;
        }
        Ok(())
    }

    /// Closes the segment if it is older than the flush interval.
    pub async fn tick(&mut self) {
        if self.current.as_ref().is_some_and(|c| c.4.elapsed() >= self.flush_after) {
            self.close().await;
        }
    }

    /// fsync, rename to the closed name, register for upload.
    pub async fn close(&mut self) {
        let Some((seq, f, size, lines, _)) = self.current.take() else { return };
        let _ = f.sync_all().await;
        drop(f);
        let open = self.spool.dir.join(format!("{}.open", seg_name(seq)));
        if lines == 0 {
            let _ = tokio::fs::remove_file(&open).await;
            return;
        }
        match tokio::fs::rename(&open, self.spool.dir.join(seg_name(seq))).await {
            Ok(()) => {
                if let Ok(d) = std::fs::File::open(&self.spool.dir) {
                    let _ = d.sync_all();
                }
                self.spool.register_closed(seq, size, lines);
            }
            Err(e) => {
                self.spool.stats.spool_write_errors.fetch_add(1, Relaxed);
                tracing::error!(error.kind = %e.kind(), "could not close spool segment");
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct Ack {
    committed: bool,
    outcome: AckOutcome,
    #[serde(default)]
    limits: Option<AckLimits>,
}

#[derive(Debug, Deserialize)]
struct AckLimits {
    max_statements_per_batch: Option<i64>,
    /// Phase 12: the plan's minimum seconds between accepted batches per category.
    #[serde(default)]
    min_interval_s: Option<std::collections::BTreeMap<String, f64>>,
    /// Phase 12: categories the plan refuses (`plan_feature`).
    #[serde(default)]
    categories_disabled: Option<Vec<String>>,
}

/// The plan's cadence as last acknowledged: per-category minimum interval and
/// refused categories. Empty until the first acknowledgement (older servers
/// never send it), so the configured schedule applies until then.
type Cadence = (std::collections::BTreeMap<String, f64>, Vec<String>);
static SERVER_CADENCE: std::sync::RwLock<Option<Cadence>> = std::sync::RwLock::new(None);

/// What the plan allows for one category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanCadence {
    /// Not known yet, or the process uses local limits only (hosted poller).
    Configured,
    /// Collect no more often than this.
    AtLeast(Duration),
    /// The plan refuses this category: do not read it.
    Disabled,
}

/// The plan's rule for `category` (server-acknowledged). The server can only
/// slow a category down or switch it off, never speed it up.
pub fn plan_cadence(category: &str) -> PlanCadence {
    if LOCAL_LIMIT_ONLY.load(Relaxed) {
        return PlanCadence::Configured;
    }
    let Ok(g) = SERVER_CADENCE.read() else { return PlanCadence::Configured };
    let Some((min, disabled)) = g.as_ref() else { return PlanCadence::Configured };
    if disabled.iter().any(|c| c == category) {
        return PlanCadence::Disabled;
    }
    match min.get(category).copied().filter(|s| s.is_finite() && *s > 0.0) {
        Some(s) => PlanCadence::AtLeast(Duration::from_secs_f64(s.min(86_400.0))),
        None => PlanCadence::Configured,
    }
}

/// The plan's statement row limit as last acknowledged by the server
/// (0: not known yet). Process-wide: one collector process has one credential.
static SERVER_MAX_STATEMENTS: AtomicU32 = AtomicU32::new(0);

/// Set by a process that runs several credentials (the hosted poller): it
/// sets each target's local limit from the plan itself, and one tenant's
/// acknowledgement must never lower another tenant's limit.
static LOCAL_LIMIT_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ignore server-acknowledged statement limits for the rest of the process.
pub fn use_local_statement_limit_only() {
    LOCAL_LIMIT_ONLY.store(true, Relaxed);
}

/// Statement rows to read per sample: the local limit, lowered to the
/// server-acknowledged plan limit when that is smaller (logged once per
/// change of the effective value).
pub fn effective_max_statements(local: u32) -> u32 {
    static WARNED_AT: AtomicU32 = AtomicU32::new(0);
    if LOCAL_LIMIT_ONLY.load(Relaxed) {
        return local;
    }
    match SERVER_MAX_STATEMENTS.load(Relaxed) {
        0 => local,
        server if server < local => {
            if WARNED_AT.swap(server, Relaxed) != server {
                tracing::warn!(
                    plan_limit = server,
                    configured = local,
                    "the plan accepts at most {server} statement rows per sample; reading the top {server} statements by total execution time (lower limits.max_statements to match)"
                );
            }
            server
        }
        _ => local,
    }
}

fn note_server_limits(l: &AckLimits) {
    if let Some(v) = l.max_statements_per_batch.and_then(|v| u32::try_from(v).ok()).filter(|v| *v >= 1) {
        SERVER_MAX_STATEMENTS.store(v, Relaxed);
    }
    if l.min_interval_s.is_some() || l.categories_disabled.is_some() {
        let next = (l.min_interval_s.clone().unwrap_or_default(), l.categories_disabled.clone().unwrap_or_default());
        if let Ok(mut g) = SERVER_CADENCE.write()
            && g.as_ref() != Some(&next)
        {
            tracing::info!(disabled = ?next.1, "plan cadence acknowledged; categories are read no more often than the plan accepts");
            *g = Some(next);
        }
    }
}

#[derive(Debug, Deserialize)]
struct AckOutcome {
    accepted: u64,
    duplicates: u64,
    conflicts: u64,
    rejected: u64,
}

#[derive(Debug, Deserialize)]
struct ErrBody {
    error: ErrDetail,
}

#[derive(Debug, Deserialize)]
struct ErrDetail {
    code: String,
}

/// Builds the HTTPS client: rustls with the ring provider, Mozilla roots plus
/// an optional extra CA; full certificate and host name verification.
pub fn http_client(cfg: &CloudConfig) -> Result<reqwest::Client, String> {
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if let Some(p) = &cfg.tls_root_cert {
        use rustls_pki_types::pem::PemObject;
        let certs = rustls_pki_types::CertificateDer::pem_file_iter(p).map_err(|_| "cannot read cloud.tls_root_cert".to_string())?;
        for c in certs {
            roots
                .add(c.map_err(|_| "invalid certificate in cloud.tls_root_cert".to_string())?)
                .map_err(|_| "unusable CA certificate".to_string())?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS configuration failed".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(cfg.request_timeout.0)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("querywake-collector/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "HTTP client construction failed".to_string())
}

/// An actionable reason for a failed request, from the error chain (TLS
/// verification failures are the common setup mistake: a private CA that is
/// not configured, or an endpoint host that does not match the certificate).
pub(crate) fn send_error_reason(e: &reqwest::Error) -> &'static str {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(t) = err.downcast_ref::<rustls::Error>() {
            return tls_reason(t);
        }
        let text = err.to_string();
        if text.contains("dns error") || text.contains("failed to lookup address") {
            return "DNS lookup failed: check the endpoint host name";
        }
        // io::Error::source() skips the wrapped error; get_ref() reaches it
        // (rustls errors arrive as io::Error(Other, io::Error(InvalidData, rustls::Error))).
        cur = match err.downcast_ref::<std::io::Error>() {
            Some(io) => {
                match io.kind() {
                    std::io::ErrorKind::ConnectionRefused => return "connection refused: nothing listens at the endpoint's host and port",
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
                        return "connection reset by the endpoint or a proxy";
                    }
                    _ => {}
                }
                match io.get_ref() {
                    Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
                    None => err.source(),
                }
            }
            None => err.source(),
        };
    }
    if e.is_timeout() {
        "timed out waiting for the endpoint"
    } else if e.is_connect() {
        "could not connect to the endpoint"
    } else {
        "request failed"
    }
}

fn tls_reason(e: &rustls::Error) -> &'static str {
    use rustls::CertificateError as C;
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            C::UnknownIssuer => {
                "TLS: the endpoint's certificate is not signed by a trusted CA; set cloud.tls_root_cert to the CA certificate (PEM) if it is a private CA"
            }
            C::NotValidForName | C::NotValidForNameContext { .. } => {
                "TLS: the certificate does not match the endpoint host name; use the host name the certificate was issued for"
            }
            C::Expired | C::ExpiredContext { .. } => "TLS: the endpoint's certificate has expired (or this host's clock is wrong)",
            C::NotValidYet | C::NotValidYetContext { .. } => "TLS: the endpoint's certificate is not valid yet (check this host's clock)",
            C::Revoked => "TLS: the endpoint's certificate is revoked",
            C::BadSignature | C::BadEncoding => "TLS: the endpoint presented a malformed certificate",
            _ => "TLS: the endpoint's certificate was rejected",
        },
        rustls::Error::NoCertificatesPresented => "TLS: the endpoint presented no certificate",
        rustls::Error::PeerIncompatible(_) | rustls::Error::PeerMisbehaved(_) => {
            "TLS: handshake failed (protocol or cipher mismatch, or a non-TLS service on this port)"
        }
        rustls::Error::InvalidMessage(_) => "TLS: the endpoint did not speak TLS (is it plain HTTP?)",
        _ => "TLS: handshake failed",
    }
}

enum Attempt {
    Done,
    Retry(Duration),
    DeadLetter(&'static str),
    Paused(Duration),
}

fn jitter(max: Duration) -> Duration {
    let seed = querywake_postgres::backoff::entropy_seed();
    let ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX).max(1);
    Duration::from_millis(seed.checked_rem(ms).unwrap_or(0))
}

/// Uploads closed segments, oldest first, until cancelled.
pub async fn upload_loop(cfg: CloudConfig, spool: Arc<Spool>, client: reqwest::Client, cancel: CancellationToken) {
    let mut failures = 0u32;
    let mut last_auth_log: Option<Instant> = None;
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let Some((seq, lines)) = spool.oldest() else {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = spool.notify.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            continue;
        };
        let wait = match upload_one(&cfg, &spool, &client, seq).await {
            Attempt::Done => {
                failures = 0;
                spool.stats.consecutive_failures.store(0, Relaxed);
                Duration::ZERO
            }
            Attempt::DeadLetter(code) => {
                spool.stats.note_error(code);
                tracing::error!(code, batches = lines, "segment permanently rejected by the server; moved to spool/rejected (counted)");
                spool.dead_letter(seq, lines);
                Duration::ZERO
            }
            Attempt::Retry(after) => {
                failures = failures.saturating_add(1);
                spool.stats.uploads_failed.fetch_add(1, Relaxed);
                spool.stats.consecutive_failures.fetch_add(1, Relaxed);
                let exp = Duration::from_secs(1u64 << failures.min(9)).min(cfg.max_backoff.0);
                after.max(jitter(exp))
            }
            Attempt::Paused(after) => {
                spool.stats.uploads_failed.fetch_add(1, Relaxed);
                spool.stats.consecutive_failures.fetch_add(1, Relaxed);
                if last_auth_log.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                    tracing::error!(
                        spooled_segments = spool.pending_segments(),
                        "cloud rejected the collector credential or instance; data stays spooled (bounded) and upload retries periodically"
                    );
                    last_auth_log = Some(Instant::now());
                }
                after
            }
        };
        if !wait.is_zero() {
            let secs = i64::try_from(wait.as_secs()).unwrap_or(i64::MAX).saturating_add(1);
            spool.stats.next_attempt_unix.store(time::OffsetDateTime::now_utc().unix_timestamp().saturating_add(secs), Relaxed);
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            spool.stats.next_attempt_unix.store(0, Relaxed);
        }
    }
}

/// One final pass at shutdown, bounded by `deadline`.
pub async fn drain(cfg: &CloudConfig, spool: &Spool, client: &reqwest::Client, deadline: Duration) {
    let until = Instant::now().checked_add(deadline).unwrap_or_else(Instant::now);
    while let Some((seq, lines)) = spool.oldest() {
        if Instant::now() >= until {
            break;
        }
        match tokio::time::timeout(until.saturating_duration_since(Instant::now()), upload_one(cfg, spool, client, seq)).await {
            Ok(Attempt::Done) => {}
            Ok(Attempt::DeadLetter(_)) => spool.dead_letter(seq, lines),
            _ => break,
        }
    }
    let left = spool.pending_segments();
    if left > 0 {
        tracing::info!(segments = left, "unsent telemetry remains in the spool and is sent on next start");
    }
}

async fn upload_one(cfg: &CloudConfig, spool: &Spool, client: &reqwest::Client, seq: u64) -> Attempt {
    let Some(token) = cfg.token() else {
        spool.stats.note_error("upload_token_unreadable");
        return Attempt::Paused(Duration::from_secs(60));
    };
    let path = spool.dir.join(seg_name(seq));
    let data = match tokio::fs::read(&path).await {
        Ok(d) => d,
        Err(_) => {
            spool.remove_closed(seq);
            return Attempt::Done;
        }
    };
    let (body, encoding) = match cfg.compression {
        Compression::Zstd => match zstd::bulk::compress(&data, 3) {
            Ok(b) => (b, Some("zstd")),
            Err(_) => (data, None),
        },
        Compression::Gzip => {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
            match e.write_all(&data).and_then(|()| e.finish()) {
                Ok(b) => (b, Some("gzip")),
                Err(_) => (data, None),
            }
        }
        Compression::None => (data, None),
    };
    let mut req = client
        .post(&cfg.endpoint)
        .bearer_auth(token)
        .header("content-type", "application/x-ndjson")
        .header("querywake-protocol", format!("{}.{}", PROTOCOL_VERSION.major, PROTOCOL_VERSION.minor))
        .body(body);
    if let Some(enc) = encoding {
        req = req.header("content-encoding", enc);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            // Connection/TLS errors: never log the URL's userinfo or the token.
            let reason = send_error_reason(&e);
            tracing::warn!(timeout = e.is_timeout(), connect = e.is_connect(), reason, "upload failed; will retry");
            spool.stats.note_error("upload_network");
            return Attempt::Retry(Duration::ZERO);
        }
    };
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.min(24 * 3600)));
    let bytes = resp.bytes().await.unwrap_or_default();
    if status.is_success() {
        match serde_json::from_slice::<Ack>(&bytes) {
            Ok(a) if a.committed => {
                if let Some(l) = &a.limits {
                    note_server_limits(l);
                }
                let s = &spool.stats;
                s.uploads_ok.fetch_add(1, Relaxed);
                s.accepted.fetch_add(a.outcome.accepted, Relaxed);
                s.duplicates.fetch_add(a.outcome.duplicates, Relaxed);
                s.conflicts.fetch_add(a.outcome.conflicts, Relaxed);
                s.rejected.fetch_add(a.outcome.rejected, Relaxed);
                s.last_accepted_unix.store(time::OffsetDateTime::now_utc().unix_timestamp(), Relaxed);
                s.note_error("");
                if a.outcome.rejected > 0 || a.outcome.conflicts > 0 {
                    tracing::warn!(
                        rejected = a.outcome.rejected,
                        conflicts = a.outcome.conflicts,
                        "server rejected some batches by policy (see control plane)"
                    );
                }
                spool.remove_closed(seq);
                Attempt::Done
            }
            // A 2xx we cannot interpret is not proof of commit: keep and retry.
            _ => {
                spool.stats.note_error("upload_unrecognized_response");
                Attempt::Retry(Duration::from_secs(30))
            }
        }
    } else {
        let code = serde_json::from_slice::<ErrBody>(&bytes).map(|e| e.error.code).unwrap_or_default();
        match status.as_u16() {
            401 => {
                spool.stats.auth_failures.fetch_add(1, Relaxed);
                spool.stats.note_error("upload_authentication");
                tracing::warn!(
                    category = "upload_authentication",
                    http_status = 401,
                    "Verify the collector credential is active and replace its secret file if needed. Spool retained."
                );
                Attempt::Paused(Duration::from_secs(300))
            }
            403 => {
                // The response can come from a proxy or a mistaken endpoint. Log only recognized codes.
                let (category, next_action) = if code == "collector_unsupported" {
                    ("collector_unsupported", "Install a compatible collector release shown in the console.")
                } else {
                    ("upload_forbidden", "Check the database is active and the collector and signal are enrolled in the console.")
                };
                tracing::warn!(category, next_action, http_status = 403, "upload refused; spool retained");
                spool.stats.note_error(category);
                Attempt::Paused(Duration::from_secs(900))
            }
            400 | 413 | 415 | 422 => Attempt::DeadLetter(match code.as_str() {
                "unsupported_protocol" => "unsupported_protocol",
                "payload_too_large" => "payload_too_large",
                "invalid_batch" => "invalid_batch",
                _ => "bad_request",
            }),
            429 | 503 => {
                let wait = retry_after.unwrap_or(Duration::from_secs(5));
                let category = if status.as_u16() == 429 { "upload_rate_limit" } else { "upload_capacity" };
                tracing::warn!(
                    category,
                    http_status = status.as_u16(),
                    retry_after_seconds = wait.as_secs(),
                    "spool retained; let the collector retry and check service status if this persists"
                );
                spool.stats.note_error(category);
                Attempt::Retry(wait)
            }
            _ => {
                spool.stats.note_error("upload_unexpected_status");
                Attempt::Retry(retry_after.unwrap_or(Duration::ZERO))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_server_can_only_lower_the_statement_row_limit() {
        // Unknown until the first acknowledgement.
        assert_eq!(effective_max_statements(500), 500);
        let ack: Ack = serde_json::from_str(r#"{"committed":true,"outcome":{"accepted":1,"duplicates":0,"conflicts":0,"rejected":0},"limits":{"max_statements_per_batch":200}}"#).unwrap();
        note_server_limits(ack.limits.as_ref().unwrap());
        assert_eq!(effective_max_statements(500), 200, "lowered to the plan limit");
        assert_eq!(effective_max_statements(100), 100, "never raised above the local configuration");
        // Older servers send no limits; invalid values are ignored.
        let old: Ack =
            serde_json::from_str(r#"{"committed":true,"outcome":{"accepted":1,"duplicates":0,"conflicts":0,"rejected":0}}"#).unwrap();
        assert!(old.limits.is_none());
        note_server_limits(&AckLimits { max_statements_per_batch: Some(0), min_interval_s: None, categories_disabled: None });
        assert_eq!(effective_max_statements(500), 200);
    }

    #[test]
    fn the_plan_cadence_only_slows_or_disables_categories() {
        assert_eq!(plan_cadence("locks"), PlanCadence::Configured, "unknown before the first acknowledgement");
        let ack: Ack = serde_json::from_str(
            r#"{"committed":true,"outcome":{"accepted":1,"duplicates":0,"conflicts":0,"rejected":0},
                "limits":{"min_interval_s":{"locks":120,"statements":300},"categories_disabled":["wal"]}}"#,
        )
        .unwrap();
        note_server_limits(ack.limits.as_ref().unwrap());
        assert_eq!(plan_cadence("locks"), PlanCadence::AtLeast(Duration::from_secs(120)));
        assert_eq!(plan_cadence("wal"), PlanCadence::Disabled);
        assert_eq!(plan_cadence("activity"), PlanCadence::Configured);
    }

    /// One-shot TLS server on 127.0.0.1 with the dev certificate
    /// (infrastructure/docker/certs, SAN localhost and 127.0.0.1).
    fn tls_server() -> u16 {
        use rustls_pki_types::pem::PemObject;
        let certs = concat!(env!("CARGO_MANIFEST_DIR"), "/../../infrastructure/docker/certs/server.crt");
        let key = concat!(env!("CARGO_MANIFEST_DIR"), "/../../infrastructure/docker/certs/server.key");
        let chain: Vec<_> = rustls_pki_types::CertificateDer::pem_file_iter(certs).unwrap().map(|c| c.unwrap()).collect();
        let key = rustls_pki_types::PrivateKeyDer::from_pem_file(key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                let Ok(mut tcp) = stream else { continue };
                let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let _ = conn.complete_io(&mut tcp);
            }
        });
        port
    }

    fn tls_cfg(dir: &Path, port: u16, ca: Option<&str>) -> CloudConfig {
        let mut c = cfg(dir, 1 << 20, 1 << 16);
        c.endpoint = format!("https://127.0.0.1:{port}/v1/telemetry");
        c.tls_root_cert = ca.map(|f| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../infrastructure/docker/certs/")).join(f));
        c
    }

    #[tokio::test]
    async fn tls_failures_have_actionable_reasons() {
        let dir = tmp("tls");
        // Private CA not configured: unknown issuer.
        let port = tls_server();
        let client = http_client(&tls_cfg(&dir, port, None)).unwrap();
        let e = client.get(format!("https://127.0.0.1:{port}/")).send().await.unwrap_err();
        assert!(send_error_reason(&e).contains("not signed by a trusted CA"), "{}", send_error_reason(&e));
        // A different CA configured: still unknown issuer.
        let client = http_client(&tls_cfg(&dir, port, Some("wrong-ca.crt"))).unwrap();
        let e = client.get(format!("https://127.0.0.1:{port}/")).send().await.unwrap_err();
        assert!(send_error_reason(&e).contains("not signed by a trusted CA"), "{}", send_error_reason(&e));
        // Plain TCP service that closes or answers non-TLS.
        let plain = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pport = plain.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = plain.accept() {
                use std::io::{Read, Write};
                // Read the ClientHello first: closing with unread input makes
                // Windows send a reset instead of this non-TLS answer.
                let _ = s.read(&mut [0u8; 4096]);
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });
        let client = http_client(&tls_cfg(&dir, pport, None)).unwrap();
        let e = client.get(format!("https://127.0.0.1:{pport}/")).send().await.unwrap_err();
        assert!(send_error_reason(&e).starts_with("TLS:"), "{}", send_error_reason(&e));
        // Nothing listening.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let e = client.get(format!("https://127.0.0.1:{closed}/")).send().await.unwrap_err();
        assert!(send_error_reason(&e).contains("refused") || send_error_reason(&e).contains("connect"), "{}", send_error_reason(&e));
    }

    fn cfg(dir: &Path, max: u64, seg: u64) -> CloudConfig {
        CloudConfig {
            endpoint: "http://127.0.0.1:9/v1/telemetry".into(),
            token_env: Some("QW_TEST_NO_SUCH_TOKEN".into()),
            token_file: None,
            token_value: None,
            spool_dir: dir.to_path_buf(),
            max_spool_bytes: max,
            segment_max_bytes: seg,
            flush_interval: Dur(Duration::from_secs(1)),
            compression: Compression::Zstd,
            tls_root_cert: None,
            request_timeout: Dur(Duration::from_secs(5)),
            max_backoff: Dur(Duration::from_secs(5)),
            max_rejected_bytes: 10_000,
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qw-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[tokio::test]
    async fn spool_is_bounded_and_counts_overflow() {
        let d = tmp("bounded");
        let c = cfg(&d, 8192, 4096);
        let spool = Arc::new(Spool::open(&c, Arc::new(CloudStats::default())).unwrap());
        let mut w = SegmentWriter::new(Arc::clone(&spool), Duration::from_secs(60));
        let line = "x".repeat(999);
        for _ in 0..100 {
            w.append(&line).await;
        }
        w.close().await;
        let on_disk: u64 = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| e.metadata().ok())
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .sum();
        assert!(on_disk <= 8192 + 4096, "spool {on_disk} bytes exceeds cap");
        let s = &spool.stats;
        let kept: u64 = spool.index.lock().unwrap().closed.values().map(|v| v.1).sum();
        assert_eq!(s.spool_overflow_batches.load(Relaxed) + kept, 100, "every batch is either kept or counted as dropped");
        assert!(s.spool_overflow_batches.load(Relaxed) > 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
            for e in std::fs::read_dir(&d).unwrap().filter_map(Result::ok).filter(|e| e.path().is_file()) {
                assert_eq!(e.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn crashed_open_segment_is_recovered_without_partial_line() {
        let d = tmp("recover");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("seg-00000000000000000007.ndjson.open"), b"{\"a\":1}\n{\"a\":2}\n{\"partial").unwrap();
        let c = cfg(&d, 1 << 20, 4096);
        let spool = Spool::open(&c, Arc::new(CloudStats::default())).unwrap();
        assert_eq!(spool.oldest(), Some((7, 2)));
        assert_eq!(spool.stats.spool_corrupt_lines.load(Relaxed), 1);
        assert_eq!(std::fs::read(d.join(seg_name(7))).unwrap(), b"{\"a\":1}\n{\"a\":2}\n");
        assert_eq!(spool.take_seq(), 8, "sequence continues after recovery");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn waiting_uploader_reports_its_next_attempt() {
        let d = tmp("next-attempt");
        let c = cfg(&d, 1 << 20, 4096);
        let spool = Arc::new(Spool::open(&c, Arc::new(CloudStats::default())).unwrap());
        let mut w = SegmentWriter::new(Arc::clone(&spool), Duration::from_secs(60));
        w.append("{\"a\":1}").await;
        w.close().await;
        assert_eq!(spool.stats.next_attempt_unix.load(Relaxed), 0);
        // No readable token: the uploader pauses instead of uploading.
        let cancel = CancellationToken::new();
        let task = tokio::spawn(upload_loop(c.clone(), Arc::clone(&spool), http_client(&c).unwrap(), cancel.clone()));
        let before = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut next = 0;
        for _ in 0..100 {
            next = spool.stats.next_attempt_unix.load(Relaxed);
            if next > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(next >= before + 59, "a 60 s pause is reported as the next attempt, got {next} at {before}");
        assert_eq!(spool.pending_segments(), 1, "nothing is lost while waiting");
        cancel.cancel();
        task.await.unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn endpoint_must_be_https_except_loopback() {
        let d = tmp("cfg");
        let mut c = cfg(&d, 1 << 20, 4096);
        assert!(c.validate().is_ok());
        c.endpoint = "http://ingest.example.com/v1/telemetry".into();
        assert!(c.validate().is_err());
        c.endpoint = "http://[::1]:8080/v1/telemetry".into();
        assert!(c.validate().is_ok());
        c.endpoint = "https://operator@ingest.example.com/v1/telemetry".into();
        assert!(c.validate().is_err());
        c.endpoint = "https://ingest.querywake.dev/v1/telemetry".into();
        assert!(c.validate().is_ok());
    }
}
