//! `querywake` — PostgreSQL performance telemetry collector.

use querywake_collector::{availability_gate, config, export, runtime};

use clap::{Parser, Subcommand};
use config::Config;
use querywake_protocol::codec::decode_line;
use querywake_protocol::{Category, CollectorIdentity};
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

mod stream;

#[derive(Parser, Debug)]
#[command(name = "querywake", version, about = "Querywake PostgreSQL statistics collector")]
struct Cli {
    /// Log format.
    #[arg(long, global = true, default_value = "text", value_parser = ["text", "json"])]
    log_format: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the collector until SIGINT/SIGTERM.
    Collect {
        #[arg(long, short)]
        config: PathBuf,
        /// Stop after this many wall-clock seconds (for benchmarks and tests);
        /// SIGINT/SIGTERM still stop it earlier.
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Optional customer-local availability lease; never connects without fresh active evidence.
        #[arg(long)]
        active_lease_file: Option<PathBuf>,
    },
    /// Host and container observability (Linux; opt-in, docs/host.md).
    #[cfg(unix)]
    Host {
        #[arg(long, short)]
        config: PathBuf,
        /// Print reports as JSON lines instead of uploading them.
        #[arg(long)]
        inspect: bool,
        /// Stop after this many reports (verification and tests).
        #[arg(long)]
        count: Option<u64>,
    },
    /// Connect once, discover capabilities and print them as JSON.
    ///
    /// Exit status: 0 ready, 1 could not connect or check (the log names the
    /// category), 3 connected but `"diagnostics"` is not empty.
    Probe {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Forward authorized passive PostgreSQL plan captures.
    Plan {
        #[command(subcommand)]
        action: PlanAction,
    },
    /// Project native PostgreSQL logs from explicitly supplied local regular files.
    #[cfg(unix)]
    Logs {
        #[arg(short, long)]
        config: PathBuf,
        /// Count signals locally, starting at byte zero, without advancing upload checkpoints.
        #[arg(long)]
        inspect: bool,
        /// Collect optional qw_provenance summaries for an authorized source.
        #[arg(long)]
        provenance: bool,
        /// File format. CSV and text require the documented verbose native profile.
        #[arg(long, value_enum, default_value_t = PgLogFormat::Jsonlog)]
        format: PgLogFormat,
        /// One to eight retained segments from the configured cluster, oldest first.
        #[arg(required = true, num_args = 1..=8)]
        files: Vec<PathBuf>,
    },
    /// Forward opt-in application or exported journal/container/syslog records.
    #[cfg(unix)]
    LogForward {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long)]
        source_config: PathBuf,
        #[arg(long, conflicts_with = "watch")]
        inspect: bool,
        #[arg(long)]
        watch: bool,
        /// Paths must remain available across restarts; include uncompressed rotated segments.
        #[arg(required = true, num_args = 1..=8)]
        files: Vec<PathBuf>,
    },
    /// Validate NDJSON telemetry files against the protocol.
    Validate {
        #[arg(required = true)]
        input: Vec<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum PgLogFormat {
    Jsonlog,
    Csvlog,
    Text,
}
impl From<PgLogFormat> for querywake_protocol::observability::NativeLogFormat {
    fn from(v: PgLogFormat) -> Self {
        match v {
            PgLogFormat::Jsonlog => Self::Jsonlog,
            PgLogFormat::Csvlog => Self::Csvlog,
            PgLogFormat::Text => Self::Text,
        }
    }
}

#[derive(Subcommand, Debug)]
enum PlanAction {
    /// Accept native PostgreSQL JSON log records on stdin from a trusted local shipper.
    Capture {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long, default_value_t = 65536)]
        max_plan_bytes: usize,
        /// Deterministic local sampling per thousand already logged executions.
        #[arg(long, default_value_t = 1000)]
        sample_per_thousand: u16,
        #[arg(long, default_value_t = 1)]
        max_per_minute: u8,
        /// Count selected records and encoded bytes locally without transmission.
        #[arg(long)]
        inspect: bool,
    },
}

async fn plan(action: PlanAction) -> Result<(), AnyError> {
    match action {
        PlanAction::Capture { config, max_plan_bytes, sample_per_thousand, max_per_minute, inspect } => {
            querywake_collector::plan_capture::run(&config, max_plan_bytes, sample_per_thousand, max_per_minute, inspect).await
        }
    }
}

fn init_tracing(format: &str) {
    let filter =
        tracing_subscriber::EnvFilter::try_from_env("QUERYWAKE_LOG").unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    // Driver output can contain untrusted PostgreSQL notices and query text.
    let no_driver = tracing_subscriber::filter::filter_fn(|meta| !meta.target().starts_with("sqlx"));
    let registry = tracing_subscriber::registry().with(filter);
    let layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    if format == "json" {
        registry.with(layer.json().with_filter(no_driver)).init();
    } else {
        registry.with(layer.with_filter(no_driver)).init();
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("failed to start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match cli.command {
            Command::Collect { config, duration_secs, active_lease_file } => {
                collect(&config, duration_secs, active_lease_file.as_deref()).await
            }
            Command::Probe { config } => probe(&config).await,
            #[cfg(unix)]
            Command::Host { config, inspect, count } => host(&config, inspect, count).await,
            Command::Plan { action } => plan(action).await,
            #[cfg(unix)]
            Command::Logs { config, inspect, provenance, format, files } => {
                querywake_collector::log_capture::run(&config, &files, inspect, provenance, format.into()).await
            }
            #[cfg(unix)]
            Command::LogForward { config, source_config, inspect, watch, files } => {
                querywake_collector::log_capture::forward::run(&config, &source_config, &files, inspect, watch).await
            }
            Command::Validate { input } => validate(&input),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.is::<ProbeDiagnostics>() => {
            tracing::warn!("{e}");
            ExitCode::from(PROBE_DIAGNOSTICS_EXIT)
        }
        Err(e) => {
            if let Some(pg) = e.downcast_ref::<querywake_postgres::PgError>() {
                report_postgres_failure(pg);
            } else {
                tracing::error!(error = %e, "fatal");
            }
            ExitCode::FAILURE
        }
    }
}

type AnyError = Box<dyn std::error::Error + Send + Sync>;

/// `probe` connected, but the setup cannot collect as configured. Distinct from
/// 1 (could not connect or check) and 2 (command-line usage).
const PROBE_DIAGNOSTICS_EXIT: u8 = 3;

#[derive(Debug)]
struct ProbeDiagnostics(usize);

impl std::fmt::Display for ProbeDiagnostics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "probe found {} diagnostic(s); fix each \"diagnostics\" entry in the output, then rerun probe", self.0)
    }
}

impl std::error::Error for ProbeDiagnostics {}

fn report_postgres_failure(error: &querywake_postgres::PgError) {
    use querywake_postgres::PgError;
    let (category, next_action) = match error {
        PgError::Database { sqlstate } if sqlstate.starts_with("28") => (
            "postgres_authentication",
            "Check the monitoring role, database password and provider-specific username in the configured secret.",
        ),
        PgError::Database { sqlstate } if sqlstate == "42501" => {
            ("postgres_permissions", "Ask the database administrator to verify CONNECT and the provider's documented statistics grant.")
        }
        PgError::Database { sqlstate } if sqlstate == "53300" => {
            ("postgres_capacity", "Check available provider connections and reduce concurrent collectors before retrying.")
        }
        PgError::Tls(m) if m == querywake_postgres::ROOT_CERT_UNREADABLE => {
            ("postgres_tls", "Check that tls_root_cert names a PEM file the collector's user can read.")
        }
        PgError::Tls(_) => ("postgres_tls", "Check the endpoint hostname and CA from this host. Keep certificate verification enabled."),
        PgError::Config(_) => ("postgres_configuration", "Check the configured PostgreSQL secret source and connection options."),
        PgError::Decode { .. } | PgError::Value(_) => {
            ("postgres_data_quality", "Check the supported server major and report the failing capability to support.")
        }
        _ => (
            "postgres_connectivity",
            "Check the database name, private DNS, port and reachability from the collector host, then rerun probe.",
        ),
    };
    tracing::error!(category, next_action, sqlstate = error.sqlstate(), "PostgreSQL check failed");
}

#[cfg(unix)]
async fn host(config_path: &std::path::Path, inspect: bool, count: Option<u64>) -> Result<(), AnyError> {
    let cfg = Config::load(config_path)?;
    let identity =
        CollectorIdentity { collector_id: cfg.collector_id.clone(), instance_id: instance_id(), version: env!("CARGO_PKG_VERSION").into() };
    let stop = CancellationToken::new();
    let s = stop.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        s.cancel();
    });
    querywake_collector::host::run(&cfg, identity, inspect, count, stop).await.map_err(Into::into)
}

fn instance_id() -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mixed = (nanos as u64) ^ querywake_postgres::backoff::entropy_seed().rotate_left(17);
    format!("{mixed:016x}")
}

async fn collect(config_path: &std::path::Path, duration_secs: Option<u64>, lease_file: Option<&std::path::Path>) -> Result<(), AnyError> {
    let cfg = Config::load(config_path)?;
    let stop = CancellationToken::new();
    let signal_stop = stop.clone();
    let overall_duration = lease_file.and(duration_secs);
    let watcher = tokio::spawn(async move {
        match overall_duration {
            Some(s) => tokio::select! {
                () = wait_for_signal() => {}
                () = wall_clock_deadline(std::time::Duration::from_secs(s)) => {}
            },
            None => wait_for_signal().await,
        }
        signal_stop.cancel();
    });
    let result = if let Some(file) = lease_file {
        let mut last_state = None;
        loop {
            if stop.is_cancelled() {
                break Ok(());
            }
            let state = availability_gate::read(file, &cfg.target.name);
            if Some(state) != last_state {
                tracing::info!(state = ?state, "collector availability gate");
                last_state = Some(state);
            }
            let delay = if state == availability_gate::ComputeState::Active {
                // Reload connection credentials for each burst; ordinary
                // entitlement and ingestion checks still apply.
                let burst_cfg = match Config::load(config_path) {
                    Ok(cfg) => cfg,
                    Err(e) => break Err(e.into()),
                };
                let cooldown = burst_cfg.availability.cooldown.0;
                if let Err(e) = collect_window(burst_cfg, &stop, Some(file), None).await {
                    break Err(e);
                }
                cooldown
            } else {
                availability_gate::REFRESH
            };
            tokio::select! {
                () = stop.cancelled() => break Ok(()),
                () = tokio::time::sleep(delay) => {}
            }
        }
    } else {
        collect_window(cfg, &stop, None, duration_secs).await
    };
    watcher.abort();
    result
}

async fn collect_window(
    cfg: Config,
    stop: &CancellationToken,
    lease: Option<&std::path::Path>,
    duration_secs: Option<u64>,
) -> Result<(), AnyError> {
    if let Some(file) = lease
        && availability_gate::read(file, &cfg.target.name) != availability_gate::ComputeState::Active
    {
        return Ok(());
    }
    let conn_cfg = cfg.connection()?;
    let client = querywake_postgres::PgClient::new(&conn_cfg)?;
    // Outputs: local NDJSON and/or the cloud spool + uploader.
    let cloud_stats = Arc::new(querywake_collector::cloud::CloudStats::default());
    let mut cloud = None;
    let mut outputs = export::Outputs::default();
    if let Some(o) = &cfg.output {
        outputs.file = Some((o.path.clone(), o.max_file_bytes, o.max_files));
    }
    if let Some(cc) = &cfg.cloud {
        let spool = Arc::new(querywake_collector::cloud::Spool::open(cc, Arc::clone(&cloud_stats))?);
        let client = querywake_collector::cloud::http_client(cc)?;
        outputs.spool = Some(querywake_collector::cloud::SegmentWriter::new(Arc::clone(&spool), cc.flush_interval.0));
        tracing::info!(pending_segments = spool.pending_segments(), "cloud export enabled");
        cloud = Some((cc.clone(), spool, client));
    }
    let capacity = cfg.output.as_ref().map_or(cfg.channel_capacity, |o| o.channel_capacity);
    let (exporter, writer) = export::start_outputs(outputs, capacity).await?;
    let upload_cancel = CancellationToken::new();
    let uploader = cloud.as_ref().map(|(cc, spool, client)| {
        tokio::spawn(querywake_collector::cloud::upload_loop(cc.clone(), Arc::clone(spool), client.clone(), upload_cancel.clone()))
    });
    let identity = CollectorIdentity {
        collector_id: cfg.collector_id.clone(),
        instance_id: instance_id(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };
    tracing::info!(collector_id = %identity.collector_id, instance_id = %identity.instance_id, endpoint = client.endpoint(), tls = ?conn_cfg.effective_tls_mode(), "starting collector");
    let shutdown_timeout = cfg.shutdown_timeout.0;
    let shared = runtime::Shared::new(cfg, client.clone(), identity, exporter);
    let cancel = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(runtime::supervise(Arc::clone(&shared), cancel.clone()));
    tasks.spawn(runtime::health_log(Arc::clone(&shared), std::time::Duration::from_secs(60), cancel.clone()));
    for c in Category::ALL {
        if c != Category::Capabilities && shared.cfg.sampling.schedule(c).enabled {
            tasks.spawn(runtime::run_category(Arc::clone(&shared), c, cancel.clone()));
        }
    }

    let gate = async {
        if let Some(file) = lease {
            tokio::select! {
                () = availability_gate::until_inactive(file, &shared.cfg.target.name) => {}
                () = wall_clock_deadline(shared.cfg.availability.max_burst.0) => {}
            }
        } else if let Some(s) = duration_secs {
            wall_clock_deadline(std::time::Duration::from_secs(s)).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = stop.cancelled() => {}
        () = gate => {}
    }
    tracing::info!("shutting down");
    cancel.cancel();
    let drained = tokio::time::timeout(shutdown_timeout, async {
        while let Some(r) = tasks.join_next().await {
            if let Err(e) = r {
                tracing::error!(error = %e, "task failed");
            }
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!("tasks did not stop within shutdown timeout; aborting");
        tasks.abort_all();
    }
    let stats = Arc::clone(&shared.exporter.stats);
    for (c, s) in &shared.stats {
        use std::sync::atomic::Ordering::Relaxed;
        let (ok, failed, skipped, late) =
            (s.ok.load(Relaxed), s.failed.load(Relaxed), s.skipped.load(Relaxed), s.deadline_exceeded.load(Relaxed));
        if ok.saturating_add(failed).saturating_add(skipped).saturating_add(late) > 0 {
            tracing::info!(category = c.as_str(), ok, failed, skipped, deadline_exceeded = late, "category summary");
        }
    }
    // Dropping the last sender lets the writer drain and exit.
    drop(shared);
    if tokio::time::timeout(shutdown_timeout, writer).await.is_err() {
        tracing::warn!("writer did not drain within shutdown timeout");
    }
    // sqlx waits for every checked-out session; never let that hold the exit.
    if tokio::time::timeout(shutdown_timeout, client.close()).await.is_err() {
        tracing::warn!("monitoring sessions did not close within shutdown timeout");
    }
    // Stop the uploader after its current request, then one bounded final
    // pass; anything left stays on disk for the next start.
    upload_cancel.cancel();
    if let Some(u) = uploader {
        let _ = tokio::time::timeout(shutdown_timeout, u).await;
    }
    if let Some((cc, spool, http)) = &cloud {
        querywake_collector::cloud::drain(cc, spool, http, shutdown_timeout).await;
    }
    use std::sync::atomic::Ordering::Relaxed;
    if cloud.is_some() {
        let c = &cloud_stats;
        tracing::info!(
            spooled = c.spooled_batches.load(Relaxed),
            accepted = c.accepted.load(Relaxed),
            duplicates = c.duplicates.load(Relaxed),
            conflicts = c.conflicts.load(Relaxed),
            rejected = c.rejected.load(Relaxed),
            overflow_dropped = c.spool_overflow_batches.load(Relaxed),
            dead_lettered = c.dead_lettered_batches.load(Relaxed),
            write_errors = c.spool_write_errors.load(Relaxed),
            spool_bytes = c.spool_bytes.load(Relaxed),
            "cloud export summary"
        );
    }
    tracing::info!(
        batches_written = stats.written.load(Relaxed),
        bytes_written = stats.bytes.load(Relaxed),
        dropped = stats.dropped_backpressure.load(Relaxed),
        encode_errors = stats.encode_errors.load(Relaxed),
        "stopped"
    );
    Ok(())
}

/// Waits until `after` has passed on the wall clock. Tokio timers run on the
/// monotonic clock, which stops while the host sleeps (macOS and Linux
/// suspend), so a plain `sleep(duration)` overran bounded runs by the time the
/// machine was asleep. Re-checking the wall clock every few seconds bounds the
/// overrun to one check after wake-up.
async fn wall_clock_deadline(after: std::time::Duration) {
    // A deadline past the clock's range never arrives; the run then ends on a signal.
    let Some(until) = std::time::SystemTime::now().checked_add(after) else { return std::future::pending().await };
    loop {
        let Ok(left) = until.duration_since(std::time::SystemTime::now()) else { return };
        tokio::time::sleep(left.min(std::time::Duration::from_secs(5))).await;
    }
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn probe(config_path: &std::path::Path) -> Result<(), AnyError> {
    let cfg = Config::load(config_path)?;
    let client = querywake_postgres::PgClient::new(&cfg.connection()?)?;
    let mut conn = client.acquire().await?;
    let mut caps = querywake_postgres::discover(&mut conn).await?;
    runtime::set_collection(&mut caps.report, &cfg, querywake_protocol::engine::ConnectionMode::Collector);
    let epoch = querywake_postgres::sources::read_epoch(&mut conn, &caps).await?;
    drop(conn);
    client.close().await;
    let diagnostics = probe_diagnostics(&caps.report);
    let out = serde_json::json!({
        "capabilities": caps.report,
        "diagnostics": diagnostics,
        "statement_window_metrics": querywake_protocol::statement_metrics::WINDOW_METRICS,
        "engine_capabilities": querywake_protocol::engine::postgres_capabilities(&caps.report),
        "postmaster_start_time": epoch.postmaster_start.to_string(),
        "system_identifier_available": epoch.system_identifier.is_some(),
        "pgss_dealloc": epoch.pgss_dealloc,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    if diagnostics.is_empty() { Ok(()) } else { Err(ProbeDiagnostics(diagnostics.len()).into()) }
}

/// Everything probe can see that would stop collection working as configured.
fn probe_diagnostics(report: &querywake_protocol::capability::CapabilityReport) -> Vec<serde_json::Value> {
    use querywake_protocol::capability::ExtensionState;
    use querywake_protocol::postgres_version::{MajorSupport, OLDEST_SUPPORTED_MAJOR, support};
    let mut diagnostics = Vec::new();
    if support(report.server_version_num) == MajorSupport::Unsupported {
        diagnostics.push(serde_json::json!({"category": "unsupported_postgres_version", "evidence": "server_version_num", "next_action": format!("Upgrade to PostgreSQL {OLDEST_SUPPORTED_MAJOR} or later; statement collection does not work on older majors.")}));
    }
    let statement_diagnostic = match report.pg_stat_statements {
        ExtensionState::NotInstalled => {
            Some(("extension_missing", "Ask an administrator to create pg_stat_statements in the monitored database."))
        }
        ExtensionState::InstalledNotLoaded { .. } => Some((
            "extension_not_loaded",
            "Ask an administrator to check shared_preload_libraries and the provider's restart requirements.",
        )),
        ExtensionState::Unknown { .. } => {
            Some(("extension_unverified", "Check access to the pg_stat_statements schema and view, then rerun probe."))
        }
        ExtensionState::Ready { .. } => None,
    };
    if let Some((category, next_action)) = statement_diagnostic {
        diagnostics.push(serde_json::json!({"category": category, "evidence": "pg_stat_statements", "next_action": next_action}));
    }
    if report.role.is_superuser || !report.role.pg_read_all_stats {
        diagnostics.push(serde_json::json!({"category": "monitoring_role", "evidence": "role privileges", "next_action": "Use a dedicated non-superuser monitoring role with the provider's documented statistics grant."}));
    }
    diagnostics
}

fn read_batches(paths: &[PathBuf]) -> Result<(Vec<querywake_protocol::Batch>, usize), AnyError> {
    let mut batches = Vec::new();
    let mut invalid = 0usize;
    for p in paths {
        let f = std::fs::File::open(p)?;
        for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            match decode_line(&line) {
                Ok(b) => batches.push(b),
                Err(e) => {
                    invalid = invalid.saturating_add(1);
                    tracing::warn!(file = %p.display(), line = i.saturating_add(1), error = %e, "invalid batch");
                }
            }
        }
    }
    Ok((batches, invalid))
}

fn validate(paths: &[PathBuf]) -> Result<(), AnyError> {
    let (batches, invalid) = read_batches(paths)?;
    let report = stream::check_stream(&batches);
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "valid": batches.len(), "invalid": invalid, "stream": report }))?);
    if invalid > 0 {
        return Err(format!("{invalid} invalid lines").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use querywake_protocol::capability::{CapabilityReport, ExtensionState, RolePrivileges};
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn wall_clock_deadline_returns_at_the_deadline() {
        let t = Instant::now();
        super::wall_clock_deadline(Duration::ZERO).await;
        assert!(t.elapsed() < Duration::from_millis(50), "a zero deadline returns at once");
        super::wall_clock_deadline(Duration::from_millis(300)).await;
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(290) && e < Duration::from_secs(2), "{e:?}");
    }

    fn report(server_version_num: u32, pgss: ExtensionState, pg_read_all_stats: bool) -> CapabilityReport {
        CapabilityReport {
            collection: None,
            server_version_num,
            server_version: String::new(),
            in_recovery: false,
            role: RolePrivileges {
                is_superuser: false,
                pg_monitor: pg_read_all_stats,
                pg_read_all_stats,
                pg_read_all_settings: pg_read_all_stats,
                pg_stat_scan_tables: pg_read_all_stats,
                session_read_only: true,
            },
            pg_stat_statements: pgss,
            settings: Vec::new(),
            sources: Vec::new(),
            fingerprint: String::new(),
        }
    }

    fn categories(r: &CapabilityReport) -> Vec<String> {
        super::probe_diagnostics(r).iter().filter_map(|d| d["category"].as_str().map(str::to_string)).collect()
    }

    #[test]
    fn probe_flags_what_stops_collection() {
        let ready = || ExtensionState::Ready { version: "1.11".into() };
        assert!(categories(&report(170_004, ready(), true)).is_empty(), "a supported setup has no diagnostics");
        assert!(categories(&report(140_000, ready(), true)).is_empty(), "14 is the oldest supported major");
        assert_eq!(categories(&report(130_023, ready(), true)), ["unsupported_postgres_version"]);
        assert_eq!(categories(&report(170_004, ExtensionState::NotInstalled, true)), ["extension_missing"]);
        assert_eq!(
            categories(&report(170_004, ExtensionState::InstalledNotLoaded { version: "1.11".into() }, true)),
            ["extension_not_loaded"]
        );
        assert_eq!(categories(&report(170_004, ready(), false)), ["monitoring_role"]);
        let mut superuser = report(170_004, ready(), true);
        superuser.role.is_superuser = true;
        assert_eq!(categories(&superuser), ["monitoring_role"]);
    }

    #[test]
    fn probe_diagnostics_have_their_own_exit_status() {
        let e: super::AnyError = super::ProbeDiagnostics(2).into();
        assert!(e.is::<super::ProbeDiagnostics>());
        // Documented in `probe --help` and the public README; 1 and 2 are taken (failure, clap usage).
        assert_eq!(super::PROBE_DIAGNOSTICS_EXIT, 3);
    }
}
