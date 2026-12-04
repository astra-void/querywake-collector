//! `querywake` — PostgreSQL performance telemetry collector.

use querywake_collector::{config, export, runtime};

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
    },
    /// Connect once, discover capabilities and print them as JSON.
    Probe {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Forward authorized passive PostgreSQL plan captures.
    Plan {
        #[command(subcommand)]
        action: PlanAction,
    },
    /// Project native PostgreSQL JSON logs from explicitly supplied local regular files.
    #[cfg(unix)]
    Logs {
        #[arg(short, long)]
        config: PathBuf,
        /// Count signals locally, starting at byte zero, without advancing upload checkpoints.
        #[arg(long)]
        inspect: bool,
        /// One to eight retained segments from the configured cluster, oldest first.
        #[arg(required = true, num_args = 1..=8)]
        files: Vec<PathBuf>,
    },
    /// Validate NDJSON telemetry files against the protocol.
    Validate {
        #[arg(required = true)]
        input: Vec<PathBuf>,
    },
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
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if format == "json" {
        builder.json().init();
    } else {
        builder.init();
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
            Command::Collect { config, duration_secs } => collect(&config, duration_secs).await,
            Command::Probe { config } => probe(&config).await,
            Command::Plan { action } => plan(action).await,
            #[cfg(unix)]
            Command::Logs { config, inspect, files } => querywake_collector::log_capture::run(&config, &files, inspect).await,
            Command::Validate { input } => validate(&input),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            ExitCode::FAILURE
        }
    }
}

type AnyError = Box<dyn std::error::Error + Send + Sync>;

fn instance_id() -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mixed = (nanos as u64) ^ querywake_postgres::backoff::entropy_seed().rotate_left(17);
    format!("{mixed:016x}")
}

async fn collect(config_path: &std::path::Path, duration_secs: Option<u64>) -> Result<(), AnyError> {
    let cfg = Config::load(config_path)?;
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

    match duration_secs {
        Some(s) => tokio::select! {
            () = wait_for_signal() => {}
            () = wall_clock_deadline(std::time::Duration::from_secs(s)) => {}
        },
        None => wait_for_signal().await,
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
    let out = serde_json::json!({
        "capabilities": caps.report,
        "statement_window_metrics": querywake_protocol::statement_metrics::WINDOW_METRICS,
        "engine_capabilities": querywake_protocol::engine::postgres_capabilities(&caps.report),
        "postmaster_start_time": epoch.postmaster_start.to_string(),
        "system_identifier_available": epoch.system_identifier.is_some(),
        "pgss_dealloc": epoch.pgss_dealloc,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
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
}
