//! Collector runtime: connection supervision, independent per-category
//! schedules, bounded concurrency, deadlines, backpressure and shutdown.
//!
//! Invariants:
//! * Each category runs in its own task and never overlaps itself: a cycle
//!   that overruns causes the following ticks to be skipped (and reported as
//!   `MissedCycles`), not queued.
//! * At most `max_concurrency` categories collect at once (semaphore).
//! * Every collection has a hard deadline; the server-side
//!   `statement_timeout` is expected to fire first.
//! * The export queue is bounded; a full queue drops the batch after a
//!   deadline and counts it (visible as a sequence gap downstream).
//! * Retries are rate-limited by exponential backoff with jitter; an episode
//!   of retries is bounded, after which the supervisor cools down.
//! * A category whose collection times out or costs more than 5% of its
//!   interval is collected less often ([`Stretch`]) until it is cheap again.
//!   The skipped cycles are reported as `MissedCycles`, never hidden.

use crate::categories::{Collected, Worker};
use crate::config::Config;
use crate::export::Exporter;
use crate::schedule_state::ScheduleState;
use querywake_postgres::backoff::{Backoff, entropy_seed};
use querywake_postgres::sources::read_epoch;
use querywake_postgres::{Capabilities, PgClient, discover};
use querywake_protocol::capability::FieldAvailability;
use querywake_protocol::{Batch, Category, CollectorIdentity, DataQuality, PROTOCOL_VERSION, Payload, QualityFlag, SourceIdentity};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

/// Per-category counters for health reporting.
#[derive(Debug, Default)]
pub struct CategoryStats {
    pub ok: AtomicU64,
    pub failed: AtomicU64,
    pub skipped: AtomicU64,
    pub deadline_exceeded: AtomicU64,
    pub last_duration_us: AtomicU64,
    /// Unix seconds of the last successful collection (0 = none yet).
    pub last_ok_unix: AtomicI64,
    /// Current interval multiplier (1 = configured cadence).
    pub stretch: AtomicU64,
}

/// Load shedding for one category. An expensive collection doubles the
/// effective interval, up to 8x. Three cheap collections in a row halve it, one
/// step at a time, so recovery never produces a catch-up burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stretch {
    factor: u32,
    cheap: u8,
}

impl Default for Stretch {
    fn default() -> Self {
        Stretch { factor: 1, cheap: 0 }
    }
}

impl Stretch {
    pub const MAX: u32 = 8;

    /// A collection is expensive when it timed out or used more than 5% of its interval.
    pub fn is_expensive(timed_out: bool, duration: Duration, period: Duration) -> bool {
        timed_out || duration.saturating_mul(20) > period
    }

    /// Records one outcome and returns how many following cycles to skip.
    pub fn observe(&mut self, expensive: bool) -> u32 {
        if expensive {
            self.factor = self.factor.saturating_mul(2).min(Self::MAX);
            self.cheap = 0;
        } else if self.factor > 1 {
            self.cheap = self.cheap.saturating_add(1);
            if self.cheap >= 3 {
                self.factor = (self.factor >> 1).max(1);
                self.cheap = 0;
            }
        }
        self.factor.saturating_sub(1)
    }

    pub fn factor(self) -> u32 {
        self.factor
    }
}

#[derive(Debug)]
pub struct Shared {
    pub cfg: Config,
    mode: querywake_protocol::engine::ConnectionMode,
    pub client: PgClient,
    pub identity: CollectorIdentity,
    pub exporter: Exporter,
    sequence: AtomicU64,
    caps_tx: watch::Sender<Option<Arc<Capabilities>>>,
    connected: AtomicBool,
    reconnect: Notify,
    /// `PgClient::session_replacements` at the last capabilities emission.
    replacements_seen: AtomicU64,
    semaphore: Semaphore,
    pub stats: Vec<(Category, CategoryStats)>,
    /// Last collection per category, kept across restarts (spool directory).
    schedule: ScheduleState,
}

impl Shared {
    pub fn new(cfg: Config, client: PgClient, identity: CollectorIdentity, exporter: Exporter) -> Arc<Self> {
        Self::with_mode(cfg, client, identity, exporter, querywake_protocol::engine::ConnectionMode::Collector)
    }

    pub fn with_mode(
        cfg: Config,
        client: PgClient,
        identity: CollectorIdentity,
        exporter: Exporter,
        mode: querywake_protocol::engine::ConnectionMode,
    ) -> Arc<Self> {
        let permits = usize::try_from(cfg.sampling.max_concurrency).unwrap_or(1);
        let (caps_tx, _) = watch::channel(None);
        let schedule = ScheduleState::load(cfg.cloud.as_ref().map(|c| c.spool_dir.as_path()));
        Arc::new(Shared {
            cfg,
            mode,
            client,
            identity,
            exporter,
            sequence: AtomicU64::new(0),
            caps_tx,
            connected: AtomicBool::new(false),
            reconnect: Notify::new(),
            replacements_seen: AtomicU64::new(0),
            semaphore: Semaphore::new(permits),
            stats: Category::ALL.iter().map(|c| (*c, CategoryStats::default())).collect(),
            schedule,
        })
    }

    fn stats(&self, c: Category) -> Option<&CategoryStats> {
        self.stats.iter().find(|(k, _)| *k == c).map(|(_, s)| s)
    }

    fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// A session was replaced without any error reaching a caller (the pool
    /// discards a terminated idle session on its pre-acquire ping). Treat it as
    /// a reconnect so capabilities are re-discovered and re-emitted.
    fn note_session_replacements(&self) {
        if self.client.session_replacements() > self.replacements_seen.load(Ordering::Acquire) {
            self.reconnect.notify_one();
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    fn connection_lost(&self) {
        if self.connected.swap(false, Ordering::AcqRel) {
            tracing::warn!(endpoint = self.client.endpoint(), "connection lost; samplers paused until reconnected");
        }
        self.reconnect.notify_one();
    }

    fn source_identity(&self, e: &querywake_postgres::sources::EpochRead) -> SourceIdentity {
        SourceIdentity {
            target: self.cfg.target.name.clone(),
            system_identifier: e.system_identifier.map(|v| v.to_string()),
            database_oid: e.database_oid,
            database_name: self.cfg.privacy.include_object_names.then(|| e.database_name.clone()),
            server_version_num: e.server_version_num,
            postmaster_start_time: e.postmaster_start,
            in_recovery: e.in_recovery,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_batch(
        &self,
        epoch: &querywake_postgres::sources::EpochRead,
        caps: &Capabilities,
        availability: Vec<FieldAvailability>,
        quality: DataQuality,
        payload: Payload,
        collector_time: OffsetDateTime,
        duration: Duration,
    ) -> Batch {
        let sequence = self.next_sequence();
        Batch {
            protocol_version: PROTOCOL_VERSION,
            batch_id: Batch::make_batch_id(&self.identity.instance_id, sequence),
            collector: self.identity.clone(),
            sequence,
            source: self.source_identity(epoch),
            collected_at: epoch.sampled_at,
            collector_time,
            collection_duration_us: u64::try_from(duration.as_micros()).unwrap_or(u64::MAX),
            capabilities_fingerprint: caps.report.fingerprint.clone(),
            availability,
            quality,
            payload,
        }
    }
}

pub fn set_collection(report: &mut querywake_protocol::CapabilityReport, cfg: &Config, mode: querywake_protocol::engine::ConnectionMode) {
    report.collection = Some(querywake_protocol::engine::CollectionContext {
        mode,
        enabled: Category::ALL.into_iter().filter(|c| cfg.sampling.schedule(*c).enabled).collect(),
    });
    report.fingerprint = querywake_postgres::capabilities::fingerprint(report);
}

/// Discovers capabilities (with bounded, jittered retries), emits capability
/// batches on (re)connect and on change, and refreshes periodically.
pub async fn supervise(shared: Arc<Shared>, cancel: CancellationToken) {
    let refresh = shared.cfg.sampling.capabilities.interval.0;
    let mut backoff = Backoff::new(Duration::from_millis(250), Duration::from_secs(30), 8, entropy_seed());
    let mut last_fingerprint: Option<String> = None;
    loop {
        let started = Instant::now();
        let collector_time = OffsetDateTime::now_utc();
        let attempt = async {
            let mut conn = shared.client.acquire().await?;
            let mut caps = discover(&mut conn).await?;
            set_collection(&mut caps.report, &shared.cfg, shared.mode);
            let epoch = read_epoch(&mut conn, &caps).await?;
            if shared.mode == querywake_protocol::engine::ConnectionMode::Hosted && !epoch.session_safe {
                return Err(querywake_postgres::PgError::Connection("monitoring session settings changed".into()));
            }
            Ok::<_, querywake_postgres::PgError>((caps, epoch))
        };
        let result = tokio::select! {
            () = cancel.cancelled() => return,
            r = tokio::time::timeout(shared.cfg.target.connect_timeout.0.saturating_mul(2), attempt) => r,
        };
        match result {
            Ok(Ok((caps, epoch))) => {
                let was_connected = shared.connected.swap(true, Ordering::AcqRel);
                let changed = last_fingerprint.as_deref() != Some(caps.report.fingerprint.as_str());
                let replacements = shared.client.session_replacements();
                let replaced = replacements > shared.replacements_seen.swap(replacements, Ordering::AcqRel);
                if replaced && was_connected {
                    tracing::info!("monitoring session replaced; capabilities re-discovered");
                }
                if !was_connected || changed || replaced {
                    if !was_connected {
                        tracing::info!(
                            endpoint = if shared.mode == querywake_protocol::engine::ConnectionMode::Collector { shared.client.endpoint() } else { "<hosted>" },
                            server_version = caps.report.server_version_num,
                            pg_stat_statements = ?caps.report.pg_stat_statements,
                            pg_monitor = caps.report.role.pg_monitor,
                            read_only = caps.report.role.session_read_only,
                            "connected; capabilities discovered"
                        );
                        if caps.report.role.is_superuser {
                            tracing::warn!("monitoring role is a superuser; a least-privilege role with pg_monitor is recommended");
                        }
                        if !caps.report.role.session_read_only {
                            tracing::warn!(
                                "session is not read-only (startup options may have been stripped by a pooler); connect directly"
                            );
                        }
                    }
                    let caps = Arc::new(caps);
                    let batch = shared.build_batch(
                        &epoch,
                        &caps,
                        Vec::new(),
                        DataQuality::complete(),
                        Payload::Capabilities(caps.report.clone()),
                        collector_time,
                        started.elapsed(),
                    );
                    last_fingerprint = Some(caps.report.fingerprint.clone());
                    shared.caps_tx.send_replace(Some(caps));
                    shared.exporter.submit(batch, Duration::from_secs(5)).await;
                }
                backoff.reset();
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(refresh) => {}
                    () = shared.reconnect.notified() => {}
                }
            }
            failure => {
                shared.connected.store(false, Ordering::Release);
                match failure {
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, sqlstate = e.sqlstate(), attempt = backoff.attempts(), "connect/discovery failed")
                    }
                    _ => tracing::warn!(attempt = backoff.attempts(), "connect/discovery timed out"),
                }
                let delay = match backoff.next_delay() {
                    Some(d) => d,
                    None => {
                        // Episode exhausted: cool down, then start a new one.
                        tracing::error!("reconnection attempts exhausted; cooling down before retrying");
                        backoff.reset();
                        Duration::from_secs(60)
                    }
                };
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}

/// Runs one category on its own monotonic schedule until cancelled.
pub async fn run_category(shared: Arc<Shared>, category: Category, cancel: CancellationToken) {
    let Some(mut worker) = Worker::new(category) else { return };
    let schedule = shared.cfg.sampling.schedule(category);
    let period = schedule.interval.0;
    let deadline = shared.cfg.deadline(category);
    let mut caps_rx = shared.caps_tx.subscribe();
    let mut ticker = tokio::time::interval(period);
    // Skip (not burst) after overruns: cycles never pile up.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_run: Option<Instant> = None;
    let mut pending_missed: u64 = 0;
    let mut stretch = Stretch::default();
    let mut skip: u32 = 0;
    let mut unsupported_logged = false;
    let Some(stats) = shared.stats(category) else { return };
    // Do not start the schedule before the first successful discovery, so a
    // slow initial connection is not reported as missed cycles.
    tokio::select! {
        () = cancel.cancelled() => return,
        r = caps_rx.wait_for(Option::is_some) => if r.is_err() { return },
    }
    // After a restart, wait out the rest of the interval since this
    // category's last sample, or ingestion refuses the first one
    // (interval_policy). A fresh start samples immediately.
    let wait = shared.schedule.initial_delay(category, period, OffsetDateTime::now_utc());
    if wait.is_zero() {
        ticker.reset_immediately();
    } else {
        tracing::debug!(category = category.as_str(), wait_ms = wait.as_millis(), "first sample after restart delayed");
        ticker.reset_after(wait);
    }

    let mut plan_disabled_logged = false;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = ticker.tick() => {}
        }
        let now = Instant::now();
        // The plan's cadence (server-acknowledged) can only slow a category
        // down or switch it off; ticks inside the plan interval are not misses.
        let effective = match crate::cloud::plan_cadence(category.as_str()) {
            crate::cloud::PlanCadence::Disabled => {
                if !plan_disabled_logged {
                    tracing::info!(category = category.as_str(), "category not included in the plan; not collected");
                    plan_disabled_logged = true;
                }
                continue;
            }
            crate::cloud::PlanCadence::AtLeast(d) => d.max(period),
            crate::cloud::PlanCadence::Configured => period,
        };
        plan_disabled_logged = false;
        if effective > period
            && last_run
                .is_some_and(|prev| now.saturating_duration_since(prev).saturating_add(period.checked_div(2).unwrap_or(period)) < effective)
        {
            continue;
        }
        if let Some(prev) = last_run {
            let elapsed = now.saturating_duration_since(prev);
            if elapsed > effective.mul_f64(1.5) {
                let periods = elapsed.as_nanos().checked_div(effective.as_nanos().max(1)).unwrap_or(0);
                pending_missed = pending_missed.saturating_add(u64::try_from(periods.saturating_sub(1)).unwrap_or(u64::MAX));
            }
        }
        last_run = Some(now);
        if skip > 0 {
            skip = skip.saturating_sub(1);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            pending_missed = pending_missed.saturating_add(1);
            continue;
        }

        let caps = caps_rx.borrow_and_update().clone();
        let Some(caps) = caps.filter(|_| shared.connected.load(Ordering::Acquire)) else {
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            pending_missed = pending_missed.saturating_add(1);
            continue;
        };
        if let Err(reason) = worker.supported(&caps) {
            if !unsupported_logged {
                pending_missed = pending_missed.saturating_add(1);
                tracing::info!(category = category.as_str(), reason, "category not collected on this server");
                unsupported_logged = true;
            }
            continue;
        }
        unsupported_logged = false;

        // A hosted gap is not a low-load interval or evidence of recovery.
        // Retain cadence, but establish a fresh baseline after missed samples.
        if pending_missed > 0
            && shared.mode == querywake_protocol::engine::ConnectionMode::Hosted
            && let Some(fresh) = Worker::new(category)
        {
            worker = fresh;
        }

        // Bounded concurrency; waiting for a permit counts against the deadline.
        let started = Instant::now();
        let collector_time = OffsetDateTime::now_utc();
        let Ok(Ok(_permit)) = tokio::time::timeout(deadline, shared.semaphore.acquire()).await else {
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            pending_missed = pending_missed.saturating_add(1);
            continue;
        };
        let remaining = deadline.saturating_sub(started.elapsed());
        let work = async {
            let mut conn = shared.client.acquire().await?;
            shared.note_session_replacements();
            worker.collect_with_mode(&mut conn, &caps, &shared.cfg, shared.mode == querywake_protocol::engine::ConnectionMode::Hosted).await
        };
        let outcome = tokio::select! {
            () = cancel.cancelled() => break,
            r = tokio::time::timeout(remaining, work) => r,
        };
        let duration = started.elapsed();
        stats.last_duration_us.store(u64::try_from(duration.as_micros()).unwrap_or(u64::MAX), Ordering::Relaxed);
        let timed_out = match &outcome {
            Ok(Ok(_)) => false,
            Ok(Err(e)) => e.class() == querywake_protocol::ErrorClass::Timeout,
            Err(_) => true,
        };
        let before = stretch.factor();
        skip = stretch.observe(Stretch::is_expensive(timed_out, duration, period));
        if stretch.factor() != before {
            stats.stretch.store(u64::from(stretch.factor()), Ordering::Relaxed);
            tracing::warn!(
                category = category.as_str(),
                duration_ms = duration.as_millis(),
                interval_multiplier = stretch.factor(),
                "collection cost changed; effective interval adjusted (skipped cycles are reported as missed)"
            );
        }
        match outcome {
            Ok(Ok(Collected { epoch, payload, mut quality, mut availability })) => {
                stats.ok.fetch_add(1, Ordering::Relaxed);
                stats.last_ok_unix.store(OffsetDateTime::now_utc().unix_timestamp(), Ordering::Relaxed);
                if pending_missed > 0 {
                    quality.push(QualityFlag::MissedCycles { count: pending_missed });
                    pending_missed = 0;
                }
                if let Some(iv) = payload_interval(&payload) {
                    let actual_ms = iv.duration_us() / 1000;
                    let expected_ms = u64::try_from(effective.as_millis()).unwrap_or(u64::MAX);
                    if actual_ms > expected_ms.saturating_mul(3) / 2 || actual_ms < expected_ms / 2 {
                        quality.push(QualityFlag::IntervalIrregular { expected_ms, actual_ms });
                    }
                }
                availability.extend(caps.unavailable_fields(category.as_str()));
                let batch = shared.build_batch(&epoch, &caps, availability, quality, payload, collector_time, duration);
                shared.schedule.record(category, collector_time);
                shared.exporter.submit(batch, period).await;
            }
            Ok(Err(e)) => {
                stats.failed.fetch_add(1, Ordering::Relaxed);
                pending_missed = pending_missed.saturating_add(1);
                tracing::warn!(category = category.as_str(), error = %e, sqlstate = e.sqlstate(), "collection failed");
                if e.is_connection_level() {
                    shared.connection_lost();
                } else if matches!(
                    e.class(),
                    querywake_protocol::ErrorClass::PermissionDenied | querywake_protocol::ErrorClass::ObjectMissing
                ) {
                    shared.reconnect.notify_one();
                }
            }
            Err(_) => {
                stats.deadline_exceeded.fetch_add(1, Ordering::Relaxed);
                pending_missed = pending_missed.saturating_add(1);
                tracing::warn!(category = category.as_str(), deadline_ms = deadline.as_millis(), "collection deadline exceeded");
            }
        }
    }
}

fn payload_interval(p: &Payload) -> Option<querywake_protocol::Interval> {
    match p {
        Payload::Statements(s) => s.interval,
        Payload::Database(s) => s.interval,
        Payload::Relations(s) => s.interval,
        Payload::Wal(s) => s.interval,
        Payload::Io(s) => s.interval,
        _ => None,
    }
}

/// Periodic health log (no telemetry is sent anywhere).
pub async fn health_log(shared: Arc<Shared>, every: Duration, cancel: CancellationToken) {
    let mut ticker = tokio::time::interval(every);
    ticker.tick().await;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticker.tick() => {}
        }
        let s = &shared.exporter.stats;
        tracing::info!(
            batches_written = s.written.load(Ordering::Relaxed),
            bytes_written = s.bytes.load(Ordering::Relaxed),
            dropped_backpressure = s.dropped_backpressure.load(Ordering::Relaxed),
            open_connections = shared.client.open_connections(),
            connected = shared.connected.load(Ordering::Relaxed),
            max_interval_multiplier = shared.stats.iter().map(|(_, c)| c.stretch.load(Ordering::Relaxed)).max().unwrap_or(1).max(1),
            "collector health"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stretch_doubles_to_cap_and_recovers_one_step_at_a_time() {
        let mut s = Stretch::default();
        assert_eq!(s.observe(false), 0, "cheap collections keep the configured cadence");
        assert_eq!([s.observe(true), s.observe(true), s.observe(true), s.observe(true)], [1, 3, 7, 7]);
        assert_eq!([s.observe(false), s.observe(false)], [7, 7], "two cheap samples are not enough");
        assert_eq!(s.observe(false), 3, "the third halves once: no burst");
        assert_eq!(s.observe(true), 7, "a relapse resets the recovery count");
        for _ in 0..9 {
            s.observe(false);
        }
        assert_eq!(s.factor(), 1);
    }

    #[test]
    fn expensive_means_timeout_or_more_than_five_percent_of_the_interval() {
        let period = Duration::from_secs(5);
        assert!(!Stretch::is_expensive(false, Duration::from_millis(250), period));
        assert!(Stretch::is_expensive(false, Duration::from_millis(251), period));
        assert!(Stretch::is_expensive(true, Duration::ZERO, period));
    }
}
