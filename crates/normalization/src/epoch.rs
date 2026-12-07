//! Source epochs: when may two cumulative samples be differenced at all?
//!
//! Verified behaviour (see docs/phase0/capability-matrix.md, PostgreSQL 14–18):
//! * A clean restart preserves pg_stat_statements and cumulative statistics;
//!   `pg_postmaster_start_time()` changes, `pg_stat_statements_info.stats_reset`
//!   does not.
//! * A crash (postmaster SIGKILL + recovery) discards both; pgss
//!   `stats_reset` is set to the start-up time, while on 15+
//!   `pg_stat_database.stats_reset` stays NULL. Counter decreases and the
//!   pgss reset timestamp are therefore the only reliable crash evidence.

use querywake_protocol::quality::RestartContinuity;
use time::OffsetDateTime;

/// Values read once per sample that determine comparability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSnapshot {
    pub system_identifier: Option<u64>,
    pub server_version_num: u32,
    pub database_oid: u32,
    pub in_recovery: bool,
    pub server_addr: Option<std::net::IpAddr>,
    /// Managed proxy routing and failover may preserve cluster IDs even
    /// while changing physical nodes. Hosted polling never bridges restart.
    pub allow_restart_continuity: bool,
    pub postmaster_start: OffsetDateTime,
    /// `pg_stat_statements_info.stats_reset`, when the extension is usable.
    pub pgss_stats_reset: Option<OffsetDateTime>,
    /// Server clock at the time of the sample.
    pub sampled_at: OffsetDateTime,
}

impl EpochSnapshot {
    pub fn server_major(&self) -> u32 {
        self.server_version_num / 10_000
    }
}

/// Relationship between the previous and current sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    /// No previous sample.
    Initial,
    /// Same server lifetime; counters comparable.
    Continuous,
    /// Different cluster, major version or database: nothing is comparable.
    SourceChanged(String),
    /// The server restarted between samples.
    Restarted { continuity: RestartContinuity, previous_start: OffsetDateTime },
    /// Server clock did not advance; intervals cannot be formed.
    ClockAnomaly,
}

impl Transition {
    pub fn allows_deltas(&self) -> bool {
        matches!(self, Transition::Continuous | Transition::Restarted { .. })
    }
}

pub fn classify(prev: Option<&EpochSnapshot>, cur: &EpochSnapshot) -> Transition {
    let Some(prev) = prev else {
        return Transition::Initial;
    };
    if let (Some(a), Some(b)) = (prev.system_identifier, cur.system_identifier)
        && a != b
    {
        return Transition::SourceChanged("system_identifier changed".into());
    }
    if prev.server_major() != cur.server_major() {
        return Transition::SourceChanged("server major version changed".into());
    }
    if prev.database_oid != cur.database_oid {
        return Transition::SourceChanged("database oid changed".into());
    }
    if prev.in_recovery != cur.in_recovery {
        return Transition::SourceChanged("primary/replica role changed".into());
    }
    if prev.server_addr != cur.server_addr {
        return Transition::SourceChanged("backend address changed".into());
    }
    if prev.system_identifier.is_some() != cur.system_identifier.is_some() {
        return Transition::SourceChanged("backend identity visibility changed".into());
    }
    if cur.sampled_at <= prev.sampled_at {
        return Transition::ClockAnomaly;
    }
    if prev.postmaster_start != cur.postmaster_start {
        if !prev.allow_restart_continuity || !cur.allow_restart_continuity {
            return Transition::SourceChanged("hosted backend lifetime changed".into());
        }
        let continuity = match (prev.pgss_stats_reset, cur.pgss_stats_reset) {
            (Some(a), Some(b)) if a == b => RestartContinuity::Preserved,
            (Some(_), Some(_)) => RestartContinuity::Reset,
            _ => RestartContinuity::Unverifiable,
        };
        return Transition::Restarted { continuity, previous_start: prev.postmaster_start };
    }
    Transition::Continuous
}

/// Whether pg_stat_statements query identifiers are comparable between the two
/// samples. PostgreSQL documents queryid as stable only while the server
/// version and catalog metadata stay exactly the same, so any version change
/// (including minor) starts a new statement-identity epoch.
pub fn statement_identity_comparable(prev: &EpochSnapshot, cur: &EpochSnapshot) -> bool {
    prev.server_version_num == cur.server_version_num
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn snap() -> EpochSnapshot {
        EpochSnapshot {
            system_identifier: Some(1),
            server_version_num: 170_005,
            database_oid: 5,
            in_recovery: false,
            server_addr: None,
            allow_restart_continuity: true,
            postmaster_start: datetime!(2026-01-01 00:00 UTC),
            pgss_stats_reset: Some(datetime!(2026-01-01 00:00 UTC)),
            sampled_at: datetime!(2026-01-01 01:00 UTC),
        }
    }

    #[test]
    fn restart_continuity_from_pgss_reset_evidence() {
        let prev = snap();
        let mut cur = snap();
        cur.sampled_at = datetime!(2026-01-01 01:01 UTC);
        cur.postmaster_start = datetime!(2026-01-01 01:00:30 UTC);
        assert!(matches!(classify(Some(&prev), &cur), Transition::Restarted { continuity: RestartContinuity::Preserved, .. }));
        cur.pgss_stats_reset = Some(cur.postmaster_start);
        assert!(matches!(classify(Some(&prev), &cur), Transition::Restarted { continuity: RestartContinuity::Reset, .. }));
        cur.pgss_stats_reset = None;
        assert!(matches!(classify(Some(&prev), &cur), Transition::Restarted { continuity: RestartContinuity::Unverifiable, .. }));
    }

    #[test]
    fn managed_promotion_suspend_and_reader_reroute_cut_the_epoch() {
        let mut prev = snap();
        prev.allow_restart_continuity = false;
        prev.system_identifier = None;
        prev.server_addr = "10.0.0.1".parse().ok();
        let mut resumed = prev.clone();
        resumed.sampled_at = datetime!(2026-01-01 02:00 UTC);
        resumed.postmaster_start = datetime!(2026-01-01 01:55 UTC);
        assert!(!classify(Some(&prev), &resumed).allows_deltas(), "a similar pgss reset time does not prove backend continuity");
        resumed.postmaster_start = prev.postmaster_start;
        resumed.server_addr = "10.0.0.2".parse().ok();
        assert!(!classify(Some(&prev), &resumed).allows_deltas(), "load-balanced readers can share a cluster ID");
        resumed.server_addr = prev.server_addr;
        resumed.in_recovery = true;
        assert!(!classify(Some(&prev), &resumed).allows_deltas());
    }

    #[test]
    fn identity_and_clock_changes() {
        let prev = snap();
        let mut cur = snap();
        assert_eq!(classify(Some(&prev), &cur), Transition::ClockAnomaly);
        cur.sampled_at = datetime!(2026-01-01 02:00 UTC);
        assert_eq!(classify(Some(&prev), &cur), Transition::Continuous);
        cur.database_oid = 6;
        assert!(matches!(classify(Some(&prev), &cur), Transition::SourceChanged(_)));
        cur.database_oid = 5;
        cur.server_version_num = 180_000;
        assert!(matches!(classify(Some(&prev), &cur), Transition::SourceChanged(_)));
        cur.server_version_num = 170_006;
        assert!(!statement_identity_comparable(&prev, &cur));
    }
}
