//! The one place that decides which PostgreSQL majors Querywake trusts.
//!
//! What a server *can* report is discovered at runtime from its catalog
//! (`querywake_postgres::capabilities`), never inferred from the version.
//! This module answers a different question: whether Querywake has verified
//! its analysis against a major. Collection continues on any major the
//! catalog supports; analysis that cannot be proven correct fails closed.
//!
//! Certifying a new major: run `infrastructure/dev/certify-postgres-major.sh`,
//! then raise [`NEWEST_CERTIFIED_MAJOR`] (docs/architecture/postgres-versions.md).
//! The Querywake web console mirrors these numbers;
//! keep them in step.

use serde::{Deserialize, Serialize};

/// Oldest major the collector accepts. Upstream support for 14 ended 2026-11-12.
pub const OLDEST_SUPPORTED_MAJOR: u32 = 14;
/// Majors still analysed but past upstream end of life.
pub const NEWEST_LEGACY_MAJOR: u32 = 14;
/// Newest major whose collection, ingestion, analysis and presentation were
/// verified end to end against a real server.
pub const NEWEST_CERTIFIED_MAJOR: u32 = 19;
/// Native JSON logging (`log_destination = jsonlog`) starts at 15.
pub const OLDEST_JSONLOG_MAJOR: u32 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MajorSupport {
    /// Older than [`OLDEST_SUPPORTED_MAJOR`].
    Unsupported,
    /// Verified, but past upstream end of life.
    Legacy,
    /// Verified and supported upstream.
    Certified,
    /// Newer than [`NEWEST_CERTIFIED_MAJOR`]: collected, never analysed.
    Unverified,
}

pub const fn major_of(server_version_num: u32) -> u32 {
    server_version_num / 10_000
}

pub const fn support(server_version_num: u32) -> MajorSupport {
    let major = major_of(server_version_num);
    if major < OLDEST_SUPPORTED_MAJOR {
        MajorSupport::Unsupported
    } else if major <= NEWEST_LEGACY_MAJOR {
        MajorSupport::Legacy
    } else if major <= NEWEST_CERTIFIED_MAJOR {
        MajorSupport::Certified
    } else {
        MajorSupport::Unverified
    }
}

/// Whether analysis (advisors, maintenance, plan and event ingestion) may run
/// on data from this server. Unknown majors fail closed.
pub const fn analysis_verified(server_version_num: u32) -> bool {
    matches!(support(server_version_num), MajorSupport::Legacy | MajorSupport::Certified)
}

/// Native JSON log sources (plan capture, native events): verified and ≥ 15.
pub const fn jsonlog_verified(server_version_num: u32) -> bool {
    analysis_verified(server_version_num) && major_of(server_version_num) >= OLDEST_JSONLOG_MAJOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_every_boundary() {
        assert_eq!(support(130_022), MajorSupport::Unsupported);
        assert_eq!(support(140_000), MajorSupport::Legacy);
        assert_eq!(support(150_014), MajorSupport::Certified);
        assert_eq!(support(190_000), MajorSupport::Certified);
        assert_eq!(support(199_999), MajorSupport::Certified);
        assert_eq!(support(200_000), MajorSupport::Unverified);
        assert!(analysis_verified(190_001) && !analysis_verified(200_000) && !analysis_verified(130_000));
        assert!(!jsonlog_verified(140_019) && jsonlog_verified(150_000) && jsonlog_verified(190_000) && !jsonlog_verified(200_000));
    }
}
