//! Querywake telemetry protocol.
//!
//! This crate defines the versioned wire model exchanged between the collector
//! and any consumer (today: local NDJSON files and the offline analyzer; later:
//! the ingestion service). It owns no I/O except line encoding helpers.
//!
//! # Compatibility rules
//!
//! * `PROTOCOL_VERSION.major` changes on any breaking change (removed/renamed
//!   field, changed meaning or unit). Consumers must reject unknown majors.
//! * `PROTOCOL_VERSION.minor` changes on additive changes only. Consumers must
//!   ignore unknown fields in the metric envelope. The passive capture media type has its own version.
//! * Units are encoded in field names or types (`Millis`, `*_bytes`, `*_blks`)
//!   and never change within a major version.
//! * "Unavailable" is never encoded as zero. A missing measurement is `null`
//!   plus an [`capability::Availability`] entry explaining why.

pub mod batch;
pub mod capability;
pub mod codec;
pub mod engine;
pub mod infra;
pub mod metrics;
pub mod observability;
pub mod plan_capture;
pub mod postgres_version;
pub mod quality;
pub mod statement_metrics;
pub mod units;

pub use batch::{Batch, Category, CollectorIdentity, Interval, IntervalStartBasis, Payload, SourceIdentity};
pub use capability::{Availability, CapabilityReport, FieldAvailability, UnavailableReason};
pub use quality::{Completeness, DataQuality, ErrorClass, QualityFlag};
pub use units::{InvalidValue, Millis};

use serde::{Deserialize, Serialize};

/// Protocol version carried by every batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

/// The protocol version produced by this build.
pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 5 };

impl ProtocolVersion {
    /// Whether a consumer built against `self` can read data produced as `other`.
    pub fn can_read(self, other: ProtocolVersion) -> bool {
        self.major == other.major
    }
}

pub mod logs;
