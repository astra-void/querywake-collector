//! Engine-neutral capability vocabulary. Collection context is optional on v1.0/1.1 inputs.
use crate::{Availability, CapabilityReport, Category, ErrorClass, UnavailableReason};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const POSTGRESQL: &str = "postgresql";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    Collector,
    Hosted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionContext {
    pub mode: ConnectionMode,
    pub enabled: Vec<Category>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    QueryStatistics,
    CrossRoleQueryIdentity,
    StatementResetMarkers,
    ActivityStatistics,
    DatabaseStatistics,
    WalStatistics,
    ConfigurationVisibility,
    CatalogVisibility,
    AutomaticPlanCapture,
    PlannerProvenance,
    WorkloadOptimization,
    ExecutionCounts,
    MeanExecutionLatency,
    UploadedPlans,
    IndexMetadata,
    SchemaMetadata,
    Locks,
    Waits,
    BufferStatistics,
    IoStatistics,
    TransactionStatistics,
    MaintenanceStatistics,
    RelationStatistics,
    RelationSizeEstimate,
    MaintenanceTimestamps,
    MaintenanceCounts,
    StatisticsFreshness,
    AutovacuumSettings,
    RelationOptions,
    VacuumProgress,
    AnalyzeProgress,
    TransactionHorizon,
    TransactionIdAge,
    MultixactAge,
    SlotHorizon,
    PreparedTransactionHorizon,
    DirectBloatMeasurement,
    Replication,
    HypotheticalIndexes,
    Logs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Available,
    NotConfigured,
    PermissionDenied,
    MissingExtension,
    Unsupported,
    TemporarilyUnavailable,
    Stale,
    Unknown,
}

/// The engine string is a stable adapter identifier, never a connection selector.
/// Only the PostgreSQL adapter is registered in production.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EngineCapabilities<'a> {
    pub engine: &'a str,
    pub version: &'a str,
    pub mode: Option<ConnectionMode>,
    /// Discovery does not establish a hosting provider.
    pub provider: Option<&'a str>,
    pub features: BTreeMap<Capability, State>,
}

fn source_state(report: &CapabilityReport, category: Category, source: &str) -> State {
    if report.collection.as_ref().is_some_and(|c| !c.enabled.contains(&category)) {
        return State::NotConfigured;
    }
    match report.source(source).map(|s| &s.availability) {
        Some(Availability::Available) if report.collection.is_none() => State::Unknown,
        Some(Availability::Available) => State::Available,
        Some(Availability::Unavailable(reason)) => match reason {
            UnavailableReason::InsufficientPrivilege { .. }
            | UnavailableReason::CollectionFailed { error: ErrorClass::PermissionDenied } => State::PermissionDenied,
            UnavailableReason::ExtensionNotInstalled { .. } => State::MissingExtension,
            UnavailableReason::ExtensionNotLoaded { .. }
            | UnavailableReason::SettingDisabled { .. }
            | UnavailableReason::DisabledByConfig
            | UnavailableReason::NotApplicable { .. } => State::NotConfigured,
            UnavailableReason::NotProvidedByServer => State::Unsupported,
            UnavailableReason::CollectionFailed { .. } => State::TemporarilyUnavailable,
        },
        None => State::Unknown,
    }
}

/// An observed capability describes our collection path, possibly only for the visible
/// subset of queries/relations. Native discovery retains the scope and optional columns.
pub fn postgres_capabilities(report: &CapabilityReport) -> EngineCapabilities<'_> {
    use Capability as C;
    let statements = source_state(report, Category::Statements, "pg_stat_statements");
    let mut features = BTreeMap::from([
        (C::QueryStatistics, statements),
        (C::ExecutionCounts, statements),
        (C::MeanExecutionLatency, statements),
        (C::BufferStatistics, statements),
        // Upload entitlement and plan presence cannot be discovered by the target connection.
        (C::UploadedPlans, State::Unknown),
        // These collection paths are absent in this adapter.
        (C::Logs, State::NotConfigured),
        (C::HypotheticalIndexes, State::NotConfigured),
        // These require separate, opt-in evidence and cannot be inferred
        // from a product name, a connection or the presence of an extension.
        (C::AutomaticPlanCapture, State::Unknown),
        (C::PlannerProvenance, State::Unknown),
        (C::WorkloadOptimization, State::Unknown),
        (C::ConfigurationVisibility, if report.setting("server_version_num").is_some() { State::Available } else { State::Unknown }),
        // Individual catalog sources are probed separately from application schema metadata.
        (C::CatalogVisibility, source_state(report, Category::Relations, "pg_class")),
        (C::SchemaMetadata, State::NotConfigured),
    ]);
    for (cap, category, source) in [
        (C::IndexMetadata, Category::Relations, "pg_stat_user_indexes"),
        (C::Locks, Category::Locks, "pg_locks"),
        (C::ActivityStatistics, Category::Activity, "pg_stat_activity"),
        (C::DatabaseStatistics, Category::Database, "pg_stat_database"),
        (C::WalStatistics, Category::Wal, "pg_stat_wal"),
        (C::StatementResetMarkers, Category::Statements, "pg_stat_statements_info"),
        (C::Waits, Category::Activity, "pg_stat_activity"),
        (C::IoStatistics, Category::Io, "pg_stat_io"),
        (C::TransactionStatistics, Category::Database, "pg_stat_database"),
        (C::MaintenanceStatistics, Category::VacuumProgress, "pg_stat_progress_vacuum"),
        (C::Replication, Category::Replication, "pg_stat_replication"),
    ] {
        features.insert(cap, source_state(report, category, source));
    }
    // Effective privileges are necessary but do not prove a visible workload.
    // Batch quality and the external certification probe provide that evidence.
    let rule_visibility = source_state(report, Category::Statements, "all_sessions_visibility");
    features.insert(C::CrossRoleQueryIdentity, if rule_visibility == State::Available { State::Unknown } else { rule_visibility });
    let relations = source_state(report, Category::Relations, "pg_stat_user_tables");
    let stats = if relations == State::Available && !report.setting_on("track_counts") { State::NotConfigured } else { relations };
    for feature in [C::RelationStatistics, C::MaintenanceCounts, C::MaintenanceTimestamps, C::StatisticsFreshness] {
        features.insert(feature, stats);
    }
    features.insert(C::RelationSizeEstimate, relations);
    features.insert(C::VacuumProgress, source_state(report, Category::VacuumProgress, "pg_stat_progress_vacuum"));
    features.insert(C::TransactionHorizon, source_state(report, Category::Activity, "pg_stat_activity"));
    // Discovery alone cannot prove a relation-level projection succeeded.
    for feature in [C::AutovacuumSettings, C::RelationOptions, C::TransactionIdAge, C::MultixactAge] {
        features.insert(feature, if relations == State::Available { State::Unknown } else { relations });
    }
    for (feature, category, view) in [
        (C::AnalyzeProgress, Category::VacuumProgress, "pg_stat_progress_analyze"),
        (C::SlotHorizon, Category::Replication, "pg_replication_slots"),
        (C::PreparedTransactionHorizon, Category::Activity, "pg_prepared_xacts"),
    ] {
        let mut state = source_state(report, category, view);
        if feature == C::AnalyzeProgress
            && state == State::Available
            && !(report.role.pg_monitor || report.role.pg_read_all_stats || report.role.is_superuser)
        {
            state = State::PermissionDenied;
        }
        features.insert(feature, state);
    }
    features.insert(C::DirectBloatMeasurement, State::NotConfigured);
    if report.setting("pg_stat_statements.track") == Some("none") {
        for cap in [C::QueryStatistics, C::ExecutionCounts, C::MeanExecutionLatency, C::BufferStatistics] {
            features.insert(cap, State::NotConfigured);
        }
    }
    if report.setting("track_counts") == Some("off") && features[&C::TransactionStatistics] == State::Available {
        features.insert(C::TransactionStatistics, State::NotConfigured);
    }
    if report.in_recovery && features[&C::Replication] == State::Available {
        // The standby path reads recovery functions rather than pg_stat_replication.
        // Their privileges are not probed by the current collector.
        features.insert(C::Replication, State::Unknown);
    }
    EngineCapabilities {
        engine: POSTGRESQL,
        version: &report.server_version,
        mode: report.collection.as_ref().map(|c| c.mode),
        provider: None,
        features,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn legacy_context_and_disabled_sampling_are_distinct() {
        let batch: crate::Batch = serde_json::from_str(include_str!("../../../fixtures/protocol/v1/capabilities.json")).unwrap();
        let crate::Payload::Capabilities(mut r) = batch.payload else { unreachable!() };
        assert_eq!(postgres_capabilities(&r).features[&Capability::ExecutionCounts], State::Unknown);
        r.collection = Some(CollectionContext { mode: ConnectionMode::Hosted, enabled: vec![Category::Database] });
        assert_eq!(postgres_capabilities(&r).features[&Capability::ExecutionCounts], State::NotConfigured);
        assert_eq!(postgres_capabilities(&r).features[&Capability::TransactionStatistics], State::Available);
    }
    #[test]
    fn missing_probes_and_explicit_failure_reasons_survive_projection() {
        use crate::capability::SourceCapability;
        let batch: crate::Batch = serde_json::from_str(include_str!("../../../fixtures/protocol/v1/capabilities.json")).unwrap();
        let crate::Payload::Capabilities(mut r) = batch.payload else { unreachable!() };
        r.collection = Some(CollectionContext { mode: ConnectionMode::Collector, enabled: vec![Category::Statements] });
        r.sources.clear();
        assert_eq!(postgres_capabilities(&r).features[&Capability::QueryStatistics], State::Unknown);
        for (reason, state) in [
            (UnavailableReason::ExtensionNotInstalled { extension: "pg_stat_statements".into() }, State::MissingExtension),
            (UnavailableReason::ExtensionNotLoaded { extension: "pg_stat_statements".into() }, State::NotConfigured),
            (UnavailableReason::CollectionFailed { error: ErrorClass::PermissionDenied }, State::PermissionDenied),
            (UnavailableReason::NotProvidedByServer, State::Unsupported),
            (UnavailableReason::CollectionFailed { error: ErrorClass::Timeout }, State::TemporarilyUnavailable),
        ] {
            r.sources = vec![SourceCapability {
                source: "pg_stat_statements".into(),
                availability: Availability::Unavailable(reason),
                missing_columns: vec![],
            }];
            assert_eq!(postgres_capabilities(&r).features[&Capability::QueryStatistics], state);
        }
    }
    #[test]
    fn independent_adapter_needs_no_postgres_catalog() {
        let caps = EngineCapabilities {
            engine: "test_only",
            version: "1",
            mode: None,
            provider: None,
            features: BTreeMap::from([(Capability::ExecutionCounts, State::Available), (Capability::BufferStatistics, State::Unsupported)]),
        };
        let json = serde_json::to_value(caps).unwrap();
        assert_eq!(json["features"]["buffer_statistics"], "unsupported");
    }
}
