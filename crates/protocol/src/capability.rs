//! Capability discovery results and per-field availability.

use serde::{Deserialize, Serialize};

/// Why a field or source is unavailable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnavailableReason {
    /// The column/view does not exist on this server (discovered from the
    /// catalog, not inferred from the version number).
    NotProvidedByServer,
    /// The required extension is not installed in the connected database.
    ExtensionNotInstalled { extension: String },
    /// The extension is installed but its library is not preloaded.
    ExtensionNotLoaded { extension: String },
    /// The monitoring role lacks a required privilege.
    InsufficientPrivilege { required: String },
    /// A setting that controls the measurement is off.
    SettingDisabled { setting: String },
    /// Disabled by collector configuration (e.g. privacy defaults).
    DisabledByConfig,
    /// Not applicable in the current server role (e.g. replication on a standby).
    NotApplicable { detail: String },
    /// Discovery or collection failed.
    CollectionFailed { error: crate::quality::ErrorClass },
}

/// Availability of a single field or source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Availability {
    Available,
    Unavailable(UnavailableReason),
}

impl Availability {
    pub fn is_available(&self) -> bool {
        matches!(self, Availability::Available)
    }
}

/// An unavailable field of a category, e.g. `statements.shared_blk_read_time`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAvailability {
    pub field: String,
    pub reason: UnavailableReason,
}

/// Status of the pg_stat_statements extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExtensionState {
    /// Installed in the connected database and its library is loaded.
    Ready { version: String },
    /// `CREATE EXTENSION` was run but the library is not in
    /// `shared_preload_libraries`, so querying it errors.
    InstalledNotLoaded { version: String },
    /// Not installed in the connected database.
    NotInstalled,
    /// Could not be determined.
    Unknown { error: crate::quality::ErrorClass },
}

/// Privilege-relevant attributes of the monitoring role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePrivileges {
    pub is_superuser: bool,
    pub pg_monitor: bool,
    pub pg_read_all_stats: bool,
    pub pg_read_all_settings: bool,
    pub pg_stat_scan_tables: bool,
    /// The session is read-only (`default_transaction_read_only`), as configured.
    pub session_read_only: bool,
}

/// A captured `pg_settings` value relevant to measurement semantics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingValue {
    pub name: String,
    /// `None` when the setting does not exist or cannot be read.
    pub value: Option<String>,
    pub unit: Option<String>,
}

/// Availability of one statistics source (view or function).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCapability {
    /// e.g. `pg_stat_io`, `pg_stat_statements`, `pg_blocking_pids`.
    pub source: String,
    pub availability: Availability,
    /// Optional columns of the source that this server does not provide.
    pub missing_columns: Vec<String>,
}

/// Full capability report for a target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<crate::engine::CollectionContext>,
    pub server_version_num: u32,
    /// `server_version` as reported (may carry a vendor suffix).
    pub server_version: String,
    pub in_recovery: bool,
    pub role: RolePrivileges,
    pub pg_stat_statements: ExtensionState,
    pub settings: Vec<SettingValue>,
    pub sources: Vec<SourceCapability>,
    /// Stable fingerprint of this report's content (excluding itself).
    pub fingerprint: String,
}

impl CapabilityReport {
    pub fn source(&self, name: &str) -> Option<&SourceCapability> {
        self.sources.iter().find(|s| s.source == name)
    }

    pub fn setting(&self, name: &str) -> Option<&str> {
        self.settings.iter().find(|s| s.name == name).and_then(|s| s.value.as_deref())
    }

    pub fn setting_on(&self, name: &str) -> bool {
        matches!(self.setting(name), Some("on"))
    }
}
