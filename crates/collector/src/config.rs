//! Collector configuration (TOML).
//!
//! The connection URL is deliberately **not** accepted inline in the config
//! file or on the command line (process listings and config repositories leak
//! it). It is read from an environment variable or a file (e.g. a mounted
//! secret).

use querywake_postgres::sources::statements::StatementScope;
use querywake_postgres::{ConnectionConfig, SecretUrl, TlsMode};
use querywake_protocol::Category;
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration_file: {0}; check the config path and the collector user's read permissions")]
    Io(String),
    #[error(
        "configuration_toml: line {line}, column {column}; compare the field and value type with the shipped example or console-generated TOML"
    )]
    Parse { line: usize, column: usize },
    #[error("invalid duration (use e.g. 500ms, 10s, 5m, 1h)")]
    Duration,
    #[error("configuration_invalid: {0}")]
    Invalid(String),
}

/// A duration written as `500ms`, `10s`, `5m` or `1h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dur(pub Duration);

impl<'de> Deserialize<'de> for Dur {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_duration(&s).map(Dur).ok_or_else(|| serde::de::Error::custom(ConfigError::Duration))
    }
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().ok()?;
    match unit {
        "ms" => Some(Duration::from_millis(n)),
        "s" => Some(Duration::from_secs(n)),
        "m" => n.checked_mul(60).map(Duration::from_secs),
        "h" => n.checked_mul(3600).map(Duration::from_secs),
        _ => None,
    }
}

/// Sampling windows for an availability-gated collector.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AvailabilityConfig {
    pub max_burst: Dur,
    pub cooldown: Dur,
}

impl Default for AvailabilityConfig {
    fn default() -> Self {
        Self { max_burst: Dur(Duration::from_secs(900)), cooldown: Dur(Duration::from_secs(600)) }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// Label for the target in exported telemetry (not derived from the URL).
    pub name: String,
    /// Environment variable holding the connection URL.
    pub url_env: Option<String>,
    /// File holding the connection URL (first line).
    pub url_file: Option<PathBuf>,
    pub tls_mode: Option<TlsMode>,
    pub tls_root_cert: Option<PathBuf>,
    #[serde(default = "d10s")]
    pub connect_timeout: Dur,
    #[serde(default = "d5s")]
    pub statement_timeout: Dur,
    #[serde(default = "d500ms")]
    pub lock_timeout: Dur,
    #[serde(default = "two")]
    pub max_connections: u32,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub interval: Dur,
    /// Hard client-side deadline for one collection of this category.
    pub deadline: Option<Dur>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamplingConfig {
    /// Maximum categories collecting at the same time.
    #[serde(default = "two")]
    pub max_concurrency: u32,
    #[serde(default = "s_capabilities")]
    pub capabilities: Schedule,
    #[serde(default = "s_statements")]
    pub statements: Schedule,
    #[serde(default = "s_database")]
    pub database: Schedule,
    #[serde(default = "s_relations")]
    pub relations: Schedule,
    #[serde(default = "s_activity")]
    pub activity: Schedule,
    #[serde(default = "s_locks")]
    pub locks: Schedule,
    #[serde(default = "s_database")]
    pub wal: Schedule,
    #[serde(default = "s_database")]
    pub io: Schedule,
    #[serde(default = "s_activity")]
    pub replication: Schedule,
    #[serde(default = "s_activity")]
    pub vacuum_progress: Schedule,
}

impl SamplingConfig {
    pub fn schedule_mut(&mut self, c: Category) -> &mut Schedule {
        match c {
            Category::Capabilities => &mut self.capabilities,
            Category::Statements => &mut self.statements,
            Category::Database => &mut self.database,
            Category::Relations => &mut self.relations,
            Category::Activity => &mut self.activity,
            Category::Locks => &mut self.locks,
            Category::Wal => &mut self.wal,
            Category::Io => &mut self.io,
            Category::Replication => &mut self.replication,
            Category::VacuumProgress => &mut self.vacuum_progress,
        }
    }

    pub fn schedule(&self, c: Category) -> Schedule {
        match c {
            Category::Capabilities => self.capabilities,
            Category::Statements => self.statements,
            Category::Database => self.database,
            Category::Relations => self.relations,
            Category::Activity => self.activity,
            Category::Locks => self.locks,
            Category::Wal => self.wal,
            Category::Io => self.io,
            Category::Replication => self.replication,
            Category::VacuumProgress => self.vacuum_progress,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "lim_statements")]
    pub max_statements: u32,
    #[serde(default = "lim_tables")]
    pub max_tables: u32,
    #[serde(default = "lim_indexes")]
    pub max_indexes: u32,
    #[serde(default = "lim_waiters")]
    pub max_lock_waiters: u32,
    #[serde(default = "lim_vacuum")]
    pub max_vacuum_rows: u32,
    #[serde(default = "scope_db")]
    pub statement_scope: StatementScope,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyConfig {
    /// Opt-in: export sanitized query text. Off by default.
    #[serde(default)]
    pub collect_query_text: bool,
    /// Opt-in: export database/schema/relation names. Off by default; OIDs are
    /// exported instead.
    #[serde(default)]
    pub include_object_names: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputConfig {
    /// NDJSON file path, or "-" for stdout.
    pub path: String,
    #[serde(default = "max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "max_files")]
    pub max_files: u32,
    /// Bounded queue between samplers and the writer.
    #[serde(default = "channel_capacity")]
    pub channel_capacity: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Opt in to additional bounded schema, checkpoint and replication slot reads.
    #[serde(default)]
    pub advanced_statistics: bool,
    pub collector_id: String,
    pub target: TargetConfig,
    #[serde(default = "default_sampling")]
    pub sampling: SamplingConfig,
    #[serde(default = "default_limits")]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    /// Local NDJSON output (file or stdout). Optional when `cloud` is set.
    pub output: Option<OutputConfig>,
    /// Authenticated HTTPS export to Querywake Cloud (Phase 3).
    pub cloud: Option<crate::cloud::CloudConfig>,
    /// Used only by `collect --active-lease-file`.
    #[serde(default)]
    pub availability: AvailabilityConfig,
    /// Host and container collection (`querywake host`); read only by that command.
    #[cfg(unix)]
    pub host: Option<crate::host::HostConfig>,
    /// Bounded queue between samplers and the export writer.
    #[serde(default = "channel_capacity")]
    pub channel_capacity: usize,
    #[serde(default = "d10s")]
    pub shutdown_timeout: Dur,
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io(e.kind().to_string()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text).map_err(|e: toml::de::Error| {
            // TOML parser messages can quote unknown keys or rejected values.
            let offset = e.span().map_or(0, |span| span.start);
            let prefix = text.as_bytes().get(..offset).unwrap_or_default();
            let line = prefix.split(|b| *b == b'\n').count();
            let column = prefix.rsplit(|b| *b == b'\n').next().map_or(1, |bytes| bytes.len().saturating_add(1));
            ConfigError::Parse { line, column }
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.target.url_env.is_some() == self.target.url_file.is_some() {
            return Err(ConfigError::Invalid("exactly one of target.url_env or target.url_file must be set".into()));
        }
        if self.output.is_none() && self.cloud.is_none() {
            return Err(ConfigError::Invalid("configure at least one of [output] or [cloud]".into()));
        }
        if let Some(c) = &self.cloud {
            c.validate().map_err(ConfigError::Invalid)?;
        }
        if !(Duration::from_secs(60)..=Duration::from_secs(900)).contains(&self.availability.max_burst.0) {
            return Err(ConfigError::Invalid("availability.max_burst must be between 1m and 15m".into()));
        }
        if !(Duration::from_secs(600)..=Duration::from_secs(86_400)).contains(&self.availability.cooldown.0) {
            return Err(ConfigError::Invalid("availability.cooldown must be between 10m and 24h".into()));
        }
        #[cfg(unix)]
        if let Some(h) = &self.host {
            h.validate().map_err(ConfigError::Invalid)?;
        }
        let capacity = self.output.as_ref().map_or(self.channel_capacity, |o| o.channel_capacity);
        if self.sampling.max_concurrency == 0 || capacity == 0 {
            return Err(ConfigError::Invalid("max_concurrency and channel_capacity must be >= 1".into()));
        }
        for c in Category::ALL {
            let s = self.sampling.schedule(c);
            if s.enabled && s.interval.0 < Duration::from_millis(100) {
                return Err(ConfigError::Invalid(format!("{} interval must be >= 100ms", c.as_str())));
            }
        }
        Ok(())
    }

    /// Resolves the secret URL and builds connection settings.
    pub fn connection(&self) -> Result<ConnectionConfig, ConfigError> {
        let url = if let Some(var) = &self.target.url_env {
            std::env::var(var).map_err(|_| ConfigError::Invalid("target.url_env is unset or unreadable in the collector process; inject its value through your secret manager or service environment".into()))?
        } else if let Some(path) = &self.target.url_file {
            let text = std::fs::read_to_string(path).map_err(|e| {
                ConfigError::Invalid(format!(
                    "target.url_file is unreadable ({}); check the mount and the collector user's read permissions",
                    e.kind()
                ))
            })?;
            text.lines().next().unwrap_or_default().trim().to_string()
        } else {
            return Err(ConfigError::Invalid("no connection URL source".into()));
        };
        let mut c = ConnectionConfig::new(SecretUrl::new(url));
        c.tls_mode = self.target.tls_mode;
        c.tls_root_cert.clone_from(&self.target.tls_root_cert);
        c.connect_timeout = self.target.connect_timeout.0;
        c.statement_timeout = self.target.statement_timeout.0;
        c.lock_timeout = self.target.lock_timeout.0;
        c.max_connections = self.target.max_connections;
        Ok(c)
    }

    /// Secret files (database URL, cloud token) that group or other users can
    /// read. The collector still starts: this is a warning, not a refusal.
    pub fn loose_secret_files(&self) -> Vec<&std::path::Path> {
        let files = self.target.url_file.iter().chain(self.cloud.iter().filter_map(|c| c.token_file.as_ref()));
        files.map(|p| p.as_path()).filter(|p| loose(p)).collect()
    }

    /// Deadline for a category: explicit, or the interval, capped so that a
    /// collection never outlives its own schedule.
    pub fn deadline(&self, c: Category) -> Duration {
        let s = self.sampling.schedule(c);
        s.deadline.map_or(s.interval.0, |d| d.0.min(s.interval.0))
    }
}

#[cfg(unix)]
fn loose(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}
#[cfg(not(unix))]
fn loose(_: &std::path::Path) -> bool {
    false
}

fn yes() -> bool {
    true
}
fn two() -> u32 {
    2
}
fn d10s() -> Dur {
    Dur(Duration::from_secs(10))
}
fn d5s() -> Dur {
    Dur(Duration::from_secs(5))
}
fn d500ms() -> Dur {
    Dur(Duration::from_millis(500))
}
fn sched(secs: u64) -> Schedule {
    Schedule { enabled: true, interval: Dur(Duration::from_secs(secs)), deadline: None }
}
fn s_capabilities() -> Schedule {
    sched(300)
}
fn s_statements() -> Schedule {
    sched(60)
}
fn s_database() -> Schedule {
    sched(30)
}
fn s_relations() -> Schedule {
    sched(300)
}
fn s_activity() -> Schedule {
    sched(15)
}
fn s_locks() -> Schedule {
    sched(5)
}
/// 500: within every plan's statement limit (docs/phase5/resource-limits.md).
fn lim_statements() -> u32 {
    500
}
fn lim_tables() -> u32 {
    2_000
}
fn lim_indexes() -> u32 {
    4_000
}
fn lim_waiters() -> u32 {
    100
}
fn lim_vacuum() -> u32 {
    100
}
fn scope_db() -> StatementScope {
    StatementScope::Database
}
fn max_file_bytes() -> u64 {
    100 * 1024 * 1024
}
fn max_files() -> u32 {
    5
}
fn channel_capacity() -> usize {
    256
}
fn default_sampling() -> SamplingConfig {
    toml::from_str("").unwrap_or_else(|_| unreachable_sampling())
}
fn default_limits() -> LimitsConfig {
    toml::from_str("").unwrap_or_else(|_| unreachable_limits())
}
// `toml::from_str("")` cannot fail for structs whose fields all have defaults;
// these exist only to avoid a panic path.
fn unreachable_sampling() -> SamplingConfig {
    SamplingConfig {
        max_concurrency: 2,
        capabilities: s_capabilities(),
        statements: s_statements(),
        database: s_database(),
        relations: s_relations(),
        activity: s_activity(),
        locks: s_locks(),
        wal: s_database(),
        io: s_database(),
        replication: s_activity(),
        vacuum_progress: s_activity(),
    }
}
fn unreachable_limits() -> LimitsConfig {
    LimitsConfig {
        max_statements: lim_statements(),
        max_tables: lim_tables(),
        max_indexes: lim_indexes(),
        max_lock_waiters: lim_waiters(),
        max_vacuum_rows: lim_vacuum(),
        statement_scope: scope_db(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_and_defaults() {
        let c = Config::parse("collector_id = \"c1\"\n[target]\nname = \"t\"\nurl_env = \"X\"\n[output]\npath = \"-\"\n");
        assert!(c.is_ok(), "{c:?}");
        if let Ok(c) = c {
            assert!(!c.privacy.collect_query_text);
            assert!(!c.privacy.include_object_names);
            assert_eq!(c.sampling.statements.interval.0, Duration::from_secs(60));
            assert_eq!(c.deadline(Category::Locks), Duration::from_secs(5));
            assert!(c.cloud.is_none());
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn availability_windows_are_bounded_and_default_to_previous_limits() {
        let config = "collector_id = 'c'\n[target]\nname = 't'\nurl_env = 'X'\n[output]\npath = '-'\n";
        let defaults = Config::parse(config).unwrap().availability;
        assert_eq!(defaults.max_burst.0, Duration::from_secs(900));
        assert_eq!(defaults.cooldown.0, Duration::from_secs(600));

        let custom = Config::parse(&format!("{config}[availability]\nmax_burst = '5m'\ncooldown = '40m'")).unwrap().availability;
        assert_eq!(custom.max_burst.0, Duration::from_secs(300));
        assert_eq!(custom.cooldown.0, Duration::from_secs(2400));
        for setting in ["max_burst = '59s'", "max_burst = '901s'", "cooldown = '599s'", "cooldown = '86401s'"] {
            assert!(Config::parse(&format!("{config}[availability]\n{setting}")).is_err(), "{setting}");
        }
    }

    #[test]
    fn the_distributed_example_config_is_valid_and_safe() {
        let c = Config::parse(include_str!("../../../infrastructure/collector/collector.example.toml"));
        assert!(c.is_ok(), "{c:?}");
        if let Ok(c) = c {
            assert_eq!(c.target.tls_mode, Some(TlsMode::VerifyFull));
            assert!(!c.privacy.collect_query_text);
            assert!(!c.privacy.include_object_names);
            assert_eq!(c.limits.max_statements, 500);
            assert!(c.cloud.is_some());
        }
    }

    #[test]
    fn cloud_only_config_and_validation() {
        let base = "collector_id = \"c1\"\n[target]\nname = \"t\"\nurl_env = \"X\"\n";
        assert!(Config::parse(base).is_err(), "an output is required");
        let ok = format!(
            "{base}[cloud]\nendpoint = \"https://ingest.querywake.dev/v1/telemetry\"\ntoken_file = \"/run/secrets/qw\"\nspool_dir = \"/var/lib/querywake/spool\"\n"
        );
        let c = Config::parse(&ok);
        assert!(c.is_ok(), "{c:?}");
        let insecure = ok.replace("https://ingest.querywake.dev", "http://ingest.querywake.dev");
        assert!(Config::parse(&insecure).is_err());
        let inline = format!("{base}[cloud]\nendpoint = \"https://x/v1/telemetry\"\ntoken = \"qwc_secret\"\nspool_dir = \"/tmp/s\"\n");
        let e = Config::parse(&inline);
        assert!(e.is_err() && !format!("{e:?}").contains("qwc_secret"), "inline tokens are not accepted or echoed");
    }

    #[test]
    fn inline_url_is_rejected() {
        let c = Config::parse("collector_id = \"c1\"\n[target]\nname = \"t\"\nurl = \"postgres://u:p@h/d\"\n[output]\npath = \"-\"\n");
        assert!(c.is_err());
        let rendered = format!("{c:?}");
        assert!(!rendered.contains("u:p@"), "{rendered}");
    }

    #[test]
    fn invalid_toml_reports_location_without_echoing_input() {
        let below = "collector_id = 'fixture'\n[target]\nname = 'fixture'\nconnect_timeout = 'DX1-private-value'\n";
        let err = Config::parse(below).err().map(|error| error.to_string()).unwrap_or_default();
        assert!(err.contains("configuration_toml: line 4"), "{err}");
        assert!(!err.contains("DX1-private-value"));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("2m"), Some(Duration::from_secs(120)));
        assert_eq!(parse_duration("10"), None);
        assert_eq!(parse_duration("x5s"), None);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn readable_secret_files_are_flagged() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("qw-secret-mode-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (url, token) = (d.join("url"), d.join("token"));
        for f in [&url, &token] {
            std::fs::write(f, "x").unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let c = Config::parse(&format!(
            "collector_id = 'c'\n[target]\nname = 't'\nurl_file = '{}'\n[cloud]\nendpoint = 'https://ingest.querywake.dev/v1/telemetry'\ntoken_file = '{}'\nspool_dir = '{}'\n",
            url.display(),
            token.display(),
            d.display()
        ))
        .unwrap();
        assert!(c.loose_secret_files().is_empty());
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(c.loose_secret_files(), [token.as_path()]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
