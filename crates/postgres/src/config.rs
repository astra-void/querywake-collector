//! Connection configuration with credential-safe formatting.

use crate::error::PgError;
use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

/// A connection URL that may contain a password. It cannot be printed:
/// `Debug` and `Display` are redacted, and there is no accessor returning the
/// raw string outside this crate.
#[derive(Clone)]
pub struct SecretUrl(String);

impl SecretUrl {
    pub fn new(url: String) -> Self {
        SecretUrl(url)
    }
}

impl fmt::Debug for SecretUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretUrl(<redacted>)")
    }
}

impl fmt::Display for SecretUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// TLS policy. The default is `VerifyFull`: certificate chain *and* host name
/// are verified. Weaker modes must be chosen explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    Disable,
    /// Encrypts but does not verify the server (vulnerable to MITM).
    Require,
    /// Verifies the chain but not the host name.
    VerifyCa,
    VerifyFull,
}

impl TlsMode {
    fn to_sqlx(self) -> PgSslMode {
        match self {
            TlsMode::Disable => PgSslMode::Disable,
            TlsMode::Require => PgSslMode::Require,
            TlsMode::VerifyCa => PgSslMode::VerifyCa,
            TlsMode::VerifyFull => PgSslMode::VerifyFull,
        }
    }
}

/// Everything needed to open monitoring connections.
#[derive(Clone)]
pub struct ConnectionConfig {
    pub url: SecretUrl,
    /// When `None`, an explicit `sslmode` in the URL is honoured, otherwise
    /// `VerifyFull` is used.
    pub tls_mode: Option<TlsMode>,
    /// Additional trusted root certificate (PEM). Note: with the rustls backend
    /// this is *added* to the bundled Mozilla roots, unlike libpq where
    /// `sslrootcert` replaces the system store.
    pub tls_root_cert: Option<PathBuf>,
    /// Inline trust anchors for this connection. Takes precedence over the
    /// legacy path; SQLx still includes its public roots and verifies the host.
    pub tls_root_pem: Option<Vec<u8>>,
    pub connect_timeout: Duration,
    /// Server-side `statement_timeout` for every collector query.
    pub statement_timeout: Duration,
    /// Server-side `lock_timeout`: catalog reads never queue behind DDL.
    pub lock_timeout: Duration,
    pub max_connections: u32,
    pub application_name: String,
    /// Connect to this address instead of resolving the URL's host name.
    /// TLS still verifies the certificate against the host name. Used by
    /// the hosted poller to pin an address it has checked (ADR 0027).
    pub hostaddr: Option<IpAddr>,
}

impl fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // PgConnectOptions derives Debug *including the password*; it is never
        // stored here and never formatted anywhere in this crate.
        f.debug_struct("ConnectionConfig")
            .field("url", &self.url)
            .field("tls_mode", &self.tls_mode)
            .field("tls_root_cert", &self.tls_root_cert)
            .field("connect_timeout", &self.connect_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("lock_timeout", &self.lock_timeout)
            .field("max_connections", &self.max_connections)
            .field("application_name", &self.application_name)
            .field("hostaddr", &self.hostaddr)
            .finish()
    }
}

impl ConnectionConfig {
    pub fn new(url: SecretUrl) -> Self {
        ConnectionConfig {
            url,
            tls_mode: None,
            tls_root_cert: None,
            tls_root_pem: None,
            connect_timeout: Duration::from_secs(10),
            statement_timeout: Duration::from_secs(5),
            lock_timeout: Duration::from_millis(500),
            max_connections: 2,
            application_name: "querywake-collector".into(),
            hostaddr: None,
        }
    }

    /// Effective TLS mode after applying precedence rules.
    pub fn effective_tls_mode(&self) -> TlsMode {
        if let Some(m) = self.tls_mode {
            return m;
        }
        match url_query_param(&self.url.0, "sslmode").as_deref() {
            Some("disable") => TlsMode::Disable,
            // allow/prefer (opportunistic TLS) are rejected in
            // `to_connect_options`: silently downgrading is not acceptable.
            Some("require") => TlsMode::Require,
            Some("verify-ca") => TlsMode::VerifyCa,
            _ => TlsMode::VerifyFull,
        }
    }

    /// Builds sqlx options. The result is consumed immediately by the pool and
    /// must never be logged.
    pub(crate) fn to_connect_options(&self) -> Result<PgConnectOptions, PgError> {
        if let Some(mode) = url_query_param(&self.url.0, "sslmode")
            && matches!(mode.as_str(), "allow" | "prefer")
            && self.tls_mode.is_none()
        {
            return Err(PgError::Config(
                "sslmode=allow/prefer is not supported; set tls.mode explicitly (disable, require, verify-ca, verify-full)".into(),
            ));
        }
        let mut opts = PgConnectOptions::from_str(&self.url.0).map_err(|_| PgError::Config("connection URL could not be parsed".into()))?;
        // The destination is the pinned address when there is one.
        let local_destination = self.hostaddr.map_or_else(|| is_local_host(opts.get_host()), |ip| ip.is_loopback());
        if uses_fixture_credential(&self.url.0) && !local_destination {
            return Err(PgError::Config(format!(
                "a development fixture credential (prefix `{FIXTURE_SECRET_PREFIX}`) may only be used against a loopback host or local socket"
            )));
        }
        opts = opts.ssl_mode(self.effective_tls_mode().to_sqlx());
        if let Some(ip) = self.hostaddr {
            // A Unix socket path cannot be pinned; refuse rather than ignore.
            if opts.get_host().starts_with('/') {
                return Err(PgError::Config("hostaddr requires a TCP host".into()));
            }
            opts = opts.hostaddr(ip);
        }
        if let Some(pem) = &self.tls_root_pem {
            opts = opts.ssl_root_cert_from_pem(pem.clone());
        } else if let Some(ca) = &self.tls_root_cert {
            opts = opts.ssl_root_cert(ca);
        }
        let ms = |d: Duration| d.as_millis().max(1).to_string();
        opts = opts
            .application_name(&self.application_name)
            .options([
                ("search_path", "pg_catalog".to_string()),
                // Defence in depth: the collector only issues SELECTs, but the
                // session itself also refuses writes.
                ("default_transaction_read_only", "on".to_string()),
                ("statement_timeout", ms(self.statement_timeout)),
                ("lock_timeout", ms(self.lock_timeout)),
                ("idle_in_transaction_session_timeout", ms(self.statement_timeout.saturating_mul(2))),
                // The same few statements repeat for the whole session; this halves
                // re-planning of the parameterized ones (stage-1 profile, Phase 10.1).
                ("plan_cache_mode", "force_generic_plan".to_string()),
            ])
            // Per-statement logging only at TRACE so logs do not grow with the
            // number of samples; slow collector statements are worth a warning.
            .log_statements(log::LevelFilter::Trace)
            .log_slow_statements(log::LevelFilter::Warn, Duration::from_secs(2));
        Ok(opts)
    }

    /// Host name and port from the URL (no credentials), for resolution.
    pub fn host_port(&self) -> Option<(String, u16)> {
        let o = PgConnectOptions::from_str(&self.url.0).ok()?;
        let host = o.get_host().trim_start_matches('[').trim_end_matches(']').to_string();
        (!host.is_empty() && !host.starts_with('/')).then_some((host, o.get_port()))
    }

    /// Host/port/database for display, with no user or password.
    pub fn redacted_endpoint(&self) -> String {
        match PgConnectOptions::from_str(&self.url.0) {
            Ok(o) => format!("{}:{}/{}", o.get_host(), o.get_port(), o.get_database().unwrap_or("?")),
            Err(_) => "<unparseable url>".into(),
        }
    }
}

/// Reserved prefix of every synthetic credential in this repository's
/// fixtures (containers, tests, benchmarks). Such credentials are refused for
/// any non-local host, so a copied development URL can never be used against
/// a real server by accident.
pub const FIXTURE_SECRET_PREFIX: &str = "qw-fixture-";

fn uses_fixture_credential(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let userinfo = rest.split_once('@').map(|(u, _)| u).unwrap_or_default();
    let password = userinfo.split_once(':').map(|(_, p)| p).unwrap_or_default();
    password.starts_with(FIXTURE_SECRET_PREFIX) || url_query_param(url, "password").is_some_and(|p| p.starts_with(FIXTURE_SECRET_PREFIX))
}

fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.starts_with('/') || h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn url_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "postgres://monitor:S3cr3t-Fixture-PW@db.example.internal:5432/app?sslmode=require";

    #[test]
    fn debug_and_display_never_show_password() {
        let c = ConnectionConfig::new(SecretUrl::new(URL.into()));
        for s in [format!("{c:?}"), format!("{:?}", c.url), format!("{}", c.url), c.redacted_endpoint()] {
            assert!(!s.contains("S3cr3t-Fixture-PW"), "{s}");
            assert!(!s.contains("monitor:"), "{s}");
        }
    }

    #[test]
    fn fixture_credentials_only_for_local_hosts() {
        let ok = ["127.0.0.1:55417", "localhost:5432", "[::1]:5432"];
        for h in ok {
            let c = ConnectionConfig::new(SecretUrl::new(format!("postgres://querywake:qw-fixture-monitor-pw@{h}/appdb?sslmode=disable")));
            assert!(c.to_connect_options().is_ok(), "{h}");
        }
        for url in [
            "postgres://querywake:qw-fixture-monitor-pw@db.example.com:5432/appdb",
            "postgres://querywake:qw-fixture-monitor-pw@10.0.0.5/appdb",
            "postgres://querywake@db.example.com/appdb?password=qw-fixture-monitor-pw",
        ] {
            let c = ConnectionConfig::new(SecretUrl::new(url.into()));
            let e = c.to_connect_options().err().map(|e| e.to_string()).unwrap_or_default();
            assert!(e.contains("fixture credential"), "{url}: {e}");
            assert!(!e.contains("qw-fixture-monitor-pw"), "error must not echo the secret: {e}");
        }
        // Non-fixture credentials are unaffected.
        assert!(ConnectionConfig::new(SecretUrl::new(URL.into())).to_connect_options().is_ok());
    }

    #[test]
    fn tls_precedence() {
        let mut c = ConnectionConfig::new(SecretUrl::new(URL.into()));
        assert_eq!(c.effective_tls_mode(), TlsMode::Require);
        c.tls_mode = Some(TlsMode::VerifyFull);
        assert_eq!(c.effective_tls_mode(), TlsMode::VerifyFull);
        let c = ConnectionConfig::new(SecretUrl::new("postgres://h/db".into()));
        assert_eq!(c.effective_tls_mode(), TlsMode::VerifyFull);
    }

    #[test]
    fn prefer_requires_explicit_choice() {
        let c = ConnectionConfig::new(SecretUrl::new("postgres://u:p@h/db?sslmode=prefer".into()));
        assert!(c.to_connect_options().is_err());
    }

    #[test]
    fn parse_error_does_not_echo_url() {
        let c = ConnectionConfig::new(SecretUrl::new("postgres://u:S3cr3t@[::1/db".into()));
        let e = c.to_connect_options().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(!e.contains("S3cr3t"));
    }

    #[test]
    fn fixture_credentials_follow_the_pinned_destination() {
        let url = "postgres://u:qw-fixture-pw@db.example.com/app?sslmode=disable";
        let mut c = ConnectionConfig::new(SecretUrl::new(url.into()));
        assert!(c.to_connect_options().is_err(), "remote name, no pin");
        c.hostaddr = Some("127.0.0.1".parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        assert!(c.to_connect_options().is_ok(), "pinned to loopback");
        c.hostaddr = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)));
        assert!(c.to_connect_options().is_err(), "pinned to a public address");
        let mut c = ConnectionConfig::new(SecretUrl::new("postgres://u:qw-fixture-pw@localhost/app?sslmode=disable".into()));
        c.hostaddr = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)));
        assert!(c.to_connect_options().is_err(), "a local name pinned elsewhere");
    }
}
