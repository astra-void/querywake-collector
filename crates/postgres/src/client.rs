//! Bounded connection pool with lazy (re)connection.

use crate::config::ConnectionConfig;
use crate::error::PgError;
use sqlx::Postgres;
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgPool, PgPoolOptions};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

/// A bounded pool of read-only monitoring connections.
///
/// Broken connections are discarded by the pool and replaced on the next
/// acquire, which is how reconnection happens; callers apply backoff between
/// failed acquires.
///
/// Because `test_before_acquire` replaces a terminated *idle* session
/// transparently, a reconnect is not always visible as an error to the caller.
/// The client therefore counts every physical session it opens
/// ([`PgClient::sessions_opened`]) and the peak pool size; openings beyond that
/// peak are replacements of earlier sessions ([`PgClient::session_replacements`]).
#[derive(Clone, Debug)]
pub struct PgClient {
    pool: PgPool,
    endpoint: String,
    opened: Arc<AtomicU64>,
    peak_size: Arc<AtomicU32>,
    /// The CA file sqlx reads on each new session, when certificates are verified.
    root_cert: Option<std::path::PathBuf>,
}

impl PgClient {
    pub fn new(config: &ConnectionConfig) -> Result<Self, PgError> {
        if config.max_connections == 0 {
            return Err(PgError::Config("max_connections must be >= 1".into()));
        }
        let options = config.to_connect_options()?;
        let opened = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&opened);
        let pool = PgPoolOptions::new()
            .after_connect(move |_conn, _meta| {
                let counter = Arc::clone(&counter);
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })
            })
            .max_connections(config.max_connections)
            .min_connections(0)
            .acquire_timeout(config.connect_timeout)
            .idle_timeout(Some(Duration::from_secs(300)))
            .max_lifetime(Some(Duration::from_secs(1800)))
            .test_before_acquire(true)
            .connect_lazy_with(options);
        let verifies = matches!(config.effective_tls_mode(), crate::config::TlsMode::VerifyCa | crate::config::TlsMode::VerifyFull);
        let root_cert = config.tls_root_cert.clone().filter(|_| verifies && config.tls_root_pem.is_none());
        Ok(PgClient { pool, endpoint: config.redacted_endpoint(), opened, peak_size: Arc::new(AtomicU32::new(0)), root_cert })
    }

    pub async fn acquire(&self) -> Result<PoolConnection<Postgres>, PgError> {
        let conn = self.pool.acquire().await.map_err(|e| {
            // sqlx reads the CA file mid-connect and reports a failed read as I/O,
            // which would read as a network problem.
            if self.root_cert.as_ref().is_some_and(|p| std::fs::File::open(p).is_err()) {
                return PgError::Tls(crate::error::ROOT_CERT_UNREADABLE.into());
            }
            PgError::from(e)
        })?;
        self.peak_size.fetch_max(self.pool.size(), Ordering::Relaxed);
        Ok(conn)
    }

    /// Physical sessions opened since the client was created.
    pub fn sessions_opened(&self) -> u64 {
        self.opened.load(Ordering::Relaxed)
    }

    /// Sessions opened beyond the peak concurrent pool size, i.e. sessions
    /// that replaced a terminated, expired or broken earlier session.
    pub fn session_replacements(&self) -> u64 {
        self.sessions_opened().saturating_sub(u64::from(self.peak_size.load(Ordering::Relaxed)))
    }

    /// Host:port/db without credentials.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn open_connections(&self) -> u32 {
        self.pool.size()
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::{SecretUrl, TlsMode};

    async fn acquire_error(mode: TlsMode, root_cert: &str) -> PgError {
        let mut c = ConnectionConfig::new(SecretUrl::new("postgres://monitor:pw@127.0.0.1:1/app".into()));
        c.tls_mode = Some(mode);
        c.tls_root_cert = Some(root_cert.into());
        c.connect_timeout = Duration::from_secs(2);
        let client = PgClient::new(&c).unwrap();
        client.acquire().await.err().unwrap()
    }

    #[tokio::test]
    async fn an_unreadable_ca_file_is_a_tls_failure_not_connectivity() {
        let missing = "/nonexistent/querywake-test-ca.pem";
        assert!(matches!(acquire_error(TlsMode::VerifyFull, missing).await, PgError::Tls(m) if m == crate::error::ROOT_CERT_UNREADABLE));
        assert!(matches!(acquire_error(TlsMode::VerifyCa, missing).await, PgError::Tls(_)));
        // Modes that never read the file keep their own error.
        assert!(!matches!(acquire_error(TlsMode::Require, missing).await, PgError::Tls(_)));
        assert!(!matches!(acquire_error(TlsMode::Disable, missing).await, PgError::Tls(_)));
        // A readable file leaves the real cause (here a refused port) alone.
        let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        assert!(!matches!(acquire_error(TlsMode::VerifyFull, ca).await, PgError::Tls(_)));
    }
}
