//! Error type with classification and credential-safe formatting.

use querywake_protocol::ErrorClass;

/// Errors from the PostgreSQL layer.
///
/// `Display` never includes connection strings or passwords. Server messages
/// are kept out of `Display` too (they can name relations or roles); they are
/// available through [`PgError::server_message`] for local debug logging only
/// and are never exported in telemetry.
#[derive(Debug, thiserror::Error)]
pub enum PgError {
    #[error("database error (SQLSTATE {sqlstate})")]
    Database { sqlstate: String, message: String },
    #[error("connection error: {0}")]
    Connection(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("timed out")]
    Timeout,
    #[error("connection pool exhausted or closed")]
    Pool,
    #[error("decode error in column {column}: {detail}")]
    Decode { column: String, detail: String },
    #[error("configuration error: {0}")]
    Config(String),
    #[error("protocol value error: {0}")]
    Value(#[from] querywake_protocol::InvalidValue),
}

impl PgError {
    pub fn class(&self) -> ErrorClass {
        match self {
            PgError::Database { sqlstate, .. } => match sqlstate.as_str() {
                // query_canceled (statement_timeout) / lock_not_available (lock_timeout)
                "57014" | "55P03" => ErrorClass::Timeout,
                "42501" => ErrorClass::PermissionDenied,
                "42P01" | "42883" | "42703" | "3F000" => ErrorClass::ObjectMissing,
                s if s.starts_with("08") || s == "57P01" || s == "57P02" || s == "57P03" => ErrorClass::ConnectionLost,
                s => ErrorClass::Server { sqlstate: s.to_string() },
            },
            PgError::Connection(_) | PgError::Tls(_) | PgError::Pool => ErrorClass::ConnectionLost,
            PgError::Timeout => ErrorClass::Timeout,
            PgError::Decode { .. } | PgError::Value(_) => ErrorClass::Decode,
            PgError::Config(_) => ErrorClass::Other,
        }
    }

    pub fn sqlstate(&self) -> Option<&str> {
        match self {
            PgError::Database { sqlstate, .. } => Some(sqlstate),
            _ => None,
        }
    }

    pub fn server_message(&self) -> Option<&str> {
        match self {
            PgError::Database { message, .. } => Some(message),
            _ => None,
        }
    }

    /// Whether the failure is about the connection (worth reconnecting) rather
    /// than about one query.
    pub fn is_connection_level(&self) -> bool {
        matches!(self.class(), ErrorClass::ConnectionLost)
    }

    pub(crate) fn decode(column: &str, detail: impl std::fmt::Display) -> Self {
        PgError::Decode { column: column.to_string(), detail: detail.to_string() }
    }
}

fn is_tls_failure(io: &std::io::Error) -> bool {
    io.kind() == std::io::ErrorKind::InvalidData
        && io.get_ref().is_some_and(|inner| {
            let t = inner.to_string().to_ascii_lowercase();
            t.contains("certificate") || t.contains("handshake") || t.contains("tls") || t.contains("alert")
        })
}

impl From<sqlx::Error> for PgError {
    fn from(e: sqlx::Error) -> Self {
        match e {
            sqlx::Error::Database(db) => PgError::Database {
                sqlstate: db.code().map(|c| c.into_owned()).unwrap_or_else(|| "XX000".into()),
                message: db.message().to_string(),
            },
            // rustls reports a failed handshake (untrusted issuer, expired
            // certificate, name mismatch) as an InvalidData I/O error that
            // wraps the TLS error; keep it apart from network failures so it
            // can be explained. The text is not kept (it can name the host).
            sqlx::Error::Io(io) if is_tls_failure(&io) => PgError::Tls("certificate or handshake rejected".into()),
            sqlx::Error::Io(io) => PgError::Connection(io.kind().to_string()),
            sqlx::Error::Tls(t) => PgError::Tls(t.to_string()),
            sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::WorkerCrashed => PgError::Pool,
            sqlx::Error::Protocol(p) => PgError::Connection(format!("protocol: {p}")),
            sqlx::Error::ColumnNotFound(c) => PgError::decode(&c, "column not found"),
            sqlx::Error::ColumnDecode { index, source } => PgError::decode(&index, source),
            sqlx::Error::Decode(d) => PgError::decode("?", d),
            // Configuration errors come from URL parsing; the url crate's
            // messages do not echo the input, but stay generic regardless.
            sqlx::Error::Configuration(_) => PgError::Config("invalid connection configuration".into()),
            other => PgError::Connection(other.to_string()),
        }
    }
}
