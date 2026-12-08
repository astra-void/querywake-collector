//! PostgreSQL connectivity, capability discovery and statistics queries.
//!
//! Everything in this crate is read-only by construction: sessions are opened
//! with `default_transaction_read_only=on`, and the only statements issued are
//! SELECTs against `pg_catalog` statistics views/functions and the
//! pg_stat_statements extension. No application table is ever read.

pub mod backoff;
pub mod capabilities;
pub mod client;
pub mod config;
mod decode;
pub mod error;
pub mod sources;

pub use capabilities::{Capabilities, discover};
pub use client::PgClient;
pub use config::{ConnectionConfig, SecretUrl, TlsMode};
pub use error::{PgError, ROOT_CERT_UNREADABLE};
pub use sqlx::postgres::PgConnection;
