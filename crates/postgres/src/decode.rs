//! Typed, checked row decoding. Every numeric conversion is explicit: negative
//! counters, out-of-range OIDs and non-finite floats are errors, never silently
//! coerced.

use crate::error::PgError;
use querywake_protocol::Millis;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;

pub(crate) fn opt_i64(row: &PgRow, col: &str) -> Result<Option<i64>, PgError> {
    row.try_get::<Option<i64>, _>(col).map_err(|e| PgError::decode(col, e))
}

pub(crate) fn u64_req(row: &PgRow, col: &str) -> Result<u64, PgError> {
    opt_u64(row, col)?.ok_or_else(|| PgError::decode(col, "unexpected NULL"))
}

pub(crate) fn opt_u64(row: &PgRow, col: &str) -> Result<Option<u64>, PgError> {
    match opt_i64(row, col)? {
        None => Ok(None),
        Some(v) => u64::try_from(v).map(Some).map_err(|_| PgError::decode(col, "negative counter")),
    }
}

pub(crate) fn u32_req(row: &PgRow, col: &str) -> Result<u32, PgError> {
    let v = opt_i64(row, col)?.ok_or_else(|| PgError::decode(col, "unexpected NULL"))?;
    u32::try_from(v).map_err(|_| PgError::decode(col, "out of u32 range"))
}

pub(crate) fn i32_req(row: &PgRow, col: &str) -> Result<i32, PgError> {
    row.try_get::<i32, _>(col).map_err(|e| PgError::decode(col, e))
}

pub(crate) fn opt_millis(row: &PgRow, col: &str) -> Result<Option<Millis>, PgError> {
    match row.try_get::<Option<f64>, _>(col).map_err(|e| PgError::decode(col, e))? {
        None => Ok(None),
        Some(v) => Millis::new(v).map(Some).map_err(|e| PgError::decode(col, e)),
    }
}

pub(crate) fn millis_req(row: &PgRow, col: &str) -> Result<Millis, PgError> {
    opt_millis(row, col)?.ok_or_else(|| PgError::decode(col, "unexpected NULL"))
}

pub(crate) fn opt_ts(row: &PgRow, col: &str) -> Result<Option<OffsetDateTime>, PgError> {
    row.try_get::<Option<OffsetDateTime>, _>(col).map_err(|e| PgError::decode(col, e))
}

pub(crate) fn ts_req(row: &PgRow, col: &str) -> Result<OffsetDateTime, PgError> {
    opt_ts(row, col)?.ok_or_else(|| PgError::decode(col, "unexpected NULL"))
}

pub(crate) fn opt_string(row: &PgRow, col: &str) -> Result<Option<String>, PgError> {
    row.try_get::<Option<String>, _>(col).map_err(|e| PgError::decode(col, e))
}

pub(crate) fn opt_bool(row: &PgRow, col: &str) -> Result<Option<bool>, PgError> {
    row.try_get::<Option<bool>, _>(col).map_err(|e| PgError::decode(col, e))
}

/// Quotes an identifier for safe interpolation (schema names discovered from
/// the catalog, never user input).
pub(crate) fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Marks dynamically assembled SQL as audited.
///
/// Dynamic SQL in this crate only ever interpolates: column names taken from
/// fixed lists in the source code (and verified to exist in the catalog), the
/// pg_stat_statements schema name read from `pg_extension` and quoted with
/// [`quote_ident`], and integers. No configuration or user input is
/// interpolated; runtime values are always bound as parameters.
pub(crate) fn audited(sql: String) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(sql)
}
