//! Querywake collector library: configuration, per-category collection,
//! runtime scheduling and local export. The `querywake` binary is a thin CLI
//! over this crate; integration tests drive [`categories::Worker`] directly to
//! take deterministic samples without timers.

pub mod categories;
pub mod cloud;
pub mod config;
pub mod export;
#[cfg(unix)]
pub mod log_capture;
pub mod plan_capture;
pub mod runtime;
pub mod schedule_state;
