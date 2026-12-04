//! Normalization: turns cumulative PostgreSQL statistics into mathematically
//! correct interval statistics and sanitizes opt-in query text.
//!
//! This crate is pure (no I/O, no clock reads); every timestamp it uses comes
//! from the server samples passed in, which makes it fully deterministic and
//! testable with property-based tests.

pub mod delta;
pub mod epoch;
pub mod redaction;
pub mod statements;
pub mod tracker;

pub use delta::{CounterSet, DeltaError, Monotonic, per_unit};
pub use epoch::{EpochSnapshot, Transition, classify};
pub use statements::{RawStatement, StatementNormalizer, StatementsInput, StatementsOutput};
pub use tracker::{BaselineReason, CallContext, DeltaTracker, Observation, Processed, RowOutcome, TrackerStats};
