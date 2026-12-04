//! Unit-carrying numeric types that make invalid telemetry unrepresentable.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// Error for a value that cannot be represented in telemetry.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("invalid telemetry value: {0}")]
pub struct InvalidValue(pub &'static str);

/// A non-negative, finite duration in milliseconds.
///
/// PostgreSQL reports durations as `double precision` milliseconds. `serde_json`
/// silently encodes NaN/inf as `null`, which would be indistinguishable from
/// "unavailable"; this type rejects such values at construction and at
/// deserialization so they can never enter or leave the pipeline.
#[derive(Clone, Copy, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Millis(f64);

impl Millis {
    pub const ZERO: Millis = Millis(0.0);

    /// Validates and wraps a millisecond value. `-0.0` is normalised to `0.0`.
    pub fn new(value: f64) -> Result<Self, InvalidValue> {
        if !value.is_finite() {
            return Err(InvalidValue("non-finite milliseconds"));
        }
        if value < 0.0 {
            return Err(InvalidValue("negative milliseconds"));
        }
        // `value` is finite and >= 0 here; adding 0.0 turns -0.0 into +0.0.
        Ok(Millis(value + 0.0))
    }

    pub fn from_micros(micros: u64) -> Self {
        // u64 -> f64 may round above 2^53 µs (~285 years); always finite and >= 0.
        #[allow(clippy::cast_precision_loss)]
        Millis(micros as f64 / 1000.0)
    }

    pub fn get(self) -> f64 {
        self.0
    }
}

impl fmt::Debug for Millis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ms", self.0)
    }
}

impl<'de> Deserialize<'de> for Millis {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        Millis::new(v).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_finite_and_negative() {
        assert!(Millis::new(f64::NAN).is_err());
        assert!(Millis::new(f64::INFINITY).is_err());
        assert!(Millis::new(f64::NEG_INFINITY).is_err());
        assert!(Millis::new(-0.001).is_err());
        assert_eq!(Millis::new(-0.0).map(|m| m.get().is_sign_positive()), Ok(true));
    }

    #[test]
    fn deserialization_validates() {
        assert!(serde_json::from_str::<Millis>("-1.0").is_err());
        assert!(serde_json::from_str::<Millis>("null").is_err());
        assert_eq!(serde_json::from_str::<Millis>("1.5").ok().map(Millis::get), Some(1.5));
    }
}
