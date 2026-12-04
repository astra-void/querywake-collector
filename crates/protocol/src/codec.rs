//! NDJSON line encoding with validation on both sides.

use crate::{Batch, PROTOCOL_VERSION};

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("batch failed validation: {0}")]
    Invalid(#[from] crate::InvalidValue),
    #[error("unsupported protocol major version {0}")]
    UnsupportedVersion(u16),
}

/// Encodes one batch as a single NDJSON line (without trailing newline).
pub fn encode_line(batch: &Batch) -> Result<String, CodecError> {
    batch.validate()?;
    let line = serde_json::to_string(batch)?;
    debug_assert!(!line.contains('\n'));
    Ok(line)
}

/// Decodes and validates one NDJSON line.
pub fn decode_line(line: &str) -> Result<Batch, CodecError> {
    let batch: Batch = serde_json::from_str(line)?;
    if !PROTOCOL_VERSION.can_read(batch.protocol_version) {
        return Err(CodecError::UnsupportedVersion(batch.protocol_version.major));
    }
    batch.validate()?;
    Ok(batch)
}
