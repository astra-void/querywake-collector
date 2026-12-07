//! An optional, customer-local compute availability lease. The collector
//! does not fetch provider APIs or open PostgreSQL to ask if it is awake.
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    path::Path,
    time::{Duration, SystemTime},
};

pub const REFRESH: Duration = Duration::from_secs(15);
const MAX_LEASE_BYTES: u64 = 1024;
const MAX_AGE: u64 = 90;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ComputeState {
    Active,
    Suspended,
    Paused,
    Unavailable,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    target: String,
    state: ComputeState,
    checked_at_unix: u64,
}

fn decode(input: &[u8], target: &str, now: u64) -> ComputeState {
    let Ok(lease) = serde_json::from_slice::<Lease>(input) else { return ComputeState::Unknown };
    if lease.target != target || now.checked_sub(lease.checked_at_unix).is_none_or(|age| age >= MAX_AGE) {
        return ComputeState::Unknown;
    }
    lease.state
}

pub fn read(path: &Path, target: &str) -> ComputeState {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let Ok(now) = now else { return ComputeState::Unknown };
    let Ok(meta) = std::fs::symlink_metadata(path) else { return ComputeState::Unknown };
    if !meta.is_file() || meta.len() > MAX_LEASE_BYTES {
        return ComputeState::Unknown;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            return ComputeState::Unknown;
        }
    }
    let Ok(file) = File::open(path) else { return ComputeState::Unknown };
    let mut bytes = Vec::new();
    if file.take(MAX_LEASE_BYTES + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_LEASE_BYTES {
        return ComputeState::Unknown;
    }
    decode(&bytes, target, now.as_secs())
}

pub async fn until_inactive(path: &Path, target: &str) {
    while read(path, target) == ComputeState::Active {
        tokio::time::sleep(REFRESH).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_future_unknown_or_wrong_target_never_opens_a_connection_window() {
        let active = br#"{"target":"primary","state":"active","checked_at_unix":100}"#;
        assert_eq!(decode(active, "primary", 100), ComputeState::Active);
        assert_eq!(decode(active, "primary", 189), ComputeState::Active);
        assert_eq!(decode(active, "primary", 190), ComputeState::Unknown);
        assert_eq!(decode(active, "primary", 99), ComputeState::Unknown);
        assert_eq!(decode(active, "replica", 100), ComputeState::Unknown);
        assert_eq!(decode(b"", "primary", 100), ComputeState::Unknown);
    }

    #[test]
    fn only_active_is_an_authorization_to_sample() {
        for (label, state) in [
            ("suspended", ComputeState::Suspended),
            ("paused", ComputeState::Paused),
            ("unavailable", ComputeState::Unavailable),
            ("unknown", ComputeState::Unknown),
        ] {
            let input = format!(r#"{{"target":"primary","state":"{label}","checked_at_unix":100}}"#);
            assert_eq!(decode(input.as_bytes(), "primary", 101), state);
        }
    }
}
