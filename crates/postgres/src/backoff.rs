//! Exponential backoff with full jitter and a hard attempt bound.

use std::time::Duration;

/// Exponential backoff with "full jitter": delay is uniform in
/// `[0, min(max, base * 2^attempt)]`. Bounded by `max_attempts` so that a
/// retry loop can never spin forever; callers decide what to do afterwards
/// (the collector keeps the process alive and retries on the next cycle).
#[derive(Clone, Debug)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    max_attempts: u32,
    attempt: u32,
    rng: SplitMix64,
}

impl Backoff {
    pub fn new(base: Duration, max: Duration, max_attempts: u32, seed: u64) -> Self {
        Backoff { base, max, max_attempts, attempt: 0, rng: SplitMix64(seed) }
    }

    pub fn attempts(&self) -> u32 {
        self.attempt
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Next delay, or `None` when the attempt budget is exhausted.
    pub fn next_delay(&mut self) -> Option<Duration> {
        if self.attempt >= self.max_attempts {
            return None;
        }
        let exp = 1u32.checked_shl(self.attempt.min(30)).unwrap_or(u32::MAX);
        let ceiling = self.base.checked_mul(exp).unwrap_or(self.max).min(self.max);
        self.attempt = self.attempt.saturating_add(1);
        let ceiling_ns = u64::try_from(ceiling.as_nanos()).unwrap_or(u64::MAX);
        let jitter = if ceiling_ns == 0 { 0 } else { self.rng.next().checked_rem(ceiling_ns.saturating_add(1)).unwrap_or(0) };
        Some(Duration::from_nanos(jitter))
    }
}

/// Small deterministic PRNG for jitter (not for anything security related).
#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// A seed derived from the clock and process id, for production use.
pub fn entropy_seed() -> u64 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    u64::from(nanos) ^ (u64::from(std::process::id()) << 32)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn bounded_and_capped(base_ms in 1u64..1000, max_ms in 1u64..60_000, attempts in 0u32..40, seed in any::<u64>()) {
            let max = Duration::from_millis(max_ms);
            let mut b = Backoff::new(Duration::from_millis(base_ms), max, attempts, seed);
            let mut n = 0;
            while let Some(d) = b.next_delay() {
                prop_assert!(d <= max);
                n += 1;
                prop_assert!(n <= attempts);
            }
            prop_assert_eq!(n, attempts);
        }
    }
}
