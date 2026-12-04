//! Serialization cost of real telemetry (measurement, not a pass/fail test).
//!
//! Run: `QW_NDJSON=path/to/collector.ndjson cargo test --release -p querywake-protocol --test throughput -- --ignored --nocapture`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects, clippy::cast_precision_loss)]

use querywake_protocol::codec::{decode_line, encode_line};
use std::time::Instant;

#[test]
#[ignore = "measurement; needs QW_NDJSON"]
fn decode_encode_throughput() {
    let path = std::env::var("QW_NDJSON").expect("QW_NDJSON");
    let text = std::fs::read_to_string(path).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    let bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
    let batches: Vec<_> = lines.iter().map(|l| decode_line(l).unwrap()).collect();
    let mut dec = Vec::new();
    let mut enc = Vec::new();
    for _ in 0..7 {
        let t = Instant::now();
        for l in &lines {
            std::hint::black_box(decode_line(l).unwrap());
        }
        dec.push(t.elapsed().as_secs_f64());
        let t = Instant::now();
        for b in &batches {
            std::hint::black_box(encode_line(b).unwrap());
        }
        enc.push(t.elapsed().as_secs_f64());
    }
    dec.sort_by(f64::total_cmp);
    enc.sort_by(f64::total_cmp);
    let (d, e) = (dec[3], enc[3]);
    println!(
        "{{\"lines\":{},\"bytes\":{bytes},\"decode_validate_mb_s\":{:.1},\"encode_validate_mb_s\":{:.1},\"decode_us_per_batch\":{:.2},\"encode_us_per_batch\":{:.2}}}",
        lines.len(),
        bytes as f64 / d / 1e6,
        bytes as f64 / e / 1e6,
        d / lines.len() as f64 * 1e6,
        e / lines.len() as f64 * 1e6
    );
}
