//! Stream-level integrity checks: sequence gaps, duplicates, ordering and
//! quality-flag tallies. Used by `querywake validate` and the benchmarks.
//! Arithmetic note: integer arithmetic here is index math over slices whose
//! bounds are checked first, or counts bounded by input length; floats are
//! IEEE and every output is checked for finiteness. Release builds also run
//! with overflow-checks enabled.
#![allow(clippy::arithmetic_side_effects)]

use querywake_protocol::Batch;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamReport {
    pub batches: usize,
    pub instances: usize,
    pub duplicates: usize,
    pub sequence_gaps: u64,
    pub out_of_order: usize,
    pub per_category: BTreeMap<String, usize>,
    pub quality_flags: BTreeMap<String, usize>,
    pub max_collection_duration_us: u64,
    pub mean_line_bytes: Option<u64>,
}

pub fn check_stream(batches: &[Batch]) -> StreamReport {
    let mut r = StreamReport { batches: batches.len(), ..StreamReport::default() };
    let mut per_instance: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    let mut last_seq: BTreeMap<&str, u64> = BTreeMap::new();
    let mut bytes = 0u64;
    for b in batches {
        per_instance.entry(b.collector.instance_id.as_str()).or_default().push(b.sequence);
        if let Some(prev) = last_seq.insert(b.collector.instance_id.as_str(), b.sequence)
            && b.sequence < prev
        {
            r.out_of_order += 1;
        }
        *r.per_category.entry(b.category().as_str().to_string()).or_default() += 1;
        for f in &b.quality.flags {
            let name =
                serde_json::to_value(f).ok().and_then(|v| v.get("flag").and_then(|x| x.as_str().map(String::from))).unwrap_or_default();
            *r.quality_flags.entry(name).or_default() += 1;
        }
        r.max_collection_duration_us = r.max_collection_duration_us.max(b.collection_duration_us);
        bytes = bytes.saturating_add(serde_json::to_string(b).map(|s| s.len() as u64).unwrap_or(0));
    }
    r.instances = per_instance.len();
    for seqs in per_instance.values_mut() {
        seqs.sort_unstable();
        let before = seqs.len();
        seqs.dedup();
        r.duplicates += before - seqs.len();
        for w in seqs.windows(2) {
            r.sequence_gaps = r.sequence_gaps.saturating_add(w[1].saturating_sub(w[0]).saturating_sub(1));
        }
    }
    if !batches.is_empty() {
        r.mean_line_bytes = Some(bytes / batches.len() as u64);
    }
    r
}
