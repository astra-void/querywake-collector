// Copied from Querywake's optimizer (its provenance module only).
//! `qw_provenance` record intake and the xmin-horizon binding rule
//! in Rust.
//!
//! Pure functions: no I/O. The collector-side acquisition (jsonlog tailing,
//! horizon probe, post-execution lookup) feeds these types for the opt-in
//! native log reader and for offline replay.
//!
//! Trust boundary. A record is accepted only from a jsonlog line whose native
//! source location is the module's emit function, and only within the
//! configured source's system identifier and postmaster epoch. The check
//! relies on native log metadata. The server and the collector are external
//! evidence sources. The check provides source validation without cryptographic attestation.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const PREFIX: &str = "qw_provenance: ";
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
pub const MAX_NODES: usize = 64;
/// Freshness window between execution end and the post-execution catalog lookup.
pub const WINDOW_US: i64 = 120_000_000;

/// The jsonlog fields the intake uses. Other fields are ignored.
#[derive(Clone, Debug, Deserialize)]
pub struct LogLine {
    #[serde(default)]
    pub pid: Option<i64>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub line_num: Option<i64>,
    #[serde(default)]
    pub session_start: Option<String>,
    #[serde(default)]
    pub error_severity: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub func_name: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub backend_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Scan kind as the module reports it (Seq, Index, IndexOnly, Bitmap, ...).
    pub k: String,
    pub r: u32,
    pub rk: String,
    pub i: u32,
    /// Whether the node executed. `None` when the executor could not tell.
    pub x: Option<bool>,
}

/// Record payload, versions 1 and 2 (2 adds the instance-budget fields).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub v: u32,
    pub sys: String,
    pub pgv: u32,
    pub pm: i64,
    pub db: u32,
    pub role: u32,
    pub suser: u32,
    pub pid: i64,
    pub be: i64,
    pub end: i64,
    pub dur_us: i64,
    pub lvl: i32,
    pub pl: i32,
    pub top: bool,
    pub qid: i64,
    pub cmd: String,
    /// This backend's sampled executions not recorded since its previous record (any cap).
    pub dropped: u32,
    /// v2: the part of `dropped` refused by the instance-wide budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qdrop: Option<u32>,
    /// v2: instance-wide budget refusals since postmaster start (monotonic within `pm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gq: Option<u64>,
    pub nodes: Vec<Node>,
    pub n: u32,
    pub trunc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Key {
    pub session_id: String,
    pub line_num: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Accepted {
    pub key: Key,
    pub record: Record,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Intake {
    pub accepted: Vec<Accepted>,
    /// Lines carrying the prefix that failed authentication or validation, with the reason.
    pub rejected: Vec<&'static str>,
    /// Keys seen with different payloads: every copy is withheld.
    pub quarantined: Vec<Key>,
    pub duplicates: u64,
}

/// "YYYY-MM-DD HH:MM:SS UTC" to Unix seconds.
#[allow(clippy::arithmetic_side_effects)] // every field is range-checked below, so no step can overflow
fn utc_seconds(text: &str) -> Option<i64> {
    let t = text.strip_suffix(" UTC")?;
    let (date, clock) = t.split_once(' ')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let mut c = clock.split(':').map(|p| p.parse::<i64>().ok());
    let (hh, mm, ss) = (c.next()??, c.next()??, c.next()??);
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&day) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Authenticate by native source location, validate against the line, deduplicate, quarantine conflicts.
pub fn intake(lines: &[LogLine]) -> Intake {
    let mut out = Intake::default();
    let mut seen: BTreeMap<Key, (String, usize)> = BTreeMap::new();
    let mut conflicted: BTreeSet<Key> = BTreeSet::new();
    let mut accepted: Vec<Accepted> = vec![];
    for l in lines {
        let Some(msg) = l.message.as_deref() else { continue };
        let Some(body) = msg.strip_prefix(PREFIX) else { continue };
        let authentic = l.file_name.as_deref() == Some("qw_provenance.c")
            && l.func_name.as_deref() == Some("qwp_emit")
            && l.error_severity.as_deref() == Some("LOG")
            && l.backend_type.as_deref() == Some("client backend");
        if !authentic {
            out.rejected.push("source_location_not_module");
            continue;
        }
        if msg.len() > MAX_MESSAGE_BYTES {
            out.rejected.push("record_too_large");
            continue;
        }
        let Ok(r) = serde_json::from_str::<Record>(body) else {
            out.rejected.push("invalid_payload");
            continue;
        };
        // Each version carries exactly its own fields: a v1 line with v2 fields (or the reverse) is malformed.
        let fields_match = match r.v {
            1 => r.qdrop.is_none() && r.gq.is_none(),
            2 => r.qdrop.is_some() && r.gq.is_some(),
            _ => false,
        };
        if !fields_match {
            out.rejected.push("unsupported_version");
            continue;
        }
        if r.nodes.len() > MAX_NODES || r.nodes.len() != r.n as usize && !r.trunc {
            out.rejected.push("node_bounds");
            continue;
        }
        let backend_start = l.session_start.as_deref().and_then(utc_seconds);
        if l.pid != Some(r.pid) || backend_start != Some(r.be.div_euclid(1_000_000)) {
            out.rejected.push("pid_or_backend_start_mismatch");
            continue;
        }
        let (Some(session_id), Some(line_num)) = (l.session_id.clone(), l.line_num) else {
            out.rejected.push("missing_line_identity");
            continue;
        };
        let key = Key { session_id, line_num };
        if let Some((prior, _)) = seen.get(&key) {
            if prior != msg {
                conflicted.insert(key);
            } else {
                out.duplicates = out.duplicates.saturating_add(1);
            }
            continue;
        }
        seen.insert(key.clone(), (msg.to_owned(), accepted.len()));
        accepted.push(Accepted { key, record: r });
    }
    out.accepted = accepted.into_iter().filter(|a| !conflicted.contains(&a.key)).collect();
    out.quarantined = conflicted.into_iter().collect();
    out
}

/// PostgreSQL `TransactionIdPrecedes` for 32-bit xids: modular for normal xids,
/// plain comparison when either is a permanent xid (< 3).
pub fn xid_precedes(a: u32, b: u32) -> bool {
    if a < 3 || b < 3 {
        return a < b;
    }
    (a.wrapping_sub(b) as i32) < 0
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HorizonProbe {
    pub sys: String,
    pub pm: i64,
    /// `clock_timestamp()` read after `pg_current_snapshot()`, µs.
    pub hi_us: i64,
    /// `pg_snapshot_xmin(pg_current_snapshot())`, reduced to 32 bits.
    pub xmin: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CatalogRow {
    pub relkind: String,
    pub xmin: u32,
    pub indrelid: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CatalogLookup {
    pub sys: String,
    pub pm: i64,
    pub db: u32,
    /// `statement_timestamp()` of the lookup, µs.
    pub lo_us: i64,
    pub objects: BTreeMap<u32, CatalogRow>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Source {
    pub system_identifier: String,
    /// Postmaster start times (µs) the collector observed, with when it first observed each.
    pub epochs: Vec<i64>,
}

impl Source {
    /// The epoch the collector itself observed as current at time `t`.
    fn epoch_at(&self, t: i64) -> Option<i64> {
        self.epochs.iter().copied().filter(|pm| *pm <= t).max()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum NodeDecision {
    Trusted { relation: u32, index: Option<u32>, executed: bool, relation_xmin: u32, index_xmin: Option<u32> },
    Abstain { reason: &'static str },
}

#[derive(Clone, Debug, Serialize)]
pub struct Binding {
    pub record_reason: Option<&'static str>,
    pub nodes: Vec<NodeDecision>,
    pub horizon_xmin: Option<u32>,
    pub lookup_at_us: Option<i64>,
}

impl Binding {
    pub fn trusted(&self) -> usize {
        self.nodes.iter().filter(|n| matches!(n, NodeDecision::Trusted { .. })).count()
    }
}

/// The xmin-horizon rule. Abstains on any missing or ambiguous witness.
pub fn bind(r: &Record, source: &Source, probes: &[HorizonProbe], lookups: &[CatalogLookup], window_us: i64) -> Binding {
    let abstain_all = |reason| Binding {
        record_reason: Some(reason),
        nodes: r.nodes.iter().map(|_| NodeDecision::Abstain { reason }).collect(),
        horizon_xmin: None,
        lookup_at_us: None,
    };
    if r.sys != source.system_identifier || source.epoch_at(r.end) != Some(r.pm) {
        return abstain_all("scope_system_or_epoch");
    }
    let Some(h) = probes.iter().filter(|h| h.sys == r.sys && h.pm == r.pm && h.hi_us <= r.end).max_by_key(|h| h.hi_us) else {
        return abstain_all("no_horizon_before_execution");
    };
    let Some(s) = lookups
        .iter()
        .filter(|s| s.sys == r.sys && s.pm == r.pm && s.db == r.db && s.lo_us >= r.end && s.lo_us.saturating_sub(r.end) <= window_us)
        .min_by_key(|s| s.lo_us)
    else {
        return abstain_all("no_lookup_after_execution_within_window");
    };
    let nodes = r
        .nodes
        .iter()
        .map(|n| {
            let Some(executed) = n.x else { return NodeDecision::Abstain { reason: "executed_flag_unknown" } };
            let Some(rel) = s.objects.get(&n.r) else { return NodeDecision::Abstain { reason: "object_absent_after_execution" } };
            let idx = if n.i != 0 {
                match s.objects.get(&n.i) {
                    Some(i) => Some(i),
                    None => return NodeDecision::Abstain { reason: "object_absent_after_execution" },
                }
            } else {
                None
            };
            if rel.relkind != n.rk || idx.is_some_and(|i| i.relkind != "i" || i.indrelid != Some(n.r)) {
                return NodeDecision::Abstain { reason: "relkind_or_index_pairing_differs" };
            }
            if !xid_precedes(rel.xmin, h.xmin) || idx.is_some_and(|i| !xid_precedes(i.xmin, h.xmin)) {
                return NodeDecision::Abstain { reason: "catalog_row_newer_than_horizon" };
            }
            NodeDecision::Trusted {
                relation: n.r,
                index: (n.i != 0).then_some(n.i),
                executed,
                relation_xmin: rel.xmin,
                index_xmin: idx.map(|i| i.xmin),
            }
        })
        .collect();
    Binding { record_reason: None, nodes, horizon_xmin: Some(h.xmin), lookup_at_us: Some(s.lo_us) }
}

/// `pg_stat_statements.toplevel` for this record, or `None` when it cannot be derived.
pub fn toplevel(r: &Record, track_utility: bool) -> Option<bool> {
    if r.pgv >= 170000 {
        Some(r.lvl == 0 && r.pl == 0)
    } else if track_utility {
        Some(r.lvl == 0)
    } else if r.lvl == 0 {
        Some(true)
    } else {
        None
    }
}

/// An auto_explain plan pairs with a record only on the same session, adjacent
/// line, equal query identifier and identical multiset of scan kinds. Anything
/// weaker leaves both unpaired: identity is never moved between them.
pub fn pairs_with_plan(record: &Accepted, plan_key: &Key, plan_qid: i64, plan_scan_kinds: &[&str]) -> bool {
    let mut a: Vec<&str> = record.record.nodes.iter().map(|n| n.k.as_str()).collect();
    let mut b = plan_scan_kinds.to_vec();
    a.sort_unstable();
    b.sort_unstable();
    !record.record.trunc
        && plan_key.session_id == record.key.session_id
        && plan_key.line_num.abs_diff(record.key.line_num) == 1
        && plan_qid == record.record.qid
        && a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(end: i64, nodes: Vec<Node>) -> Record {
        Record {
            v: 1,
            sys: "7".into(),
            pgv: 170011,
            pm: 1_000,
            db: 5,
            role: 10,
            suser: 10,
            pid: 42,
            be: 1_764_726_729_000_000,
            end,
            dur_us: 10,
            lvl: 0,
            pl: 0,
            top: true,
            qid: -9,
            cmd: "select".into(),
            dropped: 0,
            qdrop: None,
            gq: None,
            n: nodes.len() as u32,
            nodes,
            trunc: false,
        }
    }

    fn node(r: u32, i: u32) -> Node {
        Node { k: if i == 0 { "Seq".into() } else { "Index".into() }, r, rk: "r".into(), i, x: Some(true) }
    }

    fn line(r: &Record, session: &str, n: i64) -> LogLine {
        LogLine {
            pid: Some(r.pid),
            session_id: Some(session.into()),
            line_num: Some(n),
            session_start: Some("2025-12-03 01:52:09 UTC".into()),
            error_severity: Some("LOG".into()),
            message: Some(format!("{PREFIX}{}", serde_json::to_string(r).unwrap_or_default())),
            func_name: Some("qwp_emit".into()),
            file_name: Some("qw_provenance.c".into()),
            backend_type: Some("client backend".into()),
        }
    }

    fn world(rel_xmin: u32, idx_xmin: u32) -> (Source, Vec<HorizonProbe>, Vec<CatalogLookup>) {
        let objects = BTreeMap::from([
            (100, CatalogRow { relkind: "r".into(), xmin: rel_xmin, indrelid: None }),
            (101, CatalogRow { relkind: "i".into(), xmin: idx_xmin, indrelid: Some(100) }),
        ]);
        (
            Source { system_identifier: "7".into(), epochs: vec![1_000] },
            vec![HorizonProbe { sys: "7".into(), pm: 1_000, hi_us: 5_000, xmin: 900 }],
            vec![CatalogLookup { sys: "7".into(), pm: 1_000, db: 5, lo_us: 20_000, objects }],
        )
    }

    #[test]
    fn utc_parse_matches_known_epoch() {
        assert_eq!(utc_seconds("1970-01-01 00:00:00 UTC"), Some(0));
        assert_eq!(utc_seconds("2026-12-03 03:52:09 UTC"), Some(1_796_269_929));
        assert_eq!(utc_seconds("2026-13-03 03:52:09 UTC"), None);
    }

    #[test]
    fn forged_duplicated_and_conflicting_lines() {
        let r = record(10_000, vec![node(100, 0)]);
        let ok = line(&r, "s", 2);
        let mut forged = ok.clone();
        forged.func_name = Some("exec_stmt_raise".into());
        forged.file_name = Some("pl_exec.c".into());
        let mut wrong_pid = ok.clone();
        wrong_pid.pid = Some(43);
        let i = intake(&[ok.clone(), ok.clone(), forged, wrong_pid]);
        assert_eq!(i.accepted.len(), 1);
        assert_eq!(i.duplicates, 1);
        assert_eq!(i.rejected, vec!["source_location_not_module", "pid_or_backend_start_mismatch"]);
        let mut changed = r.clone();
        changed.nodes[0].r = 101;
        let i = intake(&[ok, line(&changed, "s", 2)]);
        assert!(i.accepted.is_empty() && i.quarantined.len() == 1);
    }

    #[test]
    fn oversized_and_unknown_fields_rejected() {
        let r = record(10_000, (0..65).map(|k| node(100 + k, 0)).collect());
        assert_eq!(intake(&[line(&r, "s", 1)]).rejected, vec!["node_bounds"]);
        let mut l = line(&record(10_000, vec![node(100, 0)]), "s", 1);
        l.message = l.message.map(|m| m.replacen("\"v\":1", "\"v\":1,\"extra\":true", 1));
        assert_eq!(intake(&[l]).rejected, vec!["invalid_payload"]);
    }

    #[test]
    fn version_two_requires_its_budget_fields_and_only_its_own() {
        let mut r = record(10_000, vec![node(100, 0)]);
        r.v = 2;
        assert_eq!(intake(&[line(&r, "s", 1)]).rejected, vec!["unsupported_version"]);
        r.qdrop = Some(3);
        r.gq = Some(25);
        let i = intake(&[line(&r, "s", 1)]);
        assert_eq!((i.accepted.len(), i.accepted[0].record.gq), (1, Some(25)));
        r.v = 1;
        assert_eq!(intake(&[line(&r, "s", 1)]).rejected, vec!["unsupported_version"]);
        r.v = 3;
        assert_eq!(intake(&[line(&r, "s", 1)]).rejected, vec!["unsupported_version"]);
    }

    #[test]
    fn horizon_rule_trusts_old_rows_and_abstains_on_new_ones() {
        let r = record(10_000, vec![node(100, 101), node(100, 0)]);
        let (src, h, s) = world(800, 850);
        let b = bind(&r, &src, &h, &s, WINDOW_US);
        assert_eq!(b.trusted(), 2);
        // Index recreated (or REINDEX) after the horizon: its row is newer.
        let (src, h, s) = world(800, 950);
        let b = bind(&r, &src, &h, &s, WINDOW_US);
        assert_eq!(b.nodes[0], NodeDecision::Abstain { reason: "catalog_row_newer_than_horizon" });
        assert_eq!(b.trusted(), 1);
        // Late lookup outside the window, wrong epoch, missing probe.
        let (src, h, s) = world(800, 850);
        assert_eq!(bind(&r, &src, &h, &s, 5_000).record_reason, Some("no_lookup_after_execution_within_window"));
        let other = Source { system_identifier: "7".into(), epochs: vec![1_000, 9_000] };
        assert_eq!(bind(&r, &other, &h, &s, WINDOW_US).record_reason, Some("scope_system_or_epoch"));
        assert_eq!(bind(&r, &src, &[], &s, WINDOW_US).record_reason, Some("no_horizon_before_execution"));
        // Unknown executed flag.
        let mut u = r.clone();
        u.nodes[1].x = None;
        assert_eq!(bind(&u, &src, &h, &s, WINDOW_US).nodes[1], NodeDecision::Abstain { reason: "executed_flag_unknown" });
    }

    #[test]
    fn xid_comparison_is_modular_and_frozen_safe() {
        assert!(xid_precedes(100, 200));
        assert!(!xid_precedes(200, 100));
        // Across wraparound: 4_294_967_000 precedes 100.
        assert!(xid_precedes(4_294_967_000, 100));
        assert!(!xid_precedes(100, 4_294_967_000));
        // Frozen/bootstrap ids precede every normal xid.
        assert!(xid_precedes(2, 3) && !xid_precedes(3, 2));
        // A row whose raw xmin is more than 2^31 behind the horizon compares as newer: abstain, never trust.
        assert!(!xid_precedes(900u32.wrapping_sub((1 << 31) + 10), 900));
    }

    #[test]
    fn toplevel_by_version_and_plan_pairing() {
        let mut r = record(1, vec![node(100, 0)]);
        assert_eq!(toplevel(&r, false), Some(true));
        r.pl = 1;
        assert_eq!(toplevel(&r, false), Some(false));
        r.pgv = 160004;
        r.lvl = 1;
        assert_eq!(toplevel(&r, false), None);
        assert_eq!(toplevel(&r, true), Some(false));
        let a = Accepted { key: Key { session_id: "s".into(), line_num: 4 }, record: record(1, vec![node(100, 0)]) };
        assert!(pairs_with_plan(&a, &Key { session_id: "s".into(), line_num: 5 }, -9, &["Seq"]));
        assert!(!pairs_with_plan(&a, &Key { session_id: "s".into(), line_num: 7 }, -9, &["Seq"]));
        assert!(!pairs_with_plan(&a, &Key { session_id: "s".into(), line_num: 5 }, -9, &["Index"]));
    }
}
