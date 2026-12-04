//! `EXPLAIN (FORMAT JSON)` → [`Plan`], with privacy applied while parsing.
//!
//! Accepted input shapes:
//! * psql / driver output: `[ { "Plan": {…}, "Planning Time": …, … } ]`;
//! * auto_explain JSON (`auto_explain.log_format = json`): `{ "Query Text": …, "Plan": {…} }`.
//!
//! Sensitive content is removed **during** parsing, so it never exists in the
//! model: `Query Text` and `Query Parameters` are always discarded; expression
//! strings follow [`ExpressionPolicy`]; object names follow [`NamePolicy`];
//! unknown metadata is discarded. Only recognized enum labels are retained.
//!
//! Resource bounds: input size, tree depth and node count are limited
//! ([`Limits`]); exceeding them is an error, not a truncated plan.

use crate::model::*;
use querywake_normalization::redaction;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PlanError {
    #[error("input is not valid JSON")]
    Json,
    #[error("no plan found (expected an EXPLAIN (FORMAT JSON) document)")]
    NoPlan,
    #[error("plan exceeds limit: {0}")]
    Limit(&'static str),
    #[error("invalid plan: {0}")]
    Invalid(&'static str),
}

/// What happens to expression strings (filters, conditions, keys, outputs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ExpressionPolicy {
    /// Expressions are discarded; only their presence is recorded. Default.
    #[default]
    Drop,
    /// Literals are replaced with `?` by the conservative SQL tokenizer; an
    /// expression the tokenizer is not certain about is withheld.
    Sanitized,
}

/// What happens to relation, index, CTE, alias and schema names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NamePolicy {
    /// Names kept (local analysis of a plan the operator supplied). Default.
    #[default]
    Keep,
    /// Names replaced by `obj_<hex>` = HMAC-like keyed SHA-256 prefix. Stable
    /// for one key, not linkable across keys (tenants).
    Pseudonymize { key: Vec<u8> },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanPrivacy {
    pub expressions: ExpressionPolicy,
    pub names: NamePolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_input_bytes: 16 * 1024 * 1024, max_depth: 256, max_nodes: 50_000 }
    }
}

/// Marker stored instead of an expression that was dropped or withheld.
pub const EXPR_DROPPED: &str = "<expression removed>";
pub const EXPR_WITHHELD: &str = "<expression withheld: sanitization uncertain>";

pub fn parse_plan(text: &str, privacy: &PlanPrivacy) -> Result<Plan, PlanError> {
    parse_plan_with_limits(text, privacy, Limits::default())
}

pub fn parse_plan_with_limits(text: &str, privacy: &PlanPrivacy, limits: Limits) -> Result<Plan, PlanError> {
    let mut top = crate::document::decode(text, limits)?;
    let Some(Value::Object(root)) = top.remove("Plan") else { return Err(PlanError::NoPlan) };
    // Never retained, whatever the policy.
    top.remove("Query Text");
    top.remove("Query Parameters");
    let mut ctx = Ctx { privacy, limits, count: 0, options: PlanOptions { timing: true, ..PlanOptions::default() } };
    let root = ctx.node(root, 0)?;
    let planning_time_ms = take_f64(&mut top, "Planning Time");
    let execution_time_ms = take_f64(&mut top, "Execution Time");
    let planning_buffers = match top.remove("Planning") {
        Some(Value::Object(mut m)) => buffers(&mut m),
        _ => None,
    };
    let jit = None;
    top.remove("JIT");
    let query_id = match top.remove("Query Identifier") {
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    };
    top.remove("Triggers");
    let triggers = Vec::new();
    ctx.options.analyzed |= execution_time_ms.is_some();
    ctx.options.timing = root.walk().iter().any(|n| n.actual.as_ref().is_some_and(|a| a.total_time_ms_per_loop.is_some()));
    let extra = BTreeMap::new();
    let node_count = ctx.count;
    Ok(Plan {
        root,
        query_id,
        options: ctx.options,
        planning_time_ms,
        execution_time_ms,
        planning_buffers,
        planner_settings: match top.remove("Settings") {
            Some(Value::Object(values)) => values
                .into_iter()
                .filter_map(|(k, v)| {
                    if !matches!(
                        k.as_str(),
                        "enable_hashjoin"
                            | "enable_mergejoin"
                            | "enable_nestloop"
                            | "enable_seqscan"
                            | "enable_indexscan"
                            | "enable_indexonlyscan"
                            | "enable_bitmapscan"
                            | "enable_partition_pruning"
                            | "enable_incremental_sort"
                            | "enable_material"
                            | "enable_memoize"
                            | "enable_hashagg"
                    ) {
                        return None;
                    }
                    let value = match v.as_str() {
                        Some("on") => true,
                        Some("off") => false,
                        _ => v.as_bool()?,
                    };
                    Some((k, value))
                })
                .collect(),
            _ => BTreeMap::new(),
        },
        jit,
        triggers,
        extra,
        node_count,
    })
}

struct Ctx<'a> {
    privacy: &'a PlanPrivacy,
    limits: Limits,
    count: usize,
    options: PlanOptions,
}

const EXPR_KEYS: [&str; 7] = ["Filter", "Index Cond", "Recheck Cond", "Join Filter", "Hash Cond", "Merge Cond", "One-Time Filter"];

impl Ctx<'_> {
    fn node(&mut self, mut m: Map<String, Value>, depth: usize) -> Result<PlanNode, PlanError> {
        if depth > self.limits.max_depth {
            return Err(PlanError::Limit("tree depth"));
        }
        if self.count >= self.limits.max_nodes {
            return Err(PlanError::Limit("node count"));
        }
        let id = self.count;
        self.count = self.count.saturating_add(1);
        let node_type = match m.remove("Node Type") {
            Some(Value::String(s)) => match NodeType::parse(&s) {
                NodeType::Unknown(_) => NodeType::Unknown("Unknown".into()),
                known => known,
            },
            _ => return Err(PlanError::Invalid("node without Node Type")),
        };
        let children_v = match m.remove("Plans") {
            Some(Value::Array(a)) => a,
            None => Vec::new(),
            _ => return Err(PlanError::Invalid("Plans must be an array")),
        };
        let relation = {
            let schema = self.name(take_str(&mut m, "Schema"));
            let name = self.name(take_str(&mut m, "Relation Name"));
            let alias = self.name(take_str(&mut m, "Alias"));
            (schema.is_some() || name.is_some()).then_some(RelationRef { schema, name, alias })
        };
        let estimates = Estimates {
            startup_cost: take_f64(&mut m, "Startup Cost"),
            total_cost: take_f64(&mut m, "Total Cost"),
            rows: take_f64(&mut m, "Plan Rows"),
            width: take_f64(&mut m, "Plan Width"),
        };
        let actual_loops = take_f64(&mut m, "Actual Loops");
        let actual_rows = take_f64(&mut m, "Actual Rows");
        let startup = take_f64(&mut m, "Actual Startup Time");
        let total = take_f64(&mut m, "Actual Total Time");
        let actual = actual_loops.map(|loops| {
            self.options.analyzed = true;
            Actuals { startup_time_ms: startup, total_time_ms_per_loop: total, rows_per_loop: actual_rows, loops }
        });
        let mut predicates = Predicates::default();
        for key in EXPR_KEYS {
            let v = take_str(&mut m, key).map(|s| self.expr(&s));
            match key {
                "Filter" => predicates.filter = v,
                "Index Cond" => predicates.index_cond = v,
                "Recheck Cond" => predicates.recheck_cond = v,
                "Join Filter" => predicates.join_filter = v,
                "Hash Cond" => predicates.hash_cond = v,
                "Merge Cond" => predicates.merge_cond = v,
                _ => predicates.one_time_filter = v,
            }
        }
        let b = buffers(&mut m);
        if b.is_some() {
            self.options.buffers = true;
        }
        let io_timing = {
            let t = IoTiming {
                read_ms: take_f64(&mut m, "I/O Read Time").or_else(|| take_f64(&mut m, "Shared I/O Read Time")),
                write_ms: take_f64(&mut m, "I/O Write Time").or_else(|| take_f64(&mut m, "Shared I/O Write Time")),
                temp_read_ms: take_f64(&mut m, "Temp I/O Read Time"),
                temp_write_ms: take_f64(&mut m, "Temp I/O Write Time"),
            };
            (t != IoTiming::default()).then_some(t)
        };
        let sort = {
            let s = SortInfo {
                method: take_label(&mut m, "Sort Method"),
                space_used_kb: take_f64(&mut m, "Sort Space Used"),
                space_type: take_label(&mut m, "Sort Space Type"),
                keys: self.expr_list(m.remove("Sort Key")),
                presorted_keys: self.expr_list(m.remove("Presorted Key")),
            };
            (s != SortInfo::default()).then_some(s)
        };
        let hash = if matches!(node_type, NodeType::Hash | NodeType::Aggregate) {
            let h = HashInfo {
                buckets: take_u64(&mut m, "Hash Buckets"),
                original_buckets: take_u64(&mut m, "Original Hash Buckets"),
                batches: take_u64(&mut m, "Hash Batches"),
                original_batches: take_u64(&mut m, "Original Hash Batches"),
                peak_memory_kb: take_f64(&mut m, "Peak Memory Usage"),
            };
            (h != HashInfo::default()).then_some(h)
        } else {
            None
        };
        let memoize = if node_type == NodeType::Memoize {
            Some(MemoizeInfo {
                cache_key: take_str(&mut m, "Cache Key").map(|s| self.expr(&s)),
                hits: take_u64(&mut m, "Cache Hits"),
                misses: take_u64(&mut m, "Cache Misses"),
                evictions: take_u64(&mut m, "Cache Evictions"),
                overflows: take_u64(&mut m, "Cache Overflows"),
                peak_memory_kb: take_f64(&mut m, "Peak Memory Usage"),
            })
        } else {
            None
        };
        let workers = match m.remove("Workers") {
            Some(Value::Array(a)) if a.len() > 128 => return Err(PlanError::Limit("worker count")),
            Some(Value::Array(a)) => a
                .into_iter()
                .filter_map(|w| match w {
                    Value::Object(mut w) => Some(WorkerStats {
                        worker_number: take_u64(&mut w, "Worker Number").and_then(|x| u32::try_from(x).ok()),
                        actual_total_time_ms: take_f64(&mut w, "Actual Total Time"),
                        actual_rows: take_f64(&mut w, "Actual Rows"),
                        actual_loops: take_f64(&mut w, "Actual Loops"),
                        sort_space_type: take_label(&mut w, "Sort Space Type"),
                        sort_space_used_kb: take_f64(&mut w, "Sort Space Used"),
                    }),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let mut node = PlanNode {
            id,
            node_type,
            operation: take_label(&mut m, "Operation"),
            parent_relationship: take_label(&mut m, "Parent Relationship"),
            subplan_name: self.name(take_str(&mut m, "Subplan Name")),
            relation,
            index_name: self.name(take_str(&mut m, "Index Name")),
            scan_direction: take_label(&mut m, "Scan Direction"),
            join_type: take_label(&mut m, "Join Type"),
            inner_unique: take_bool(&mut m, "Inner Unique"),
            strategy: take_label(&mut m, "Strategy"),
            partial_mode: take_label(&mut m, "Partial Mode"),
            parallel_aware: take_bool(&mut m, "Parallel Aware").unwrap_or(false),
            async_capable: take_bool(&mut m, "Async Capable"),
            cte_name: self.name(take_str(&mut m, "CTE Name")),
            function_name: self.name(take_str(&mut m, "Function Name")),
            estimates,
            actual,
            predicates,
            rows_removed_by_filter: take_f64(&mut m, "Rows Removed by Filter"),
            rows_removed_by_index_recheck: take_f64(&mut m, "Rows Removed by Index Recheck"),
            rows_removed_by_join_filter: take_f64(&mut m, "Rows Removed by Join Filter"),
            heap_fetches: take_f64(&mut m, "Heap Fetches"),
            exact_heap_blocks: take_u64(&mut m, "Exact Heap Blocks"),
            lossy_heap_blocks: take_u64(&mut m, "Lossy Heap Blocks"),
            buffers: b,
            wal_records: take_u64(&mut m, "WAL Records"),
            wal_bytes: take_u64(&mut m, "WAL Bytes"),
            wal_full_page_images: take_u64(&mut m, "WAL FPI"),
            io_timing,
            sort,
            hash,
            memoize,
            workers_planned: take_u64(&mut m, "Workers Planned").and_then(|x| u32::try_from(x).ok()),
            workers_launched: take_u64(&mut m, "Workers Launched").and_then(|x| u32::try_from(x).ok()),
            workers,
            subplans_removed: take_u64(&mut m, "Subplans Removed"),
            group_keys: self.expr_list(m.remove("Group Key")),
            output: {
                let o = self.expr_list(m.remove("Output"));
                if !o.is_empty() {
                    self.options.verbose = true;
                }
                o
            },
            children: Vec::new(),
            extra: BTreeMap::new(),
        };

        for c in children_v {
            match c {
                Value::Object(cm) => {
                    let child = self.node(cm, depth.saturating_add(1))?;
                    node.children.push(child);
                }
                _ => return Err(PlanError::Invalid("child plan is not an object")),
            }
        }
        Ok(node)
    }

    fn expr(&self, s: &str) -> String {
        match self.privacy.expressions {
            ExpressionPolicy::Drop => EXPR_DROPPED.to_string(),
            ExpressionPolicy::Sanitized => match redaction::sanitize(s) {
                Ok(t) => self.pseudonymize_identifiers(t),
                Err(_) => EXPR_WITHHELD.to_string(),
            },
        }
    }

    /// With pseudonymized names, identifiers inside sanitized expressions would
    /// still leak names; such expressions are withheld instead.
    fn pseudonymize_identifiers(&self, t: String) -> String {
        match self.privacy.names {
            NamePolicy::Keep => t,
            NamePolicy::Pseudonymize { .. } => EXPR_WITHHELD.to_string(),
        }
    }

    fn expr_list(&self, v: Option<Value>) -> Vec<String> {
        match v {
            Some(Value::Array(a)) => a.into_iter().filter_map(|x| x.as_str().map(|s| self.expr(s))).collect(),
            Some(Value::String(s)) => vec![self.expr(&s)],
            _ => Vec::new(),
        }
    }

    fn name(&self, s: Option<String>) -> Option<String> {
        let s = s?;
        Some(match &self.privacy.names {
            NamePolicy::Keep => s,
            NamePolicy::Pseudonymize { key } => pseudonym(key, &s),
        })
    }
}

/// Keyed pseudonym: `obj_` + first 12 bytes of SHA-256(len(key) ‖ key ‖ name), hex.
pub fn pseudonym(key: &[u8], name: &str) -> String {
    let mut h = Sha256::new();
    h.update((key.len() as u64).to_be_bytes());
    h.update(key);
    h.update(name.as_bytes());
    let d = h.finalize();
    let mut s = String::from("obj_");
    for b in d.iter().take(12) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn buffers(m: &mut Map<String, Value>) -> Option<Buffers> {
    let keys = [
        "Shared Hit Blocks",
        "Shared Read Blocks",
        "Shared Dirtied Blocks",
        "Shared Written Blocks",
        "Local Hit Blocks",
        "Local Read Blocks",
        "Local Dirtied Blocks",
        "Local Written Blocks",
        "Temp Read Blocks",
        "Temp Written Blocks",
    ];
    if !keys.iter().any(|k| m.contains_key(*k)) {
        return None;
    }
    let mut g = |k: &str| take_u64(m, k);
    Some(Buffers {
        shared_hit: g(keys[0]),
        shared_read: g(keys[1]),
        shared_dirtied: g(keys[2]),
        shared_written: g(keys[3]),
        local_hit: g(keys[4]),
        local_read: g(keys[5]),
        local_dirtied: g(keys[6]),
        local_written: g(keys[7]),
        temp_read: g(keys[8]),
        temp_written: g(keys[9]),
    })
}

fn take_f64(m: &mut Map<String, Value>, k: &str) -> Option<f64> {
    match m.remove(k) {
        Some(Value::Number(n)) => n.as_f64().filter(|x| (0.0..=1e30).contains(x)),
        Some(other) => {
            // Keep the unexpected value rather than lose it.
            m.insert(k.to_string(), other);
            None
        }
        None => None,
    }
}

fn take_u64(m: &mut Map<String, Value>, k: &str) -> Option<u64> {
    match m.remove(k) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(other) => {
            m.insert(k.to_string(), other);
            None
        }
        None => None,
    }
}

fn take_str(m: &mut Map<String, Value>, k: &str) -> Option<String> {
    match m.remove(k) {
        Some(Value::String(s)) => Some(s),
        Some(other) => {
            m.insert(k.to_string(), other);
            None
        }
        None => None,
    }
}

fn take_bool(m: &mut Map<String, Value>, k: &str) -> Option<bool> {
    match m.remove(k) {
        Some(Value::Bool(b)) => Some(b),
        Some(other) => {
            m.insert(k.to_string(), other);
            None
        }
        None => None,
    }
}

fn take_label(m: &mut Map<String, Value>, k: &str) -> Option<String> {
    let value = take_str(m, k)?;
    allowed_label(k, &value).then_some(value)
}

fn allowed_label(key: &str, value: &str) -> bool {
    match key {
        "Node Type" => !matches!(NodeType::parse(value), NodeType::Unknown(_)),
        "Sort Method" => matches!(value, "quicksort" | "top-N heapsort" | "external merge" | "external sort" | "still in progress"),
        "Sort Space Type" => matches!(value, "Memory" | "Disk"),
        "Parent Relationship" => matches!(value, "Outer" | "Inner" | "Member" | "InitPlan" | "SubPlan" | "Subquery"),
        "Scan Direction" => matches!(value, "Forward" | "Backward" | "NoMovement"),
        "Join Type" => matches!(value, "Inner" | "Left" | "Full" | "Right" | "Semi" | "Anti" | "Right Anti" | "Right Semi"),
        "Operation" => matches!(value, "Insert" | "Update" | "Delete" | "Merge"),
        "Strategy" => matches!(value, "Plain" | "Sorted" | "Hashed" | "Mixed"),
        "Partial Mode" => matches!(value, "Simple" | "Partial" | "Finalize"),
        _ => false,
    }
}

/// Constructs the only PostgreSQL JSON shape accepted from passive collectors.
/// Expressions, SQL, parameter values, settings, extension metadata and unknown
/// keys never leave the reader. Reapplying the same policy yields the same value.
pub fn structural_document(text: &str, limits: Limits, keep_names: bool) -> Result<Value, PlanError> {
    let mut top = crate::document::decode(text, limits)?;
    let Some(Value::Object(root)) = top.remove("Plan") else { return Err(PlanError::NoPlan) };
    let root = transport_node(root, 0, &mut limits.max_nodes.min(Limits::default().max_nodes), limits.max_depth, keep_names)?;
    let mut out = Map::from_iter([("Plan".into(), Value::Object(root))]);
    for key in ["Execution Time", "Planning Time"] {
        if let Some(v) = top.remove(key).filter(valid_measurement) {
            out.insert(key.into(), v);
        }
    }
    if let Some(id) = top.remove("Query Identifier").and_then(|v| v.as_i64()) {
        out.insert("Query Identifier".into(), Value::from(id));
    }
    Ok(Value::Object(out))
}

fn valid_measurement(v: &Value) -> bool {
    v.as_f64().is_some_and(|n| (0.0..=1e30).contains(&n))
}

fn transport_node(
    mut node: Map<String, Value>,
    depth: usize,
    remaining: &mut usize,
    max_depth: usize,
    keep_names: bool,
) -> Result<Map<String, Value>, PlanError> {
    if depth > max_depth {
        return Err(PlanError::Limit("tree depth"));
    }
    *remaining = remaining.checked_sub(1).ok_or(PlanError::Limit("node count"))?;
    let Some(Value::String(kind)) = node.remove("Node Type") else {
        return Err(PlanError::Invalid("node without Node Type"));
    };
    let mut out =
        Map::from_iter([("Node Type".into(), Value::String(if allowed_label("Node Type", &kind) { kind } else { "Unknown".into() }))]);
    for (k, v) in node {
        match k.as_str() {
            "Plans" => {
                let Value::Array(children) = v else {
                    return Err(PlanError::Invalid("Plans must be an array"));
                };
                let mut safe = Vec::new();
                for child in children {
                    let Value::Object(child) = child else {
                        return Err(PlanError::Invalid("child plan is not an object"));
                    };
                    safe.push(Value::Object(transport_node(child, depth.saturating_add(1), remaining, max_depth, keep_names)?));
                }
                out.insert(k, Value::Array(safe));
            }
            "Workers" => {
                let Value::Array(workers) = v else {
                    return Err(PlanError::Invalid("Workers must be an array"));
                };
                if workers.len() > 128 {
                    return Err(PlanError::Limit("worker count"));
                }
                let mut safe = Vec::new();
                for worker in workers {
                    let Value::Object(mut worker) = worker else {
                        return Err(PlanError::Invalid("worker is not an object"));
                    };
                    worker.retain(|k, v| match k.as_str() {
                        "Worker Number" | "Actual Loops" => v.as_u64().is_some(),
                        "Actual Rows" | "Actual Total Time" | "Sort Space Used" => valid_measurement(v),
                        "Sort Space Type" => v.as_str().is_some_and(|s| allowed_label(k, s)),
                        _ => false,
                    });
                    safe.push(Value::Object(worker));
                }
                out.insert(k, Value::Array(safe));
            }
            "Relation Name" | "Schema" | "Alias" | "Index Name" | "CTE Name" | "Function Name"
                if keep_names && v.as_str().is_some_and(|s| s.len() <= 128 && !s.chars().any(char::is_control)) =>
            {
                out.insert(k, v);
            }
            "Startup Cost"
            | "Total Cost"
            | "Plan Rows"
            | "Plan Width"
            | "Actual Startup Time"
            | "Actual Total Time"
            | "Actual Rows"
            | "Rows Removed by Filter"
            | "Rows Removed by Join Filter"
            | "Rows Removed by Index Recheck"
            | "I/O Read Time"
            | "I/O Write Time"
            | "Shared I/O Read Time"
            | "Shared I/O Write Time"
            | "Temp I/O Read Time"
            | "Temp I/O Write Time"
                if valid_measurement(&v) =>
            {
                out.insert(k, v);
            }
            "Actual Loops"
            | "Heap Fetches"
            | "Exact Heap Blocks"
            | "Lossy Heap Blocks"
            | "Shared Hit Blocks"
            | "Shared Read Blocks"
            | "Shared Dirtied Blocks"
            | "Shared Written Blocks"
            | "Local Hit Blocks"
            | "Local Read Blocks"
            | "Local Dirtied Blocks"
            | "Local Written Blocks"
            | "Temp Read Blocks"
            | "Temp Written Blocks"
            | "WAL Bytes"
            | "WAL Records"
            | "WAL FPI"
            | "Hash Batches"
            | "Original Hash Batches"
            | "Hash Buckets"
            | "Original Hash Buckets"
            | "Peak Memory Usage"
            | "Sort Space Used"
            | "Subplans Removed"
            | "Workers Planned"
            | "Workers Launched"
            | "Cache Hits"
            | "Cache Misses"
            | "Cache Evictions"
            | "Cache Overflows"
                if v.as_u64().is_some() =>
            {
                out.insert(k, v);
            }
            "Parallel Aware" | "Async Capable" | "Inner Unique" if v.is_boolean() => {
                out.insert(k, v);
            }
            _ if v.as_str().is_some_and(|s| allowed_label(&k, s)) => {
                out.insert(k, v);
            }
            _ => {}
        }
    }
    Ok(out)
}
