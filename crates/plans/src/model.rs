//! Strongly typed PostgreSQL execution plan model.
//!
//! Conventions (PostgreSQL `EXPLAIN (FORMAT JSON)` semantics):
//! * Estimated values (`Plan Rows`, costs) and observed values (`Actual *`,
//!   buffers, sort/hash details) are kept in separate structs. Observed values
//!   are `None` unless the plan was produced with `ANALYZE` (and, for buffers,
//!   `BUFFERS`). Nothing observed is ever derived from estimates.
//! * `Actual Rows` and `Actual Total Time` are **per loop** averages, exactly as
//!   PostgreSQL reports them; [`Actuals::total_time_ms`] multiplies by loops.
//! * Node times are **inclusive** of children.
//! * Unmodelled metadata is discarded at ingestion. Legacy stored models can
//!   still deserialize their historical extra fields.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Plan node operator.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "name", rename_all = "snake_case")]
pub enum NodeType {
    SeqScan,
    SampleScan,
    IndexScan,
    IndexOnlyScan,
    BitmapIndexScan,
    BitmapHeapScan,
    BitmapAnd,
    BitmapOr,
    TidScan,
    TidRangeScan,
    SubqueryScan,
    FunctionScan,
    TableFunctionScan,
    ValuesScan,
    CteScan,
    NamedTuplestoreScan,
    WorkTableScan,
    ForeignScan,
    CustomScan,
    Result,
    ProjectSet,
    ModifyTable,
    Append,
    MergeAppend,
    RecursiveUnion,
    NestedLoop,
    MergeJoin,
    HashJoin,
    Hash,
    Materialize,
    Memoize,
    Sort,
    IncrementalSort,
    Group,
    Aggregate,
    WindowAgg,
    Unique,
    SetOp,
    LockRows,
    Limit,
    Gather,
    GatherMerge,
    /// A node type this version does not know (forward compatibility).
    Unknown(String),
}

impl NodeType {
    pub fn parse(s: &str) -> NodeType {
        match s {
            "Seq Scan" => NodeType::SeqScan,
            "Sample Scan" => NodeType::SampleScan,
            "Index Scan" => NodeType::IndexScan,
            "Index Only Scan" => NodeType::IndexOnlyScan,
            "Bitmap Index Scan" => NodeType::BitmapIndexScan,
            "Bitmap Heap Scan" => NodeType::BitmapHeapScan,
            "BitmapAnd" => NodeType::BitmapAnd,
            "BitmapOr" => NodeType::BitmapOr,
            "Tid Scan" => NodeType::TidScan,
            "Tid Range Scan" => NodeType::TidRangeScan,
            "Subquery Scan" => NodeType::SubqueryScan,
            "Function Scan" => NodeType::FunctionScan,
            "Table Function Scan" => NodeType::TableFunctionScan,
            "Values Scan" => NodeType::ValuesScan,
            "CTE Scan" => NodeType::CteScan,
            "Named Tuplestore Scan" => NodeType::NamedTuplestoreScan,
            "WorkTable Scan" => NodeType::WorkTableScan,
            "Foreign Scan" => NodeType::ForeignScan,
            "Custom Scan" => NodeType::CustomScan,
            "Result" => NodeType::Result,
            "ProjectSet" => NodeType::ProjectSet,
            "ModifyTable" => NodeType::ModifyTable,
            "Append" => NodeType::Append,
            "Merge Append" => NodeType::MergeAppend,
            "Recursive Union" => NodeType::RecursiveUnion,
            "Nested Loop" => NodeType::NestedLoop,
            "Merge Join" => NodeType::MergeJoin,
            "Hash Join" => NodeType::HashJoin,
            "Hash" => NodeType::Hash,
            "Materialize" => NodeType::Materialize,
            // "Result Cache" was the PostgreSQL 14 beta name of Memoize.
            "Memoize" | "Result Cache" => NodeType::Memoize,
            "Sort" => NodeType::Sort,
            "Incremental Sort" => NodeType::IncrementalSort,
            "Group" => NodeType::Group,
            "Aggregate" => NodeType::Aggregate,
            "WindowAgg" => NodeType::WindowAgg,
            "Unique" => NodeType::Unique,
            "SetOp" => NodeType::SetOp,
            "LockRows" => NodeType::LockRows,
            "Limit" => NodeType::Limit,
            "Gather" => NodeType::Gather,
            "Gather Merge" => NodeType::GatherMerge,
            other => NodeType::Unknown(other.to_string()),
        }
    }

    pub fn label(&self) -> &str {
        match self {
            NodeType::SeqScan => "Seq Scan",
            NodeType::SampleScan => "Sample Scan",
            NodeType::IndexScan => "Index Scan",
            NodeType::IndexOnlyScan => "Index Only Scan",
            NodeType::BitmapIndexScan => "Bitmap Index Scan",
            NodeType::BitmapHeapScan => "Bitmap Heap Scan",
            NodeType::BitmapAnd => "BitmapAnd",
            NodeType::BitmapOr => "BitmapOr",
            NodeType::TidScan => "Tid Scan",
            NodeType::TidRangeScan => "Tid Range Scan",
            NodeType::SubqueryScan => "Subquery Scan",
            NodeType::FunctionScan => "Function Scan",
            NodeType::TableFunctionScan => "Table Function Scan",
            NodeType::ValuesScan => "Values Scan",
            NodeType::CteScan => "CTE Scan",
            NodeType::NamedTuplestoreScan => "Named Tuplestore Scan",
            NodeType::WorkTableScan => "WorkTable Scan",
            NodeType::ForeignScan => "Foreign Scan",
            NodeType::CustomScan => "Custom Scan",
            NodeType::Result => "Result",
            NodeType::ProjectSet => "ProjectSet",
            NodeType::ModifyTable => "ModifyTable",
            NodeType::Append => "Append",
            NodeType::MergeAppend => "Merge Append",
            NodeType::RecursiveUnion => "Recursive Union",
            NodeType::NestedLoop => "Nested Loop",
            NodeType::MergeJoin => "Merge Join",
            NodeType::HashJoin => "Hash Join",
            NodeType::Hash => "Hash",
            NodeType::Materialize => "Materialize",
            NodeType::Memoize => "Memoize",
            NodeType::Sort => "Sort",
            NodeType::IncrementalSort => "Incremental Sort",
            NodeType::Group => "Group",
            NodeType::Aggregate => "Aggregate",
            NodeType::WindowAgg => "WindowAgg",
            NodeType::Unique => "Unique",
            NodeType::SetOp => "SetOp",
            NodeType::LockRows => "LockRows",
            NodeType::Limit => "Limit",
            NodeType::Gather => "Gather",
            NodeType::GatherMerge => "Gather Merge",
            NodeType::Unknown(s) => s,
        }
    }

    /// Nodes that read a base relation (heap or index).
    pub fn is_relation_scan(&self) -> bool {
        matches!(
            self,
            NodeType::SeqScan
                | NodeType::SampleScan
                | NodeType::IndexScan
                | NodeType::IndexOnlyScan
                | NodeType::BitmapHeapScan
                | NodeType::TidScan
                | NodeType::TidRangeScan
                | NodeType::ForeignScan
        )
    }

    pub fn is_join(&self) -> bool {
        matches!(self, NodeType::NestedLoop | NodeType::MergeJoin | NodeType::HashJoin)
    }

    pub fn is_index_access(&self) -> bool {
        matches!(self, NodeType::IndexScan | NodeType::IndexOnlyScan | NodeType::BitmapIndexScan | NodeType::BitmapHeapScan)
    }
}

/// A relation as named in the plan. Names may be pseudonymised by
/// [`crate::sanitize`] (`rel_<hash>`), never left raw when privacy requires it.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RelationRef {
    pub schema: Option<String>,
    pub name: Option<String>,
    pub alias: Option<String>,
}

impl RelationRef {
    /// Identity used for fingerprints/comparison: schema-qualified name when
    /// known, otherwise the name alone. Aliases are not identity.
    pub fn identity(&self) -> Option<String> {
        match (&self.schema, &self.name) {
            (Some(s), Some(n)) => Some(format!("{}.{}", display_identifier(s), display_identifier(n))),
            (None, Some(n)) => Some(display_identifier(n)),
            _ => None,
        }
    }
}

fn display_identifier(name: &str) -> String {
    if name.contains(['.', '"']) { format!("\"{}\"", name.replace('"', "\"\"")) } else { name.to_owned() }
}

/// Planner estimates. Never observations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Estimates {
    pub startup_cost: Option<f64>,
    pub total_cost: Option<f64>,
    /// Estimated rows **per loop** (`Plan Rows`).
    pub rows: Option<f64>,
    pub width: Option<f64>,
}

/// Observed execution values (`EXPLAIN ANALYZE`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Actuals {
    /// Per-loop average, milliseconds (`Actual Startup Time`). `None` with `TIMING OFF`.
    pub startup_time_ms: Option<f64>,
    /// Per-loop average, milliseconds, inclusive of children.
    pub total_time_ms_per_loop: Option<f64>,
    /// Per-loop average rows (`Actual Rows`; fractional on PostgreSQL 18).
    pub rows_per_loop: Option<f64>,
    pub loops: f64,
}

impl Actuals {
    /// Inclusive time over all loops (`per-loop time × loops`).
    pub fn total_time_ms(&self) -> Option<f64> {
        self.total_time_ms_per_loop.map(|t| t * self.loops)
    }

    /// Rows over all loops.
    pub fn total_rows(&self) -> Option<f64> {
        self.rows_per_loop.map(|r| r * self.loops)
    }
}

/// Buffer usage (`BUFFERS`). Shared-buffer "read" means not found in shared
/// buffers: it may have been served by the OS page cache. It is not a disk read.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Buffers {
    pub shared_hit: Option<u64>,
    pub shared_read: Option<u64>,
    pub shared_dirtied: Option<u64>,
    pub shared_written: Option<u64>,
    pub local_hit: Option<u64>,
    pub local_read: Option<u64>,
    pub local_dirtied: Option<u64>,
    pub local_written: Option<u64>,
    pub temp_read: Option<u64>,
    pub temp_written: Option<u64>,
}

impl Buffers {
    pub fn shared_total(&self) -> Option<u64> {
        self.shared_hit?.checked_add(self.shared_read?)
    }
}

/// I/O timing (`track_io_timing = on`), milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IoTiming {
    pub read_ms: Option<f64>,
    pub write_ms: Option<f64>,
    pub temp_read_ms: Option<f64>,
    pub temp_write_ms: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SortInfo {
    /// e.g. `quicksort`, `top-N heapsort`, `external merge`, `external sort`.
    pub method: Option<String>,
    pub space_used_kb: Option<f64>,
    /// `Memory` or `Disk`.
    pub space_type: Option<String>,
    pub keys: Vec<String>,
    pub presorted_keys: Vec<String>,
}

impl SortInfo {
    pub fn spilled(&self) -> bool {
        self.space_type.as_deref() == Some("Disk") || self.method.as_deref().is_some_and(|m| m.starts_with("external"))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HashInfo {
    pub buckets: Option<u64>,
    pub original_buckets: Option<u64>,
    pub batches: Option<u64>,
    pub original_batches: Option<u64>,
    pub peak_memory_kb: Option<f64>,
}

impl HashInfo {
    /// More than one batch means the hash table did not fit in `work_mem ×
    /// hash_mem_multiplier` and spilled to temporary files.
    pub fn spilled(&self) -> bool {
        self.batches.is_some_and(|b| b > 1)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoizeInfo {
    pub cache_key: Option<String>,
    pub hits: Option<u64>,
    pub misses: Option<u64>,
    pub evictions: Option<u64>,
    pub overflows: Option<u64>,
    pub peak_memory_kb: Option<f64>,
}

/// Per-worker statistics of parallel nodes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkerStats {
    pub worker_number: Option<u32>,
    pub actual_total_time_ms: Option<f64>,
    pub actual_rows: Option<f64>,
    pub actual_loops: Option<f64>,
    pub sort_space_type: Option<String>,
    pub sort_space_used_kb: Option<f64>,
}

/// Expression strings attached to a node. After sanitization these contain no
/// literals (or are withheld); see [`crate::sanitize`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Predicates {
    pub filter: Option<String>,
    pub index_cond: Option<String>,
    pub recheck_cond: Option<String>,
    pub join_filter: Option<String>,
    pub hash_cond: Option<String>,
    pub merge_cond: Option<String>,
    pub one_time_filter: Option<String>,
}

impl Predicates {
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &String)> {
        [
            ("filter", &self.filter),
            ("index_cond", &self.index_cond),
            ("recheck_cond", &self.recheck_cond),
            ("join_filter", &self.join_filter),
            ("hash_cond", &self.hash_cond),
            ("merge_cond", &self.merge_cond),
            ("one_time_filter", &self.one_time_filter),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| (k, v)))
    }
}

/// One node of the plan tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanNode {
    /// Pre-order position in the tree (0 = root). Stable for a given plan.
    pub id: usize,
    pub node_type: NodeType,
    /// `Operation` of ModifyTable (Insert/Update/Delete/Merge).
    pub operation: Option<String>,
    /// `Outer`, `Inner`, `Subquery`, `InitPlan`, `SubPlan`, `Member`.
    pub parent_relationship: Option<String>,
    pub subplan_name: Option<String>,
    pub relation: Option<RelationRef>,
    pub index_name: Option<String>,
    pub scan_direction: Option<String>,
    pub join_type: Option<String>,
    pub inner_unique: Option<bool>,
    /// Aggregate/SetOp strategy (`Plain`, `Sorted`, `Hashed`, `Mixed`).
    pub strategy: Option<String>,
    pub partial_mode: Option<String>,
    pub parallel_aware: bool,
    pub async_capable: Option<bool>,
    pub cte_name: Option<String>,
    pub function_name: Option<String>,
    pub estimates: Estimates,
    /// `None` when the plan was not analyzed. `Some` with `loops = 0` when the
    /// node was never executed.
    pub actual: Option<Actuals>,
    pub predicates: Predicates,
    pub rows_removed_by_filter: Option<f64>,
    pub rows_removed_by_index_recheck: Option<f64>,
    pub rows_removed_by_join_filter: Option<f64>,
    pub heap_fetches: Option<f64>,
    pub exact_heap_blocks: Option<u64>,
    pub lossy_heap_blocks: Option<u64>,
    pub buffers: Option<Buffers>,
    pub wal_records: Option<u64>,
    pub wal_bytes: Option<u64>,
    pub wal_full_page_images: Option<u64>,
    pub io_timing: Option<IoTiming>,
    pub sort: Option<SortInfo>,
    pub hash: Option<HashInfo>,
    pub memoize: Option<MemoizeInfo>,
    pub workers_planned: Option<u32>,
    pub workers_launched: Option<u32>,
    pub workers: Vec<WorkerStats>,
    /// Partitions removed by run-time pruning (`Subplans Removed`).
    pub subplans_removed: Option<u64>,
    pub group_keys: Vec<String>,
    pub output: Vec<String>,
    pub children: Vec<PlanNode>,
    /// Historical extra fields. New ingestion discards unmodelled metadata.
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl PlanNode {
    /// Pre-order iteration over this node and its descendants.
    pub fn walk(&self) -> Vec<&PlanNode> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(n) = stack.pop() {
            out.push(n);
            for c in n.children.iter().rev() {
                stack.push(c);
            }
        }
        out
    }

    pub fn is_init_or_sub_plan(&self) -> bool {
        matches!(self.parent_relationship.as_deref(), Some("InitPlan" | "SubPlan"))
    }

    /// Short human description, e.g. `Index Scan using orders_pkey on orders`.
    pub fn describe(&self) -> String {
        let mut s = self.node_type.label().to_string();
        if let Some(op) = &self.operation {
            s = format!("{s} ({op})");
        }
        if let Some(j) = &self.join_type
            && self.node_type.is_join()
        {
            s = format!("{s} [{j}]");
        }
        if let Some(i) = &self.index_name {
            s.push_str(" using ");
            s.push_str(i);
        }
        if let Some(r) = self.relation.as_ref().and_then(RelationRef::identity) {
            s.push_str(" on ");
            s.push_str(&r);
        }
        if let Some(c) = &self.cte_name {
            s.push_str(" on CTE ");
            s.push_str(c);
        }
        s
    }
}

/// Which `EXPLAIN` options the plan was produced with (inferred from content).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanOptions {
    pub analyzed: bool,
    pub buffers: bool,
    pub timing: bool,
    pub verbose: bool,
}

/// A parsed execution plan.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub root: PlanNode,
    /// `Query Identifier` (VERBOSE with `compute_query_id`), the same value as
    /// `pg_stat_statements.queryid`: links a plan to statement statistics.
    pub query_id: Option<i64>,
    pub options: PlanOptions,
    pub planning_time_ms: Option<f64>,
    pub execution_time_ms: Option<f64>,
    pub planning_buffers: Option<Buffers>,
    /// Explicitly reported, recognized boolean planner settings only.
    #[serde(default)]
    pub planner_settings: BTreeMap<String, bool>,
    pub jit: Option<serde_json::Value>,
    pub triggers: Vec<serde_json::Value>,
    /// Unmodelled top-level keys (after sanitization). `Query Text` and
    /// `Query Parameters` (auto_explain) are never retained.
    pub extra: BTreeMap<String, serde_json::Value>,
    pub node_count: usize,
}

impl Plan {
    pub fn nodes(&self) -> Vec<&PlanNode> {
        self.root.walk()
    }
}
