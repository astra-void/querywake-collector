//! Infrastructure telemetry (Observability Foundation 1): host, device,
//! filesystem, network interface and container observations.
//!
//! A separate media type on the authenticated telemetry endpoint, like native
//! events and plan captures: host resources are not PostgreSQL sources, so
//! they do not share the statistics `Batch` envelope
//! (docs/observability/architecture.md).
//!
//! * The collector turns kernel counters into interval values (rates, ratios,
//!   event counts) and only sends a value it observed. A missing value is a
//!   missing sample plus a [`Coverage`] entry, never zero.
//! * Metric identities are the registry below. A name keeps its unit, kind
//!   and meaning for the whole major version; its `code` is the storage id and
//!   never changes. Minor versions only add metrics, resource kinds, relation
//!   kinds and coverage reasons; a reader ignores names it does not know.
use crate::batch::CollectorIdentity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

pub const MEDIA_TYPE: &str = "application/vnd.querywake.infra.v1+json";
/// Uncompressed size of one report.
pub const MAX_BODY_BYTES: usize = 512 * 1024;
pub const MAX_RESOURCES: usize = 512;
pub const MAX_SAMPLES: usize = 12_000;
pub const MAX_RELATIONS: usize = 512;
pub const MAX_ATTRS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfraVersion {
    pub major: u16,
    pub minor: u16,
}

pub const VERSION: InfraVersion = InfraVersion { major: 1, minor: 0 };

/// One collection of one host.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InfraReport {
    pub version: InfraVersion,
    /// `"{collector.instance_id}:{sequence}"`: the idempotency key.
    pub report_id: String,
    pub collector: CollectorIdentity,
    /// Strictly increasing per collector process, from 1.
    pub sequence: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    /// Length of the interval that rates, ratios and event counts cover.
    /// `None` on the first report of a process: gauges only.
    pub interval_s: Option<f64>,
    pub host: HostIdentity,
    pub coverage: Vec<Coverage>,
    pub resources: Vec<Resource>,
    pub samples: Vec<Sample>,
    #[serde(default)]
    pub relations: Vec<Relation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentity {
    /// SHA-256 (hex) of the host's machine id; the raw id never leaves the host.
    pub host_key: String,
    /// Kernel boot id: counters are only differenced within one boot.
    pub boot_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub boot_time: OffsetDateTime,
    pub kernel: String,
    pub os: String,
    pub arch: String,
    /// Only with the operator's `include_hostname` opt-in.
    pub hostname: Option<String>,
    /// The collector reads a container's view of `/proc`: host-wide values
    /// may describe the container's namespaces instead (reported as coverage).
    pub namespaced: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Host,
    Cpu,
    BlockDevice,
    Filesystem,
    NetworkInterface,
    Container,
    Postgres,
}

impl ResourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ResourceKind::Host => "host",
            ResourceKind::Cpu => "cpu",
            ResourceKind::BlockDevice => "block_device",
            ResourceKind::Filesystem => "filesystem",
            ResourceKind::NetworkInterface => "network_interface",
            ResourceKind::Container => "container",
            ResourceKind::Postgres => "postgres",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    /// Index used by samples and relations of this report only.
    pub id: u16,
    pub kind: ResourceKind,
    /// Stable within the host: `host`, `cpu3`, `nvme0n1`, a mount point, an
    /// interface name, `docker:<64 hex>`, `pg:<system identifier>`.
    pub key: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// Resource index.
    pub r: u16,
    /// Metric name from [`METRICS`].
    pub m: String,
    pub v: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    /// Host → cpu, device, filesystem, interface, container.
    Contains,
    /// Block device → filesystem mounted from it.
    Backs,
    /// Host or container → PostgreSQL server process.
    Runs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// Established from a kernel fact on this host (process start time,
    /// cgroup membership, mount table).
    Verified,
    /// Plausible but not established (for example a loopback connection).
    Inferred,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relation {
    pub from: u16,
    pub to: u16,
    pub kind: RelationKind,
    pub basis: Basis,
    /// How the relation was established, e.g. `postmaster_start_time`.
    pub method: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Domain {
    Cpu,
    Memory,
    Pressure,
    Disk,
    Filesystem,
    Network,
    Tcp,
    System,
    Containers,
    PostgresLink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Observed,
    Partial,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub domain: Domain,
    pub status: CoverageStatus,
    /// Short machine-readable reason (`permission_denied`, `not_supported`,
    /// `namespaced`, `disabled`, `counter_reset`, `first_sample`, `limit`).
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    /// Instantaneous value at `observed_at`.
    Gauge,
    /// Counter delta divided by the interval (per second).
    Rate,
    /// Fraction of the interval, 0..=1.
    Ratio,
    /// Events counted over the interval.
    Delta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Ratio,
    Bytes,
    BytesPerSecond,
    PerSecond,
    PagesPerSecond,
    Milliseconds,
    Seconds,
    Cores,
    Count,
}

/// How values of a series combine into a coarser bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregation {
    Mean,
    Max,
    Sum,
    Last,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Descriptor {
    pub name: &'static str,
    /// Storage id, never reused.
    pub code: i16,
    pub resource: ResourceKind,
    pub kind: MetricKind,
    pub unit: Unit,
    pub aggregation: Aggregation,
    pub help: &'static str,
}

const fn d(
    name: &'static str,
    code: i16,
    resource: ResourceKind,
    kind: MetricKind,
    unit: Unit,
    aggregation: Aggregation,
    help: &'static str,
) -> Descriptor {
    Descriptor { name, code, resource, kind, unit, aggregation, help }
}

use Aggregation::{Last, Max, Mean, Sum};
use MetricKind::{Delta, Gauge, Rate, Ratio};
use ResourceKind as K;

/// The metric registry (protocol 1.0). Sources are named in
/// docs/observability/metrics.md.
pub const METRICS: &[Descriptor] = &[
    // Host CPU, /proc/stat. Ratios of all CPU time including steal.
    d("host.cpu.utilization", 1, K::Host, Ratio, Unit::Ratio, Mean, "CPU time not idle and not waiting for I/O"),
    d("host.cpu.user", 2, K::Host, Ratio, Unit::Ratio, Mean, "user and nice time"),
    d("host.cpu.system", 3, K::Host, Ratio, Unit::Ratio, Mean, "system time"),
    d("host.cpu.iowait", 4, K::Host, Ratio, Unit::Ratio, Mean, "idle time with I/O outstanding"),
    d("host.cpu.steal", 5, K::Host, Ratio, Unit::Ratio, Mean, "time the hypervisor ran something else"),
    d("host.cpu.irq", 6, K::Host, Ratio, Unit::Ratio, Mean, "hard and soft interrupt time"),
    d("host.cpu.idle", 7, K::Host, Ratio, Unit::Ratio, Mean, "idle time"),
    d("host.load.1m", 8, K::Host, Gauge, Unit::Count, Mean, "1-minute load average"),
    d("host.load.5m", 9, K::Host, Gauge, Unit::Count, Mean, "5-minute load average"),
    d("host.load.15m", 10, K::Host, Gauge, Unit::Count, Mean, "15-minute load average"),
    d("host.procs.running", 11, K::Host, Gauge, Unit::Count, Mean, "runnable tasks"),
    d("host.procs.blocked", 12, K::Host, Gauge, Unit::Count, Mean, "tasks blocked on I/O"),
    d("host.cpu.count", 13, K::Host, Gauge, Unit::Count, Last, "online logical CPUs"),
    d("host.cpu.pressure.some", 14, K::Host, Ratio, Unit::Ratio, Mean, "share of time some task waited for CPU (PSI)"),
    d("host.context_switches", 15, K::Host, Rate, Unit::PerSecond, Mean, "context switches"),
    // Per logical CPU.
    d("cpu.utilization", 20, K::Cpu, Ratio, Unit::Ratio, Mean, "CPU time not idle and not waiting for I/O"),
    d("cpu.steal", 21, K::Cpu, Ratio, Unit::Ratio, Mean, "steal time"),
    d("cpu.iowait", 22, K::Cpu, Ratio, Unit::Ratio, Mean, "I/O wait time"),
    // Memory, /proc/meminfo and /proc/vmstat.
    d("host.memory.total", 30, K::Host, Gauge, Unit::Bytes, Last, "MemTotal"),
    d("host.memory.available", 31, K::Host, Gauge, Unit::Bytes, Mean, "MemAvailable: allocatable without swapping"),
    d("host.memory.used", 32, K::Host, Gauge, Unit::Bytes, Mean, "MemTotal minus MemAvailable"),
    d("host.memory.cached", 33, K::Host, Gauge, Unit::Bytes, Mean, "page cache (Cached)"),
    d("host.swap.total", 34, K::Host, Gauge, Unit::Bytes, Last, "SwapTotal"),
    d("host.swap.used", 35, K::Host, Gauge, Unit::Bytes, Mean, "SwapTotal minus SwapFree"),
    d("host.swap.in", 36, K::Host, Rate, Unit::PagesPerSecond, Mean, "pages swapped in"),
    d("host.swap.out", 37, K::Host, Rate, Unit::PagesPerSecond, Mean, "pages swapped out"),
    d("host.memory.major_faults", 38, K::Host, Rate, Unit::PerSecond, Mean, "major page faults"),
    d("host.memory.minor_faults", 39, K::Host, Rate, Unit::PerSecond, Mean, "minor page faults"),
    d("host.memory.pressure.some", 40, K::Host, Ratio, Unit::Ratio, Mean, "share of time some task stalled on memory (PSI)"),
    d("host.memory.pressure.full", 41, K::Host, Ratio, Unit::Ratio, Mean, "share of time all non-idle tasks stalled on memory (PSI)"),
    d("host.memory.oom_kills", 42, K::Host, Delta, Unit::Count, Sum, "OOM killer invocations"),
    d("host.memory.reclaim_scanned", 43, K::Host, Rate, Unit::PagesPerSecond, Mean, "pages scanned by kswapd and direct reclaim"),
    d("host.memory.direct_reclaim", 44, K::Host, Rate, Unit::PagesPerSecond, Mean, "pages scanned by direct reclaim"),
    d("host.io.pressure.some", 50, K::Host, Ratio, Unit::Ratio, Mean, "share of time some task stalled on I/O (PSI)"),
    d("host.io.pressure.full", 51, K::Host, Ratio, Unit::Ratio, Mean, "share of time all non-idle tasks stalled on I/O (PSI)"),
    // Block devices, /proc/diskstats.
    d("disk.read.bytes", 60, K::BlockDevice, Rate, Unit::BytesPerSecond, Mean, "bytes read"),
    d("disk.write.bytes", 61, K::BlockDevice, Rate, Unit::BytesPerSecond, Mean, "bytes written"),
    d("disk.read.ops", 62, K::BlockDevice, Rate, Unit::PerSecond, Mean, "completed reads"),
    d("disk.write.ops", 63, K::BlockDevice, Rate, Unit::PerSecond, Mean, "completed writes"),
    d("disk.read.latency", 64, K::BlockDevice, Gauge, Unit::Milliseconds, Mean, "mean time per completed read over the interval"),
    d("disk.write.latency", 65, K::BlockDevice, Gauge, Unit::Milliseconds, Mean, "mean time per completed write over the interval"),
    d("disk.utilization", 66, K::BlockDevice, Ratio, Unit::Ratio, Mean, "share of the interval with I/O in flight"),
    d("disk.queue_depth", 67, K::BlockDevice, Gauge, Unit::Count, Mean, "mean requests in flight over the interval"),
    // Filesystems, statvfs.
    d("fs.size", 70, K::Filesystem, Gauge, Unit::Bytes, Last, "filesystem size"),
    d("fs.available", 71, K::Filesystem, Gauge, Unit::Bytes, Mean, "space available to unprivileged users"),
    d("fs.used", 72, K::Filesystem, Gauge, Unit::Bytes, Mean, "size minus free"),
    d("fs.used_ratio", 73, K::Filesystem, Gauge, Unit::Ratio, Max, "used / (used + available), as df"),
    d("fs.inodes.total", 74, K::Filesystem, Gauge, Unit::Count, Last, "inodes"),
    d("fs.inodes.used", 75, K::Filesystem, Gauge, Unit::Count, Mean, "inodes in use"),
    d("fs.inodes.used_ratio", 76, K::Filesystem, Gauge, Unit::Ratio, Max, "inodes in use / inodes"),
    // Network interfaces, /proc/net/dev.
    d("net.rx.bytes", 80, K::NetworkInterface, Rate, Unit::BytesPerSecond, Mean, "bytes received"),
    d("net.tx.bytes", 81, K::NetworkInterface, Rate, Unit::BytesPerSecond, Mean, "bytes sent"),
    d("net.rx.packets", 82, K::NetworkInterface, Rate, Unit::PerSecond, Mean, "packets received"),
    d("net.tx.packets", 83, K::NetworkInterface, Rate, Unit::PerSecond, Mean, "packets sent"),
    d("net.rx.errors", 84, K::NetworkInterface, Rate, Unit::PerSecond, Mean, "receive errors"),
    d("net.tx.errors", 85, K::NetworkInterface, Rate, Unit::PerSecond, Mean, "transmit errors"),
    d("net.rx.drops", 86, K::NetworkInterface, Rate, Unit::PerSecond, Mean, "received packets dropped"),
    d("net.tx.drops", 87, K::NetworkInterface, Rate, Unit::PerSecond, Mean, "transmit packets dropped"),
    // TCP and sockets, /proc/net/snmp and /proc/net/sockstat.
    d("host.tcp.established", 90, K::Host, Gauge, Unit::Count, Mean, "TCP connections in ESTABLISHED or CLOSE-WAIT"),
    d("host.tcp.retransmits", 91, K::Host, Rate, Unit::PerSecond, Mean, "TCP segments retransmitted"),
    d("host.tcp.out_segments", 92, K::Host, Rate, Unit::PerSecond, Mean, "TCP segments sent"),
    d("host.tcp.retransmit_ratio", 93, K::Host, Gauge, Unit::Ratio, Mean, "retransmitted / sent segments over the interval"),
    d("host.tcp.in_errors", 94, K::Host, Rate, Unit::PerSecond, Mean, "TCP segments received in error"),
    d("host.sockets.used", 95, K::Host, Gauge, Unit::Count, Mean, "sockets in use"),
    // System.
    d("host.uptime", 100, K::Host, Gauge, Unit::Seconds, Last, "seconds since boot"),
    d("host.procs.total", 101, K::Host, Gauge, Unit::Count, Mean, "kernel scheduling entities"),
    d("host.fds.allocated", 102, K::Host, Gauge, Unit::Count, Mean, "allocated file handles"),
    d("host.fds.max", 103, K::Host, Gauge, Unit::Count, Last, "file handle limit (fs.file-max)"),
    d("host.fds.used_ratio", 104, K::Host, Gauge, Unit::Ratio, Max, "allocated / maximum file handles"),
    // Containers, cgroup v2 (v1 where noted in metrics.md).
    d("container.cpu.usage", 120, K::Container, Rate, Unit::Cores, Mean, "CPU seconds per second"),
    d("container.cpu.limit", 121, K::Container, Gauge, Unit::Cores, Last, "CPU quota / period"),
    d("container.cpu.limit_ratio", 122, K::Container, Gauge, Unit::Ratio, Max, "usage / limit"),
    d("container.cpu.throttled_ratio", 123, K::Container, Ratio, Unit::Ratio, Mean, "throttled / elapsed enforcement periods"),
    d("container.cpu.throttled_time", 124, K::Container, Rate, Unit::Cores, Mean, "throttled seconds per second"),
    d("container.memory.usage", 125, K::Container, Gauge, Unit::Bytes, Mean, "memory charged to the cgroup"),
    d("container.memory.limit", 126, K::Container, Gauge, Unit::Bytes, Last, "memory limit"),
    d("container.memory.limit_ratio", 127, K::Container, Gauge, Unit::Ratio, Max, "working set / limit"),
    d("container.memory.working_set", 128, K::Container, Gauge, Unit::Bytes, Mean, "usage minus inactive file cache"),
    d("container.memory.oom_kills", 129, K::Container, Delta, Unit::Count, Sum, "processes killed by the OOM killer"),
    d("container.memory.pressure.some", 130, K::Container, Ratio, Unit::Ratio, Mean, "memory PSI some"),
    d("container.memory.pressure.full", 131, K::Container, Ratio, Unit::Ratio, Mean, "memory PSI full"),
    d("container.cpu.pressure.some", 132, K::Container, Ratio, Unit::Ratio, Mean, "CPU PSI some"),
    d("container.io.pressure.some", 133, K::Container, Ratio, Unit::Ratio, Mean, "I/O PSI some"),
    d("container.io.read.bytes", 134, K::Container, Rate, Unit::BytesPerSecond, Mean, "bytes read"),
    d("container.io.write.bytes", 135, K::Container, Rate, Unit::BytesPerSecond, Mean, "bytes written"),
    d("container.io.read.ops", 136, K::Container, Rate, Unit::PerSecond, Mean, "reads"),
    d("container.io.write.ops", 137, K::Container, Rate, Unit::PerSecond, Mean, "writes"),
    d("container.pids", 138, K::Container, Gauge, Unit::Count, Mean, "tasks in the cgroup"),
    d("container.restarts", 139, K::Container, Delta, Unit::Count, Sum, "cgroup recreated or counters reset under the same id"),
    d("container.net.rx.bytes", 140, K::Container, Rate, Unit::BytesPerSecond, Mean, "bytes received in the container's network namespace"),
    d("container.net.tx.bytes", 141, K::Container, Rate, Unit::BytesPerSecond, Mean, "bytes sent in the container's network namespace"),
    d("container.net.rx.drops", 142, K::Container, Rate, Unit::PerSecond, Mean, "received packets dropped"),
    d("container.net.tx.drops", 143, K::Container, Rate, Unit::PerSecond, Mean, "transmit packets dropped"),
];

pub fn descriptor(name: &str) -> Option<&'static Descriptor> {
    METRICS.iter().find(|m| m.name == name)
}

pub fn descriptor_by_code(code: i16) -> Option<&'static Descriptor> {
    METRICS.iter().find(|m| m.code == code)
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidReport {
    #[error("unsupported version {0}")]
    Version(u16),
    #[error("{0}")]
    Field(&'static str),
}

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| !c.is_control())
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What a report means after validation: samples whose metric this build does
/// not know are dropped, not rejected (forward compatibility).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Accepted {
    pub unknown_metrics: usize,
}

impl InfraReport {
    /// Structural validation. Clock bounds are the receiver's (it owns the clock).
    pub fn validate(&mut self) -> Result<Accepted, InvalidReport> {
        use InvalidReport::Field;
        if self.version.major != VERSION.major {
            return Err(InvalidReport::Version(self.version.major));
        }
        if self.sequence == 0 || self.report_id != format!("{}:{}", self.collector.instance_id, self.sequence) {
            return Err(Field("report_id"));
        }
        if !printable(&self.collector.collector_id, 128)
            || !printable(&self.collector.instance_id, 64)
            || !printable(&self.collector.version, 64)
        {
            return Err(Field("collector"));
        }
        if let Some(i) = self.interval_s
            && !(i.is_finite() && (0.5..=3600.0).contains(&i))
        {
            return Err(Field("interval_s"));
        }
        let h = &self.host;
        if !hex64(&h.host_key)
            || !(h.boot_id.len() == 36 && h.boot_id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
            || !printable(&h.kernel, 128)
            || !printable(&h.os, 128)
            || !printable(&h.arch, 32)
            || h.hostname.as_deref().is_some_and(|n| !printable(n, 253))
            || h.boot_time > self.observed_at
        {
            return Err(Field("host"));
        }
        if self.resources.len() > MAX_RESOURCES || self.samples.len() > MAX_SAMPLES || self.relations.len() > MAX_RELATIONS {
            return Err(Field("too many entries"));
        }
        if self.coverage.len() > 32 || self.coverage.iter().any(|c| c.reason.as_deref().is_some_and(|r| !printable(r, 48))) {
            return Err(Field("coverage"));
        }
        let mut keys = BTreeSet::new();
        for (i, r) in self.resources.iter().enumerate() {
            if usize::from(r.id) != i
                || !printable(&r.key, 160)
                || !keys.insert((r.kind, r.key.as_str()))
                || r.attrs.len() > MAX_ATTRS
                || r.attrs.iter().any(|(k, v)| {
                    k.is_empty()
                        || k.len() > 32
                        || !k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        || !printable(v, 128)
                })
            {
                return Err(Field("resources"));
            }
        }
        if self.resources.first().is_none_or(|r| r.kind != ResourceKind::Host || r.key != "host")
            || self.resources.iter().filter(|r| r.kind == ResourceKind::Host).count() != 1
        {
            return Err(Field("resources[0] must be the host"));
        }
        let mut seen = BTreeSet::new();
        let before = self.samples.len();
        let mut bad = false;
        self.samples.retain(|s| {
            let Some(d) = descriptor(&s.m) else { return false };
            let Some(r) = self.resources.get(usize::from(s.r)) else {
                bad = true;
                return false;
            };
            let in_range = match d.unit {
                Unit::Ratio => (0.0..=1.0 + 1e-9).contains(&s.v),
                _ => s.v >= 0.0,
            };
            if r.kind != d.resource || !s.v.is_finite() || !in_range || !seen.insert((s.r, d.code)) {
                bad = true;
            }
            // Rates need an interval; a first report carries gauges only.
            if self.interval_s.is_none() && d.kind != MetricKind::Gauge {
                bad = true;
            }
            true
        });
        if bad {
            return Err(Field("samples"));
        }
        let unknown_metrics = before.saturating_sub(self.samples.len());
        for rel in &self.relations {
            let (Some(a), Some(b)) = (self.resources.get(usize::from(rel.from)), self.resources.get(usize::from(rel.to))) else {
                return Err(Field("relations"));
            };
            let ok = match rel.kind {
                RelationKind::Contains => a.kind == ResourceKind::Host && b.kind != ResourceKind::Host && b.kind != ResourceKind::Postgres,
                RelationKind::Backs => a.kind == ResourceKind::BlockDevice && b.kind == ResourceKind::Filesystem,
                RelationKind::Runs => matches!(a.kind, ResourceKind::Host | ResourceKind::Container) && b.kind == ResourceKind::Postgres,
            };
            if !ok || !printable(&rel.method, 48) {
                return Err(Field("relations"));
            }
        }
        Ok(Accepted { unknown_metrics })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use time::macros::datetime;

    pub(crate) fn sample_report() -> InfraReport {
        InfraReport {
            version: VERSION,
            report_id: "p1:2".into(),
            collector: CollectorIdentity { collector_id: "c".into(), instance_id: "p1".into(), version: "0.1.0".into() },
            sequence: 2,
            observed_at: datetime!(2026-12-05 10:00 UTC),
            interval_s: Some(30.0),
            host: HostIdentity {
                host_key: "a".repeat(64),
                boot_id: "0f3a2b4c-1111-2222-3333-444455556666".into(),
                boot_time: datetime!(2026-12-01 00:00 UTC),
                kernel: "6.8.0".into(),
                os: "Ubuntu 24.04".into(),
                arch: "x86_64".into(),
                hostname: None,
                namespaced: false,
            },
            coverage: vec![Coverage { domain: Domain::Cpu, status: CoverageStatus::Observed, reason: None }],
            resources: vec![
                Resource { id: 0, kind: ResourceKind::Host, key: "host".into(), attrs: BTreeMap::new() },
                Resource { id: 1, kind: ResourceKind::Filesystem, key: "/".into(), attrs: BTreeMap::new() },
            ],
            samples: vec![
                Sample { r: 0, m: "host.cpu.utilization".into(), v: 0.5 },
                Sample { r: 1, m: "fs.used_ratio".into(), v: 0.4 },
                Sample { r: 0, m: "host.future_metric".into(), v: 1.0 },
            ],
            relations: vec![],
        }
    }

    #[test]
    fn registry_codes_and_names_are_unique() {
        let codes: BTreeSet<_> = METRICS.iter().map(|m| m.code).collect();
        let names: BTreeSet<_> = METRICS.iter().map(|m| m.name).collect();
        assert_eq!(codes.len(), METRICS.len());
        assert_eq!(names.len(), METRICS.len());
        for m in METRICS {
            let prefix = m.name.split('.').next().unwrap();
            assert_eq!(
                prefix,
                match m.resource {
                    ResourceKind::Host => "host",
                    ResourceKind::Cpu => "cpu",
                    ResourceKind::BlockDevice => "disk",
                    ResourceKind::Filesystem => "fs",
                    ResourceKind::NetworkInterface => "net",
                    ResourceKind::Container => "container",
                    ResourceKind::Postgres => "pg",
                },
                "{}",
                m.name
            );
            assert!(m.kind != MetricKind::Ratio || m.unit == Unit::Ratio, "{}", m.name);
        }
    }

    #[test]
    fn unknown_metrics_are_dropped_and_counted() {
        let mut r = sample_report();
        assert_eq!(r.validate().unwrap().unknown_metrics, 1);
        assert_eq!(r.samples.len(), 2);
    }

    #[test]
    fn invalid_values_are_rejected_not_clamped() {
        for (m, v, r) in
            [("host.cpu.utilization", 1.5, 0), ("host.cpu.utilization", f64::NAN, 0), ("fs.used", -1.0, 1), ("fs.used", 1.0, 0)]
        {
            let mut rep = sample_report();
            rep.samples = vec![Sample { r, m: m.into(), v }];
            assert!(rep.validate().is_err(), "{m} {v}");
        }
        let mut rep = sample_report();
        rep.samples.push(Sample { r: 0, m: "host.cpu.utilization".into(), v: 0.1 });
        assert!(rep.validate().is_err(), "duplicate series");
        let mut rep = sample_report();
        rep.interval_s = None;
        assert!(rep.validate().is_err(), "ratio without an interval");
    }

    #[test]
    fn hostile_labels_and_relations_are_rejected() {
        let mut rep = sample_report();
        rep.resources[1].attrs.insert("Bad Key".into(), "x".into());
        assert!(rep.validate().is_err());
        let mut rep = sample_report();
        rep.resources[1].key = "a\u{1b}[31m".into();
        assert!(rep.validate().is_err());
        let mut rep = sample_report();
        rep.relations.push(Relation { from: 1, to: 0, kind: RelationKind::Runs, basis: Basis::Verified, method: "x".into() });
        assert!(rep.validate().is_err());
        let mut rep = sample_report();
        rep.report_id = "other:2".into();
        assert!(rep.validate().is_err());
    }

    #[test]
    fn readers_ignore_unknown_fields() {
        let mut v = serde_json::to_value(sample_report()).unwrap();
        v["future_field"] = serde_json::json!({"x": 1});
        v["host"]["future"] = serde_json::json!(true);
        let mut r: InfraReport = serde_json::from_value(v).unwrap();
        assert!(r.validate().is_ok());
    }
}
