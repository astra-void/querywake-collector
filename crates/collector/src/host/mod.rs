//! Host and container observability (`querywake host`), Linux only.
//!
//! * Least privilege: reads world-readable procfs, sysfs and cgroupfs files
//!   as an unprivileged user. No Docker socket, no ptrace, no process
//!   arguments, environments or file contents; only `comm`, parent pid, start
//!   time and cgroup path of processes, and only to find the PostgreSQL
//!   server (docs/observability/security.md).
//! * A value is sent only when it was observed. Counters are differenced
//!   within one boot and one cgroup instance; a decrease is a reset, and the
//!   interval is skipped for that resource, never reported as zero.
//! * Nothing here changes the host.
pub mod proc;

use crate::cloud::CloudConfig;
use crate::config::Dur;
use proc::{CpuTimes, DiskCounters, NetCounters, Pressure};
use querywake_protocol::CollectorIdentity;
use querywake_protocol::infra::{
    Basis, Coverage, CoverageStatus, Domain, HostIdentity, InfraReport, Relation, RelationKind, Resource, ResourceKind, Sample, VERSION,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Kernel USER_HZ, the unit of /proc/stat and /proc/<pid>/stat times. It is
/// 100 on every architecture Linux userspace ABI defines it for.
const USER_HZ: f64 = 100.0;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    #[serde(default = "d_interval")]
    pub interval: Dur,
    /// Prefix for `proc`, `sys` and `etc` (`/host` when the collector runs in
    /// a container with the host's filesystems mounted read-only there).
    #[serde(default = "d_root")]
    pub root: PathBuf,
    /// Opt-in: send the host name. Off by default; the host is identified by
    /// a hash of its machine id.
    #[serde(default)]
    pub include_hostname: bool,
    #[serde(default = "yes")]
    pub containers: bool,
    #[serde(default = "yes")]
    pub per_cpu: bool,
    /// Find the configured PostgreSQL server among the host's processes.
    #[serde(default = "yes")]
    pub link_postgres: bool,
    #[serde(default = "d_containers")]
    pub max_containers: usize,
    #[serde(default = "d_devices")]
    pub max_devices: usize,
    #[serde(default = "d_devices")]
    pub max_filesystems: usize,
    #[serde(default = "d_interfaces")]
    pub max_interfaces: usize,
}

fn d_interval() -> Dur {
    Dur(Duration::from_secs(30))
}
fn d_root() -> PathBuf {
    PathBuf::from("/")
}
fn yes() -> bool {
    true
}
fn d_containers() -> usize {
    50
}
fn d_devices() -> usize {
    32
}
fn d_interfaces() -> usize {
    16
}

impl Default for HostConfig {
    fn default() -> Self {
        HostConfig {
            interval: d_interval(),
            root: d_root(),
            include_hostname: false,
            containers: true,
            per_cpu: true,
            link_postgres: true,
            max_containers: d_containers(),
            max_devices: d_devices(),
            max_filesystems: d_devices(),
            max_interfaces: d_interfaces(),
        }
    }
}

impl HostConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.interval.0 < Duration::from_secs(10) || self.interval.0 > Duration::from_secs(600) {
            return Err("host.interval must be between 10s and 10m".into());
        }
        if self.max_containers > 500 || self.max_devices > 256 || self.max_filesystems > 256 || self.max_interfaces > 256 {
            return Err("host limits are too large".into());
        }
        Ok(())
    }
}

/// What the PostgreSQL target reported, for process matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgIdentity {
    pub system_identifier: String,
    pub postmaster_start: OffsetDateTime,
    pub server_version_num: u32,
    pub local_address: bool,
}

/// Where the PostgreSQL server was found on this host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PgLocation {
    /// The postmaster's start time matches exactly one process here.
    Process {
        container: Option<(&'static str, String)>,
    },
    /// Several processes match: no relation is claimed.
    Ambiguous,
    NotFound,
}

#[derive(Clone, Debug, Default)]
struct ContainerRaw {
    ino: u64,
    v2: bool,
    cpu_usage_us: Option<u64>,
    periods: Option<u64>,
    throttled: Option<u64>,
    throttled_us: Option<u64>,
    cpu_max: Option<Option<(u64, u64)>>,
    mem_current: Option<u64>,
    mem_limit: Option<Option<u64>>,
    inactive_file: Option<u64>,
    oom_kill: Option<u64>,
    psi_mem: Pressure,
    psi_cpu: Pressure,
    psi_io: Pressure,
    io: Option<(u64, u64, u64, u64)>,
    pids: Option<u64>,
    net: Option<NetCounters>,
    /// The cgroup's process list, for locating the PostgreSQL server.
    procs: PathBuf,
}

#[derive(Clone, Debug, Default)]
struct Snapshot {
    stat: proc::Stat,
    vm: BTreeMap<String, u64>,
    psi: [Option<Pressure>; 3],
    disks: BTreeMap<String, DiskCounters>,
    nets: BTreeMap<String, NetCounters>,
    tcp: BTreeMap<String, i64>,
    containers: BTreeMap<(&'static str, String), ContainerRaw>,
}

/// Builds the resource table and samples of one report.
#[derive(Default)]
struct Out {
    resources: Vec<Resource>,
    samples: Vec<Sample>,
    relations: Vec<Relation>,
    index: HashMap<(ResourceKind, String), u16>,
}

impl Out {
    fn res(&mut self, kind: ResourceKind, key: &str, attrs: &[(&str, String)]) -> u16 {
        if let Some(i) = self.index.get(&(kind, key.to_string())) {
            return *i;
        }
        let id = u16::try_from(self.resources.len()).unwrap_or(u16::MAX);
        self.resources.push(Resource {
            id,
            kind,
            key: key.to_string(),
            attrs: attrs.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| ((*k).to_string(), v.chars().take(128).collect())).collect(),
        });
        self.index.insert((kind, key.to_string()), id);
        if kind != ResourceKind::Host && kind != ResourceKind::Postgres {
            self.relations.push(Relation {
                from: 0,
                to: id,
                kind: RelationKind::Contains,
                basis: Basis::Verified,
                method: "same_kernel".into(),
            });
        }
        id
    }

    fn put(&mut self, r: u16, m: &'static str, v: Option<f64>) {
        if let Some(v) = v.filter(|v| v.is_finite() && *v >= 0.0) {
            self.samples.push(Sample { r, m: m.into(), v });
        }
    }
}

/// A ratio of two observed values. Small overshoot from sampling skew is
/// clamped; a larger one means the inputs do not belong together: dropped.
fn bounded(v: f64) -> Option<f64> {
    (v.is_finite() && v <= 1.1).then_some(v.min(1.0))
}

fn rate(cur: u64, prev: u64, secs: f64) -> Option<f64> {
    cur.checked_sub(prev).map(|d| d as f64 / secs)
}

/// Fraction of an interval from a microsecond total (PSI, cgroup throttling).
/// Timer jitter can push it slightly over 1; more than that is a bad read.
fn share(cur: u64, prev: u64, secs: f64) -> Option<f64> {
    let r = cur.checked_sub(prev)? as f64 / (secs * 1e6);
    (r <= 1.05).then_some(r.min(1.0))
}

fn cpu_ratios(cur: &CpuTimes, prev: &CpuTimes) -> Option<[f64; 7]> {
    let d = |a: u64, b: u64| a.checked_sub(b);
    let (user, nice, system, idle, iowait, irq, softirq, steal) = (
        d(cur.user, prev.user)?,
        d(cur.nice, prev.nice)?,
        d(cur.system, prev.system)?,
        d(cur.idle, prev.idle)?,
        d(cur.iowait, prev.iowait)?,
        d(cur.irq, prev.irq)?,
        d(cur.softirq, prev.softirq)?,
        d(cur.steal, prev.steal)?,
    );
    let total = cur.total().checked_sub(prev.total())?;
    if total == 0 {
        return None;
    }
    let t = total as f64;
    let busy = total.saturating_sub(idle).saturating_sub(iowait);
    Some([
        busy as f64 / t,
        user.saturating_add(nice) as f64 / t,
        system as f64 / t,
        iowait as f64 / t,
        steal as f64 / t,
        irq.saturating_add(softirq) as f64 / t,
        idle as f64 / t,
    ])
}

#[derive(Debug)]
pub struct Sampler {
    cfg: HostConfig,
    identity: CollectorIdentity,
    sequence: u64,
    host_key: String,
    hostname: Option<String>,
    prev: Option<(Snapshot, Instant, String)>,
    pub pg: Option<PgIdentity>,
    pg_location: Option<(PgLocation, Instant)>,
}

fn read(path: &Path) -> std::io::Result<String> {
    // procfs and sysfs files here are small; bound reads anyway.
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(path)?.take(4 * 1024 * 1024).read_to_string(&mut s)?;
    Ok(s)
}

/// Reads a file of the mounted host root, following one absolute symlink
/// inside that root (`/host/etc/machine-id -> /var/lib/machine-id`) rather
/// than in the collector's own filesystem.
fn read_under(root: &Path, path: &Path) -> std::io::Result<String> {
    match std::fs::read_link(path) {
        Ok(target) if target.is_absolute() && root != Path::new("/") => read(&root.join(target.strip_prefix("/").unwrap_or(&target))),
        _ => read(path),
    }
}

impl Sampler {
    pub fn new(cfg: HostConfig, identity: CollectorIdentity) -> Result<Sampler, String> {
        let etc = cfg.root.join("etc");
        let machine = read_under(&cfg.root, &etc.join("machine-id"))
            .or_else(|_| read_under(&cfg.root, &cfg.root.join("var/lib/dbus/machine-id")))
            .map_err(|_| "cannot read the host's machine id (/etc/machine-id); mount it read-only when running in a container")?;
        let machine = machine.trim();
        if machine.len() < 16 {
            return Err("the host's machine id is empty".into());
        }
        let host_key = hex::encode(Sha256::digest(format!("querywake-host-v1\0{machine}").as_bytes()));
        let hostname = cfg
            .include_hostname
            .then(|| read(&cfg.root.join("proc/sys/kernel/hostname")).ok())
            .flatten()
            .map(|h| h.trim().chars().filter(|c| !c.is_control()).take(253).collect::<String>())
            .filter(|h| !h.is_empty());
        Ok(Sampler { cfg, identity, sequence: 0, host_key, hostname, prev: None, pg: None, pg_location: None })
    }

    fn set_pg_identity(&mut self, pg: Option<PgIdentity>) {
        if self.pg != pg {
            self.pg_location = None;
            self.pg = pg;
        }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.cfg.root.join(rel)
    }

    fn snapshot(&self, cov: &mut BTreeMap<Domain, (CoverageStatus, Option<String>)>) -> Result<Snapshot, String> {
        let stat = proc::stat(&read(&self.p("proc/stat")).map_err(|_| "cannot read /proc/stat: host collection needs Linux procfs")?);
        let mut s = Snapshot { stat, ..Snapshot::default() };
        s.vm = read(&self.p("proc/vmstat")).map(|t| proc::flat_keyed(&t)).unwrap_or_default();
        for (i, f) in ["cpu", "memory", "io"].iter().enumerate() {
            s.psi[i] = read(&self.p(&format!("proc/pressure/{f}"))).ok().map(|t| proc::pressure(&t));
        }
        if s.psi.iter().all(Option::is_none) {
            cov.insert(Domain::Pressure, (CoverageStatus::Unavailable, Some("not_supported".into())));
        }
        match read(&self.p("proc/diskstats")) {
            Ok(t) => s.disks = proc::diskstats(&t),
            Err(e) => {
                cov.insert(Domain::Disk, (CoverageStatus::Unavailable, Some(reason(&e))));
            }
        }
        // The host's network namespace is init's; /proc/net is the reader's.
        let net = read(&self.p("proc/1/net/dev")).or_else(|_| {
            cov.insert(Domain::Network, (CoverageStatus::Partial, Some("namespaced".into())));
            read(&self.p("proc/net/dev"))
        });
        match net {
            Ok(t) => s.nets = proc::net_dev(&t),
            Err(e) => {
                cov.insert(Domain::Network, (CoverageStatus::Unavailable, Some(reason(&e))));
            }
        }
        match read(&self.p("proc/1/net/snmp")).or_else(|_| read(&self.p("proc/net/snmp"))) {
            Ok(t) => s.tcp = proc::snmp(&t, "Tcp"),
            Err(e) => {
                cov.insert(Domain::Tcp, (CoverageStatus::Unavailable, Some(reason(&e))));
            }
        }
        if self.cfg.containers {
            s.containers = self.containers(cov);
        } else {
            cov.insert(Domain::Containers, (CoverageStatus::Unavailable, Some("disabled".into())));
        }
        Ok(s)
    }

    /// One report. `now` is the wall clock; elapsed time comes from `Instant`.
    pub fn collect(&mut self, now: OffsetDateTime) -> Result<InfraReport, String> {
        let started = Instant::now();
        let mut cov: BTreeMap<Domain, (CoverageStatus, Option<String>)> = BTreeMap::new();
        let boot_id = read(&self.p("proc/sys/kernel/random/boot_id")).map_err(|_| "cannot read the kernel boot id")?.trim().to_string();
        let snap = self.snapshot(&mut cov)?;
        let btime = snap.stat.btime.ok_or("/proc/stat has no btime")?;
        let boot_time = OffsetDateTime::from_unix_timestamp(btime).map_err(|_| "invalid btime")?;
        let in_container =
            self.cfg.root == Path::new("/") && (Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists());
        let host = HostIdentity {
            host_key: self.host_key.clone(),
            boot_id: boot_id.clone(),
            boot_time,
            kernel: read(&self.p("proc/sys/kernel/osrelease"))
                .map(|v| v.trim().chars().take(120).collect())
                .unwrap_or_else(|_| "unknown".into()),
            os: read_under(&self.cfg.root, &self.p("etc/os-release"))
                .ok()
                .and_then(|t| proc::os_release(&t))
                .unwrap_or_else(|| "Linux".into()),
            arch: std::env::consts::ARCH.into(),
            hostname: self.hostname.clone(),
            namespaced: in_container,
        };
        if in_container {
            for d in [Domain::Network, Domain::Tcp, Domain::Containers] {
                cov.entry(d).or_insert((CoverageStatus::Partial, Some("namespaced".into())));
            }
        }
        let mut out = Out::default();
        let h = out.res(ResourceKind::Host, "host", &[]);
        let elapsed =
            self.prev.as_ref().filter(|(_, _, b)| *b == boot_id).map(|(_, at, _)| started.saturating_duration_since(*at).as_secs_f64());
        let elapsed = elapsed.filter(|s| *s >= 0.5);
        if self.prev.as_ref().is_some_and(|(_, _, b)| *b != boot_id) {
            cov.insert(Domain::Cpu, (CoverageStatus::Partial, Some("counter_reset".into())));
            self.pg_location = None;
        }
        let prev = elapsed.and(self.prev.as_ref().map(|(s, _, _)| s));
        self.gauges(&mut out, h, &snap.stat, &mut cov);
        if let (Some(prev), Some(secs)) = (prev, elapsed) {
            self.deltas(&mut out, h, &snap, prev, secs, &mut cov);
        } else {
            cov.entry(Domain::Cpu).or_insert((CoverageStatus::Partial, Some("first_sample".into())));
        }
        self.filesystems(&mut out, &snap, &mut cov);
        self.link_postgres(&mut out, h, btime, &snap.containers, &mut cov);
        for d in [
            Domain::Cpu,
            Domain::Memory,
            Domain::Pressure,
            Domain::Disk,
            Domain::Filesystem,
            Domain::Network,
            Domain::Tcp,
            Domain::System,
            Domain::Containers,
        ] {
            cov.entry(d).or_insert((CoverageStatus::Observed, None));
        }
        self.sequence = self.sequence.saturating_add(1);
        self.prev = Some((snap, started, boot_id));
        Ok(InfraReport {
            version: VERSION,
            report_id: format!("{}:{}", self.identity.instance_id, self.sequence),
            collector: self.identity.clone(),
            sequence: self.sequence,
            observed_at: now,
            interval_s: elapsed,
            host,
            coverage: cov.into_iter().map(|(domain, (status, reason))| Coverage { domain, status, reason }).collect(),
            resources: out.resources,
            samples: out.samples,
            relations: out.relations,
        })
    }

    fn gauges(&self, out: &mut Out, h: u16, s: &proc::Stat, cov: &mut BTreeMap<Domain, (CoverageStatus, Option<String>)>) {
        let la = read(&self.p("proc/loadavg")).ok().and_then(|t| proc::loadavg(&t));
        if let Some(l) = la {
            out.put(h, "host.load.1m", Some(l.one));
            out.put(h, "host.load.5m", Some(l.five));
            out.put(h, "host.load.15m", Some(l.fifteen));
            out.put(h, "host.procs.total", Some(l.entities as f64));
        }
        out.put(h, "host.procs.running", s.procs_running.map(|v| v as f64));
        out.put(h, "host.procs.blocked", s.procs_blocked.map(|v| v as f64));
        out.put(h, "host.cpu.count", Some(s.cpus.len() as f64).filter(|n| *n > 0.0));
        match read(&self.p("proc/meminfo")) {
            Ok(t) => {
                let m = proc::meminfo(&t);
                let g = |k: &str| m.get(k).map(|v| *v as f64);
                out.put(h, "host.memory.total", g("MemTotal"));
                out.put(h, "host.memory.cached", g("Cached"));
                // MemAvailable exists since 3.14; without it "used" is not defined here.
                if let (Some(total), Some(avail)) = (m.get("MemTotal"), m.get("MemAvailable")) {
                    out.put(h, "host.memory.available", Some(*avail as f64));
                    out.put(h, "host.memory.used", Some(total.saturating_sub(*avail) as f64));
                } else {
                    cov.insert(Domain::Memory, (CoverageStatus::Partial, Some("not_supported".into())));
                }
                if let (Some(total), Some(free)) = (m.get("SwapTotal"), m.get("SwapFree")) {
                    out.put(h, "host.swap.total", Some(*total as f64));
                    out.put(h, "host.swap.used", Some(total.saturating_sub(*free) as f64));
                }
            }
            Err(e) => {
                cov.insert(Domain::Memory, (CoverageStatus::Unavailable, Some(reason(&e))));
            }
        }
        if let Some((alloc, max)) = read(&self.p("proc/sys/fs/file-nr")).ok().and_then(|t| proc::file_nr(&t)) {
            out.put(h, "host.fds.allocated", Some(alloc as f64));
            out.put(h, "host.fds.max", Some(max as f64));
            out.put(h, "host.fds.used_ratio", (max > 0).then(|| (alloc as f64 / max as f64).min(1.0)));
        }
        out.put(h, "host.uptime", read(&self.p("proc/uptime")).ok().and_then(|t| proc::uptime(&t)));
        out.put(
            h,
            "host.sockets.used",
            read(&self.p("proc/1/net/sockstat"))
                .or_else(|_| read(&self.p("proc/net/sockstat")))
                .ok()
                .and_then(|t| proc::sockets_used(&t))
                .map(|v| v as f64),
        );
    }

    fn deltas(
        &self,
        out: &mut Out,
        h: u16,
        cur: &Snapshot,
        prev: &Snapshot,
        secs: f64,
        cov: &mut BTreeMap<Domain, (CoverageStatus, Option<String>)>,
    ) {
        // CPU.
        match (cur.stat.total.as_ref(), prev.stat.total.as_ref()) {
            (Some(c), Some(p)) => match cpu_ratios(c, p) {
                Some(r) => {
                    for (m, v) in [
                        "host.cpu.utilization",
                        "host.cpu.user",
                        "host.cpu.system",
                        "host.cpu.iowait",
                        "host.cpu.steal",
                        "host.cpu.irq",
                        "host.cpu.idle",
                    ]
                    .iter()
                    .zip(r)
                    {
                        out.put(h, m, Some(v));
                    }
                }
                None => {
                    cov.insert(Domain::Cpu, (CoverageStatus::Partial, Some("counter_reset".into())));
                }
            },
            _ => {
                cov.insert(Domain::Cpu, (CoverageStatus::Unavailable, Some("not_supported".into())));
            }
        }
        if self.cfg.per_cpu {
            for (n, c) in &cur.stat.cpus {
                if let Some(r) = prev.stat.cpus.get(n).and_then(|p| cpu_ratios(c, p)) {
                    let id = out.res(ResourceKind::Cpu, &format!("cpu{n}"), &[]);
                    out.put(id, "cpu.utilization", Some(r[0]));
                    out.put(id, "cpu.iowait", Some(r[3]));
                    out.put(id, "cpu.steal", Some(r[4]));
                }
            }
        }
        if let (Some(c), Some(p)) = (cur.stat.ctxt, prev.stat.ctxt) {
            out.put(h, "host.context_switches", rate(c, p, secs));
        }
        // Memory activity.
        let vm = |k: &str| cur.vm.get(k).zip(prev.vm.get(k)).and_then(|(c, p)| rate(*c, *p, secs));
        out.put(h, "host.swap.in", vm("pswpin"));
        out.put(h, "host.swap.out", vm("pswpout"));
        out.put(h, "host.memory.major_faults", vm("pgmajfault"));
        if let (Some(f), Some(mj)) = (vm("pgfault"), vm("pgmajfault")) {
            out.put(h, "host.memory.minor_faults", Some((f - mj).max(0.0)));
        }
        // oom_kill exists since 4.13; a delta, not a rate.
        if let (Some(c), Some(p)) = (cur.vm.get("oom_kill"), prev.vm.get("oom_kill")) {
            out.put(h, "host.memory.oom_kills", c.checked_sub(*p).map(|d| d as f64));
        }
        let (ck, cd) = proc::reclaim_scanned(&cur.vm);
        let (pk, pd) = proc::reclaim_scanned(&prev.vm);
        if let (Some(ck), Some(cd), Some(pk), Some(pd)) = (ck, cd, pk, pd) {
            out.put(h, "host.memory.reclaim_scanned", rate(ck.saturating_add(cd), pk.saturating_add(pd), secs));
            out.put(h, "host.memory.direct_reclaim", rate(cd, pd, secs));
        }
        // Pressure.
        let psi = |i: usize| cur.psi[i].zip(prev.psi[i]);
        if let Some((c, p)) = psi(0) {
            out.put(h, "host.cpu.pressure.some", c.some.zip(p.some).and_then(|(c, p)| share(c, p, secs)));
        }
        if let Some((c, p)) = psi(1) {
            out.put(h, "host.memory.pressure.some", c.some.zip(p.some).and_then(|(c, p)| share(c, p, secs)));
            out.put(h, "host.memory.pressure.full", c.full.zip(p.full).and_then(|(c, p)| share(c, p, secs)));
        }
        if let Some((c, p)) = psi(2) {
            out.put(h, "host.io.pressure.some", c.some.zip(p.some).and_then(|(c, p)| share(c, p, secs)));
            out.put(h, "host.io.pressure.full", c.full.zip(p.full).and_then(|(c, p)| share(c, p, secs)));
        }
        // Block devices: whole disks only (partitions repeat their disk's I/O).
        let whole = self.whole_disks();
        let mut devices = 0usize;
        for (name, c) in &cur.disks {
            if proc::ignored_device(name, c) || whole.as_ref().is_some_and(|w| !w.contains(name)) {
                continue;
            }
            if devices >= self.cfg.max_devices {
                cov.insert(Domain::Disk, (CoverageStatus::Partial, Some("limit".into())));
                break;
            }
            let Some(p) = prev.disks.get(name) else { continue };
            devices = devices.saturating_add(1);
            let (Some(reads), Some(writes)) = (c.reads.checked_sub(p.reads), c.writes.checked_sub(p.writes)) else {
                cov.insert(Domain::Disk, (CoverageStatus::Partial, Some("counter_reset".into())));
                continue;
            };
            let id = out.res(ResourceKind::BlockDevice, name, &[("devno", format!("{}:{}", c.major, c.minor))]);
            let ms = secs * 1000.0;
            out.put(id, "disk.read.ops", Some(reads as f64 / secs));
            out.put(id, "disk.write.ops", Some(writes as f64 / secs));
            out.put(id, "disk.read.bytes", c.read_sectors.checked_sub(p.read_sectors).map(|s| s as f64 * 512.0 / secs));
            out.put(id, "disk.write.bytes", c.write_sectors.checked_sub(p.write_sectors).map(|s| s as f64 * 512.0 / secs));
            // Latency is only defined when requests completed.
            out.put(
                id,
                "disk.read.latency",
                (reads > 0).then(|| c.read_ms.checked_sub(p.read_ms).map(|t| t as f64 / reads as f64)).flatten(),
            );
            out.put(
                id,
                "disk.write.latency",
                (writes > 0).then(|| c.write_ms.checked_sub(p.write_ms).map(|t| t as f64 / writes as f64)).flatten(),
            );
            out.put(id, "disk.utilization", c.io_ms.checked_sub(p.io_ms).map(|t| (t as f64 / ms).min(1.0)));
            out.put(id, "disk.queue_depth", c.weighted_ms.checked_sub(p.weighted_ms).map(|t| t as f64 / ms));
        }
        // Network interfaces.
        let mut ifaces = 0usize;
        for (name, c) in &cur.nets {
            if proc::ignored_interface(name, c) {
                continue;
            }
            if ifaces >= self.cfg.max_interfaces {
                cov.insert(Domain::Network, (CoverageStatus::Partial, Some("limit".into())));
                break;
            }
            let Some(p) = prev.nets.get(name) else { continue };
            ifaces = ifaces.saturating_add(1);
            if c.rx_bytes < p.rx_bytes || c.tx_bytes < p.tx_bytes {
                continue;
            }
            let id = out.res(ResourceKind::NetworkInterface, name, &[]);
            for (m, a, b) in [
                ("net.rx.bytes", c.rx_bytes, p.rx_bytes),
                ("net.tx.bytes", c.tx_bytes, p.tx_bytes),
                ("net.rx.packets", c.rx_packets, p.rx_packets),
                ("net.tx.packets", c.tx_packets, p.tx_packets),
                ("net.rx.errors", c.rx_errors, p.rx_errors),
                ("net.tx.errors", c.tx_errors, p.tx_errors),
                ("net.rx.drops", c.rx_drops, p.rx_drops),
                ("net.tx.drops", c.tx_drops, p.tx_drops),
            ] {
                out.put(id, m, rate(a, b, secs));
            }
        }
        // TCP.
        let tcp = |k: &str| cur.tcp.get(k).and_then(|v| u64::try_from(*v).ok());
        let ptcp = |k: &str| prev.tcp.get(k).and_then(|v| u64::try_from(*v).ok());
        out.put(h, "host.tcp.established", tcp("CurrEstab").map(|v| v as f64));
        let retrans = tcp("RetransSegs").zip(ptcp("RetransSegs")).and_then(|(c, p)| c.checked_sub(p));
        let outs = tcp("OutSegs").zip(ptcp("OutSegs")).and_then(|(c, p)| c.checked_sub(p));
        out.put(h, "host.tcp.retransmits", retrans.map(|d| d as f64 / secs));
        out.put(h, "host.tcp.out_segments", outs.map(|d| d as f64 / secs));
        if let (Some(r), Some(o)) = (retrans, outs)
            && o > 0
        {
            out.put(h, "host.tcp.retransmit_ratio", Some((r as f64 / o as f64).min(1.0)));
        }
        out.put(h, "host.tcp.in_errors", tcp("InErrs").zip(ptcp("InErrs")).and_then(|(c, p)| rate(c, p, secs)));
        // Containers.
        let mut seen = 0usize;
        for (key, c) in &cur.containers {
            if seen >= self.cfg.max_containers {
                cov.insert(Domain::Containers, (CoverageStatus::Partial, Some("limit".into())));
                break;
            }
            seen = seen.saturating_add(1);
            let (runtime, cid) = key;
            let id = out.res(
                ResourceKind::Container,
                &format!("{runtime}:{cid}"),
                &[
                    ("runtime", (*runtime).to_string()),
                    ("short_id", cid.chars().take(12).collect()),
                    ("cgroup", if c.v2 { "v2" } else { "v1" }.into()),
                ],
            );
            container_gauges(out, id, c);
            let Some(p) = prev.containers.get(key) else { continue };
            // A recreated cgroup (same id, new directory) or a counter that
            // went backwards is a restart: rates of this interval are unknown.
            let reset = p.ino != c.ino || c.cpu_usage_us.zip(p.cpu_usage_us).is_some_and(|(c, p)| c < p);
            out.put(id, "container.restarts", Some(if reset { 1.0 } else { 0.0 }));
            if reset {
                continue;
            }
            let usage = c.cpu_usage_us.zip(p.cpu_usage_us).and_then(|(c, p)| c.checked_sub(p)).map(|d| d as f64 / 1e6 / secs);
            out.put(id, "container.cpu.usage", usage);
            if let (Some(u), Some(Some((q, per)))) = (usage, c.cpu_max) {
                out.put(id, "container.cpu.limit_ratio", bounded(u / (q as f64 / per as f64)));
            }
            if let (Some(cp), Some(pp), Some(ct), Some(pt)) = (c.periods, p.periods, c.throttled, p.throttled)
                && let (Some(dp), Some(dt)) = (cp.checked_sub(pp), ct.checked_sub(pt))
                && dp > 0
            {
                out.put(id, "container.cpu.throttled_ratio", Some((dt as f64 / dp as f64).min(1.0)));
            }
            out.put(
                id,
                "container.cpu.throttled_time",
                c.throttled_us.zip(p.throttled_us).and_then(|(c, p)| rate(c, p, secs)).map(|v| v / 1e6),
            );
            out.put(id, "container.memory.oom_kills", c.oom_kill.zip(p.oom_kill).and_then(|(c, p)| c.checked_sub(p)).map(|d| d as f64));
            for (m, a, b) in [
                ("container.memory.pressure.some", c.psi_mem.some, p.psi_mem.some),
                ("container.memory.pressure.full", c.psi_mem.full, p.psi_mem.full),
                ("container.cpu.pressure.some", c.psi_cpu.some, p.psi_cpu.some),
                ("container.io.pressure.some", c.psi_io.some, p.psi_io.some),
            ] {
                out.put(id, m, a.zip(b).and_then(|(a, b)| share(a, b, secs)));
            }
            if let (Some(a), Some(b)) = (c.io, p.io) {
                out.put(id, "container.io.read.bytes", rate(a.0, b.0, secs));
                out.put(id, "container.io.write.bytes", rate(a.1, b.1, secs));
                out.put(id, "container.io.read.ops", rate(a.2, b.2, secs));
                out.put(id, "container.io.write.ops", rate(a.3, b.3, secs));
            }
            if let (Some(a), Some(b)) = (c.net, p.net) {
                out.put(id, "container.net.rx.bytes", rate(a.rx_bytes, b.rx_bytes, secs));
                out.put(id, "container.net.tx.bytes", rate(a.tx_bytes, b.tx_bytes, secs));
                out.put(id, "container.net.rx.drops", rate(a.rx_drops, b.rx_drops, secs));
                out.put(id, "container.net.tx.drops", rate(a.tx_drops, b.tx_drops, secs));
            }
        }
    }

    /// Names in /sys/block are whole disks; `None` when sysfs is not readable.
    fn whole_disks(&self) -> Option<BTreeSet<String>> {
        let dir = std::fs::read_dir(self.p("sys/block")).ok()?;
        Some(dir.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
    }

    /// Parent disk of a partition (sysfs: /sys/class/block/<part>/partition).
    fn disk_of(&self, name: &str) -> String {
        let class = self.p("sys/class/block").join(name);
        if class.join("partition").exists()
            && let Ok(real) = std::fs::canonicalize(&class)
            && let Some(parent) = real.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str())
        {
            return parent.to_string();
        }
        name.to_string()
    }

    fn filesystems(&self, out: &mut Out, snap: &Snapshot, cov: &mut BTreeMap<Domain, (CoverageStatus, Option<String>)>) {
        let text = read(&self.p("proc/1/mountinfo")).or_else(|_| read(&self.p("proc/self/mountinfo")));
        let Ok(text) = text else {
            cov.insert(Domain::Filesystem, (CoverageStatus::Unavailable, Some("permission_denied".into())));
            return;
        };
        let by_devno: HashMap<(u32, u32), &str> = snap.disks.iter().map(|(n, c)| ((c.major, c.minor), n.as_str())).collect();
        let mut seen: BTreeSet<(u32, u32)> = BTreeSet::new();
        let mut mounts = proc::mountinfo(&text);
        // Shortest mount point first, so a bind mount does not hide the real one.
        mounts.sort_by_key(|m| (m.mount_point.len(), m.mount_point.clone()));
        let mut n = 0usize;
        let mut failed = false;
        for m in mounts.iter().filter(|m| proc::capacity_filesystem(&m.fs_type)) {
            if !seen.insert((m.major, m.minor)) {
                continue;
            }
            if n >= self.cfg.max_filesystems {
                cov.insert(Domain::Filesystem, (CoverageStatus::Partial, Some("limit".into())));
                break;
            }
            let path = self.cfg.root.join(m.mount_point.trim_start_matches('/'));
            let Ok(v) = rustix::fs::statvfs(&path) else {
                failed = true;
                continue;
            };
            n = n.saturating_add(1);
            let frsize = v.f_frsize;
            let size = v.f_blocks.saturating_mul(frsize);
            let used = v.f_blocks.saturating_sub(v.f_bfree).saturating_mul(frsize);
            let avail = v.f_bavail.saturating_mul(frsize);
            let id = out.res(ResourceKind::Filesystem, &m.mount_point, &[("fs_type", m.fs_type.clone())]);
            out.put(id, "fs.size", Some(size as f64));
            out.put(id, "fs.used", Some(used as f64));
            out.put(id, "fs.available", Some(avail as f64));
            let denom = used.saturating_add(avail);
            out.put(id, "fs.used_ratio", (denom > 0).then(|| used as f64 / denom as f64));
            // Some filesystems (btrfs) report no inode limit.
            if v.f_files > 0 {
                let iused = v.f_files.saturating_sub(v.f_ffree);
                out.put(id, "fs.inodes.total", Some(v.f_files as f64));
                out.put(id, "fs.inodes.used", Some(iused as f64));
                out.put(id, "fs.inodes.used_ratio", Some(iused as f64 / v.f_files as f64));
            }
            if let Some(part) = by_devno.get(&(m.major, m.minor)) {
                let disk = self.disk_of(part);
                if let Some(d) = out.index.get(&(ResourceKind::BlockDevice, disk)).copied() {
                    out.relations.push(Relation {
                        from: d,
                        to: id,
                        kind: RelationKind::Backs,
                        basis: Basis::Verified,
                        method: "mount_table".into(),
                    });
                }
            }
        }
        if failed {
            cov.entry(Domain::Filesystem).or_insert((CoverageStatus::Partial, Some("permission_denied".into())));
        }
    }

    fn containers(&self, cov: &mut BTreeMap<Domain, (CoverageStatus, Option<String>)>) -> BTreeMap<(&'static str, String), ContainerRaw> {
        let base = self.p("sys/fs/cgroup");
        let v2 = base.join("cgroup.controllers").exists();
        let roots: Vec<PathBuf> = if v2 {
            vec![base.clone()]
        } else {
            ["cpu,cpuacct", "cpuacct", "cpu"].iter().map(|c| base.join(c)).filter(|p| p.is_dir()).take(1).collect()
        };
        let Some(root) = roots.first() else {
            cov.insert(Domain::Containers, (CoverageStatus::Unavailable, Some("not_supported".into())));
            return BTreeMap::new();
        };
        // Bounded breadth-first walk: containers sit at most 5 levels deep
        // (Kubernetes QoS and pod slices).
        let mut found = BTreeMap::new();
        let mut queue = VecDeque::from([(root.clone(), 0u8)]);
        let mut visited = 0usize;
        while let Some((dir, depth)) = queue.pop_front() {
            visited = visited.saturating_add(1);
            if visited > 20_000 || found.len() > self.cfg.max_containers {
                cov.insert(Domain::Containers, (CoverageStatus::Partial, Some("limit".into())));
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let path = e.path();
                let rel = path.strip_prefix(root).map(|p| format!("/{}", p.to_string_lossy())).unwrap_or_default();
                if let Some(key) = proc::container_id(&rel) {
                    let raw = if v2 { self.container_v2(&path) } else { self.container_v1(&base, &rel) };
                    found.insert(key, raw);
                } else if depth < 5 {
                    queue.push_back((path, depth.saturating_add(1)));
                }
            }
        }
        found
    }

    fn container_v2(&self, dir: &Path) -> ContainerRaw {
        use std::os::unix::fs::MetadataExt;
        let f = |n: &str| read(&dir.join(n)).ok();
        let cpu = f("cpu.stat").map(|t| proc::flat_keyed(&t)).unwrap_or_default();
        let mem = f("memory.stat").map(|t| proc::flat_keyed(&t)).unwrap_or_default();
        let events = f("memory.events").map(|t| proc::flat_keyed(&t)).unwrap_or_default();
        ContainerRaw {
            ino: std::fs::metadata(dir).map(|m| m.ino()).unwrap_or(0),
            v2: true,
            cpu_usage_us: cpu.get("usage_usec").copied(),
            periods: cpu.get("nr_periods").copied(),
            throttled: cpu.get("nr_throttled").copied(),
            throttled_us: cpu.get("throttled_usec").copied(),
            cpu_max: f("cpu.max").and_then(|t| proc::cpu_max(&t)),
            mem_current: f("memory.current").and_then(|t| t.trim().parse().ok()),
            mem_limit: f("memory.max").and_then(|t| proc::memory_limit(&t)),
            inactive_file: mem.get("inactive_file").copied(),
            oom_kill: events.get("oom_kill").copied(),
            psi_mem: f("memory.pressure").map(|t| proc::pressure(&t)).unwrap_or_default(),
            psi_cpu: f("cpu.pressure").map(|t| proc::pressure(&t)).unwrap_or_default(),
            psi_io: f("io.pressure").map(|t| proc::pressure(&t)).unwrap_or_default(),
            io: f("io.stat").map(|t| proc::io_stat(&t)),
            pids: f("pids.current").and_then(|t| t.trim().parse().ok()),
            net: self.container_net(&dir.join("cgroup.procs")),
            procs: dir.join("cgroup.procs"),
        }
    }

    fn container_v1(&self, base: &Path, rel: &str) -> ContainerRaw {
        use std::os::unix::fs::MetadataExt;
        let rel = rel.trim_start_matches('/');
        let ctl = |c: &str, n: &str| read(&base.join(c).join(rel).join(n)).ok();
        let cpu_dir = ["cpu,cpuacct", "cpuacct", "cpu"].iter().map(|c| base.join(c).join(rel)).find(|p| p.is_dir());
        let cpu_file = |n: &str| cpu_dir.as_ref().and_then(|d| read(&d.join(n)).ok());
        let cstat = cpu_file("cpu.stat").map(|t| proc::flat_keyed(&t)).unwrap_or_default();
        let mstat = ctl("memory", "memory.stat").map(|t| proc::flat_keyed(&t)).unwrap_or_default();
        let quota = cpu_file("cpu.cfs_quota_us").and_then(|t| t.trim().parse::<i64>().ok());
        let period = cpu_file("cpu.cfs_period_us").and_then(|t| t.trim().parse::<u64>().ok());
        let bytes = ctl("blkio", "blkio.throttle.io_service_bytes").map(|t| proc::blkio_v1(&t));
        let ops = ctl("blkio", "blkio.throttle.io_serviced").map(|t| proc::blkio_v1(&t));
        ContainerRaw {
            ino: cpu_dir.as_ref().and_then(|d| std::fs::metadata(d).ok()).map(|m| m.ino()).unwrap_or(0),
            v2: false,
            cpu_usage_us: cpu_file("cpuacct.usage").and_then(|t| t.trim().parse::<u64>().ok()).map(|ns| ns / 1000),
            periods: cstat.get("nr_periods").copied(),
            throttled: cstat.get("nr_throttled").copied(),
            throttled_us: cstat.get("throttled_time").map(|ns| ns / 1000),
            cpu_max: match (quota, period) {
                (Some(q), Some(p)) if q > 0 && p > 0 => Some(Some((q.unsigned_abs(), p))),
                (Some(_), Some(_)) => Some(None),
                _ => None,
            },
            mem_current: ctl("memory", "memory.usage_in_bytes").and_then(|t| t.trim().parse().ok()),
            mem_limit: ctl("memory", "memory.limit_in_bytes").and_then(|t| proc::memory_limit(&t)),
            inactive_file: mstat.get("total_inactive_file").copied(),
            oom_kill: ctl("memory", "memory.oom_control").map(|t| proc::flat_keyed(&t)).and_then(|m| m.get("oom_kill").copied()),
            psi_mem: Pressure::default(),
            psi_cpu: Pressure::default(),
            psi_io: Pressure::default(),
            io: bytes.zip(ops).map(|(b, o)| (b.0, b.1, o.0, o.1)),
            pids: ctl("pids", "pids.current").and_then(|t| t.trim().parse().ok()),
            net: cpu_dir.as_ref().and_then(|d| self.container_net(&d.join("cgroup.procs"))),
            procs: cpu_dir.as_ref().map(|d| d.join("cgroup.procs")).unwrap_or_default(),
        }
    }

    /// The container's network namespace, through one of its processes.
    fn container_net(&self, procs: &Path) -> Option<NetCounters> {
        let pid: u32 = read(procs).ok()?.lines().next()?.trim().parse().ok().filter(|p| *p > 0)?;
        let t = read(&self.p(&format!("proc/{pid}/net/dev"))).ok()?;
        let mut sum = NetCounters::default();
        for (name, c) in proc::net_dev(&t) {
            if name == "lo" {
                continue;
            }
            sum.rx_bytes = sum.rx_bytes.saturating_add(c.rx_bytes);
            sum.tx_bytes = sum.tx_bytes.saturating_add(c.tx_bytes);
            sum.rx_drops = sum.rx_drops.saturating_add(c.rx_drops);
            sum.tx_drops = sum.tx_drops.saturating_add(c.tx_drops);
        }
        Some(sum)
    }

    /// Relates the configured PostgreSQL server to this host or a container,
    /// by the postmaster's start time (refreshed every 5 minutes).
    fn link_postgres(
        &mut self,
        out: &mut Out,
        h: u16,
        btime: i64,
        containers: &BTreeMap<(&'static str, String), ContainerRaw>,
        cov: &mut BTreeMap<Domain, (CoverageStatus, Option<String>)>,
    ) {
        let Some(pg) = self.pg.clone() else {
            let why = if self.cfg.link_postgres { "connection_failed" } else { "disabled" };
            cov.insert(Domain::PostgresLink, (CoverageStatus::Unavailable, Some(why.into())));
            return;
        };
        let stale = self.pg_location.as_ref().is_none_or(|(_, at)| at.elapsed() >= Duration::from_secs(300));
        if stale {
            let loc = find_postmaster(&self.cfg.root, btime, pg.postmaster_start, containers);
            self.pg_location = Some((loc, Instant::now()));
        }
        let pid = out.res(
            ResourceKind::Postgres,
            &format!("pg:{}", pg.system_identifier),
            &[("server_version_num", pg.server_version_num.to_string())],
        );
        match self.pg_location.as_ref().map(|(l, _)| l) {
            Some(PgLocation::Process { container: Some((runtime, cid)) }) => {
                let c = out.res(
                    ResourceKind::Container,
                    &format!("{runtime}:{cid}"),
                    &[("runtime", (*runtime).to_string()), ("short_id", cid.chars().take(12).collect())],
                );
                out.relations.push(Relation {
                    from: c,
                    to: pid,
                    kind: RelationKind::Runs,
                    basis: Basis::Verified,
                    method: "postmaster_start_time+cgroup".into(),
                });
                cov.insert(Domain::PostgresLink, (CoverageStatus::Observed, None));
            }
            Some(PgLocation::Process { container: None }) => {
                out.relations.push(Relation {
                    from: h,
                    to: pid,
                    kind: RelationKind::Runs,
                    basis: Basis::Verified,
                    method: "postmaster_start_time".into(),
                });
                cov.insert(Domain::PostgresLink, (CoverageStatus::Observed, None));
            }
            Some(PgLocation::Ambiguous) => {
                cov.insert(Domain::PostgresLink, (CoverageStatus::Partial, Some("ambiguous".into())));
            }
            _ if pg.local_address => {
                out.relations.push(Relation {
                    from: h,
                    to: pid,
                    kind: RelationKind::Runs,
                    basis: Basis::Inferred,
                    method: "local_connection".into(),
                });
                cov.insert(Domain::PostgresLink, (CoverageStatus::Partial, Some("process_not_visible".into())));
            }
            _ => {
                cov.insert(Domain::PostgresLink, (CoverageStatus::Partial, Some("not_on_this_host".into())));
            }
        }
    }
}

fn container_gauges(out: &mut Out, id: u16, c: &ContainerRaw) {
    out.put(id, "container.memory.usage", c.mem_current.map(|v| v as f64));
    let ws = c.mem_current.map(|u| u.saturating_sub(c.inactive_file.unwrap_or(0)));
    out.put(id, "container.memory.working_set", ws.map(|v| v as f64));
    if let Some(Some(l)) = c.mem_limit {
        out.put(id, "container.memory.limit", Some(l as f64));
        out.put(id, "container.memory.limit_ratio", ws.filter(|_| l > 0).and_then(|w| bounded(w as f64 / l as f64)));
    }
    if let Some(Some((q, p))) = c.cpu_max {
        out.put(id, "container.cpu.limit", Some(q as f64 / p as f64));
    }
    out.put(id, "container.pids", c.pids.map(|v| v as f64));
}

fn reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::NotFound => "not_supported",
        _ => "read_error",
    }
    .into()
}

/// The postmaster: a `postgres` process whose parent is not one, started when
/// PostgreSQL says it started. A container entrypoint (initdb, a temporary
/// server) runs before it `exec`s postgres, which keeps the process's start
/// time, so the process may predate the server's own start: up to
/// `PREDATES` before, 3 seconds after (`btime` is whole seconds). Two
/// candidates are ambiguous and link nothing.
/// Seconds a postmaster process may start before PostgreSQL reports it started
/// (measured: 4 s for the official image's first start with initdb).
const PREDATES: f64 = 120.0;

fn find_postmaster(
    root: &Path,
    btime: i64,
    started: OffsetDateTime,
    containers: &BTreeMap<(&'static str, String), ContainerRaw>,
) -> PgLocation {
    let proc_dir = root.join("proc");
    let Ok(entries) = std::fs::read_dir(&proc_dir) else { return PgLocation::NotFound };
    let mut procs: HashMap<u32, proc::ProcStat> = HashMap::new();
    for e in entries.flatten().take(200_000) {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if let Ok(t) = read(&e.path().join("stat"))
            && let Some(s) = proc::proc_stat(&t)
        {
            procs.insert(pid, s);
        }
    }
    let is_pg = |c: &str| c == "postgres" || c == "postmaster";
    let target = started.unix_timestamp_nanos() as f64 / 1e9;
    let hits: Vec<u32> = procs
        .iter()
        .filter(|(_, s)| is_pg(&s.comm) && procs.get(&s.ppid).is_none_or(|p| !is_pg(&p.comm)))
        .filter(|(_, s)| (-PREDATES..=3.0).contains(&((btime as f64 + s.start_ticks as f64 / USER_HZ) - target)))
        .map(|(pid, _)| *pid)
        .collect();
    match hits.as_slice() {
        [] => PgLocation::NotFound,
        [pid] => {
            let text = read(&proc_dir.join(format!("{pid}/cgroup"))).unwrap_or_default();
            let mut candidates: BTreeSet<_> = ["cpuacct", "memory"]
                .into_iter()
                .filter_map(|controller| proc::cgroup_path(&text, controller).and_then(proc::container_id))
                .collect();
            if candidates.is_empty() {
                // Namespaced paths may omit the runtime ID. Use observed process membership.
                for (id, c) in containers {
                    if read(&c.procs).is_ok_and(|t| t.lines().any(|l| l.trim().parse() == Ok(*pid))) {
                        candidates.insert(id.clone());
                        if candidates.len() > 1 {
                            break;
                        }
                    }
                }
            }
            if candidates.len() > 1 {
                return PgLocation::Ambiguous;
            }
            let container = candidates.pop_first();
            PgLocation::Process { container }
        }
        _ => PgLocation::Ambiguous,
    }
}

/// Bounded in-memory queue: reports are idempotent, so a retried report is
/// deduplicated by the receiver. An hour at the default interval.
const QUEUE: usize = 120;

#[derive(Debug)]
pub enum Delivery {
    Sent,
    Retry(Duration),
    /// The receiver refused the report for good (logged; dropped).
    Dropped(String),
    /// Collection is not enabled for this workspace: pause.
    Disabled(String),
}

pub async fn send(client: &reqwest::Client, cfg: &CloudConfig, body: &[u8]) -> Delivery {
    let Some(token) = cfg.token() else {
        tracing::warn!(category = "infrastructure_credential_missing", "Check the token secret is mounted and readable by the collector.");
        return Delivery::Retry(Duration::from_secs(30));
    };
    let Ok(compressed) = zstd::bulk::compress(body, 3) else { return Delivery::Dropped("compression failed".into()) };
    let r = client
        .post(&cfg.endpoint)
        .bearer_auth(token)
        .header("content-type", querywake_protocol::infra::MEDIA_TYPE)
        .header("content-encoding", "zstd")
        .header("querywake-protocol", "1.5")
        .body(compressed)
        .send()
        .await;
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                category = "infrastructure_connectivity",
                reason = crate::cloud::send_error_reason(&e),
                "Check the endpoint and network from the collector. Reports will retry."
            );
            return Delivery::Retry(Duration::from_secs(15));
        }
    };
    let status = r.status().as_u16();
    let retry = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let code = r
        .bytes()
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.pointer("/error/code").and_then(|c| c.as_str()).map(str::to_string))
        .unwrap_or_default();
    match status {
        200 | 202 => Delivery::Sent,
        429 | 503 | 500 | 502 | 504 => {
            let seconds = retry.unwrap_or(15).clamp(1, 600);
            let category = if status == 429 { "infrastructure_rate_limit" } else { "infrastructure_capacity" };
            tracing::warn!(
                category,
                http_status = status,
                retry_after_seconds = seconds,
                "Allow the retry and review the sampling interval or service status if this persists."
            );
            Delivery::Retry(Duration::from_secs(seconds))
        }
        401 => Delivery::Disabled("HTTP 401: check the collector credential is active and rotate it if needed".into()),
        403 if matches!(code.as_str(), "infrastructure_disabled" | "plan_feature") => Delivery::Disabled(code),
        403 if code == "host_limit" => Delivery::Disabled("host_limit: check the workspace host allowance".into()),
        403 => Delivery::Disabled("HTTP 403: check that the database and infrastructure enrollment are active".into()),
        _ => Delivery::Dropped(format!("HTTP {status}: check the ingestion path, collector version and report limits")),
    }
}

pub async fn pg_identity(db: &querywake_postgres::PgClient) -> Option<PgIdentity> {
    let mut conn = db.acquire().await.ok()?;
    let caps = querywake_postgres::discover(&mut conn).await.ok()?;
    let e = querywake_postgres::sources::read_epoch(&mut conn, &caps).await.ok()?;
    Some(PgIdentity {
        system_identifier: e.system_identifier?.to_string(),
        postmaster_start: e.postmaster_start,
        server_version_num: e.server_version_num,
        local_address: e.server_addr.is_none_or(|a| a.is_loopback()),
    })
}

/// `querywake host`: collect every interval and upload (or print with `inspect`).
pub async fn run(
    config: &crate::config::Config,
    identity: CollectorIdentity,
    inspect: bool,
    max_reports: Option<u64>,
    stop: tokio_util::sync::CancellationToken,
) -> Result<(), String> {
    let hc = config.host.clone().unwrap_or_default();
    hc.validate()?;
    let sink = if inspect {
        None
    } else {
        let cc = config.cloud.as_ref().ok_or("host collection needs a [cloud] section (or --inspect)")?;
        Some((cc, crate::cloud::http_client(cc)?))
    };
    let db = if hc.link_postgres { config.connection().ok().and_then(|c| querywake_postgres::PgClient::new(&c).ok()) } else { None };
    let interval = hc.interval.0;
    let mut sampler = Sampler::new(hc, identity)?;
    let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pg_checked: Option<Instant> = None;
    let mut paused_until: Option<Instant> = None;
    let mut produced = 0u64;
    loop {
        tokio::select! { () = stop.cancelled() => break, _ = tick.tick() => {} }
        if let Some(db) = &db
            && pg_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(300))
        {
            sampler.set_pg_identity(pg_identity(db).await);
            pg_checked = Some(Instant::now());
        }
        let report = match sampler.collect(OffsetDateTime::now_utc()) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "host collection failed");
                continue;
            }
        };
        produced = produced.saturating_add(1);
        let body = serde_json::to_vec(&report).map_err(|e| e.to_string())?;
        match &sink {
            None => println!("{}", String::from_utf8_lossy(&body)),
            Some((cc, client)) => {
                if queue.len() >= QUEUE {
                    queue.pop_front();
                    tracing::warn!("host report queue full; dropped the oldest report");
                }
                queue.push_back(body);
                if paused_until.is_none_or(|t| Instant::now() >= t) {
                    paused_until = None;
                    while let Some(next) = queue.front() {
                        match send(client, cc, next).await {
                            Delivery::Sent => {
                                queue.pop_front();
                            }
                            Delivery::Dropped(why) => {
                                tracing::warn!(reason = %why, "host report refused; dropped");
                                queue.pop_front();
                            }
                            Delivery::Retry(after) => {
                                paused_until = Instant::now().checked_add(after.min(interval.saturating_mul(4)));
                                break;
                            }
                            Delivery::Disabled(why) => {
                                tracing::warn!(reason = %why, "host report admission refused; retrying in 15 minutes");
                                queue.clear();
                                paused_until = Instant::now().checked_add(Duration::from_secs(900));
                                break;
                            }
                        }
                    }
                }
            }
        }
        if max_reports.is_some_and(|m| produced >= m) {
            break;
        }
    }
    if let Some((cc, client)) = &sink {
        // Best effort on shutdown, bounded.
        for body in queue.iter().take(10) {
            if !matches!(send(client, cc, body).await, Delivery::Sent) {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A fake /proc: the official image's postmaster started 4 s before
    /// PostgreSQL's own start time (entrypoint, then exec), plus a backend.
    #[test]
    fn postmaster_may_predate_the_server_start_but_not_follow_it() {
        let root = std::env::temp_dir().join(format!("qw-pm-{}", std::process::id()));
        let stat = |pid: u32, comm: &str, ppid: u32, secs: u64| {
            let dir = root.join(format!("proc/{pid}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("stat"),
                format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {} 0 0\n", secs * 100),
            )
            .unwrap();
        };
        stat(10, "containerd-shim", 1, 0);
        stat(11, "postgres", 10, 1_000);
        stat(12, "postgres", 11, 1_500);
        let btime = 1_700_000_000;
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(btime + s).unwrap();
        let none = BTreeMap::new();
        assert_eq!(find_postmaster(&root, btime, at(1_004), &none), PgLocation::Process { container: None });
        assert_eq!(find_postmaster(&root, btime, at(997), &none), PgLocation::Process { container: None });
        // Started 4 s after the server claims to: another process.
        assert_eq!(find_postmaster(&root, btime, at(996), &none), PgLocation::NotFound);
        assert_eq!(find_postmaster(&root, btime, at(1_200), &none), PgLocation::NotFound);
        let p = root.join("proc/11/cgroup");
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        std::fs::write(&p, format!("1:cpuacct:/docker/{a}\n2:memory:/docker/{b}\n")).unwrap();
        assert_eq!(find_postmaster(&root, btime, at(1_004), &none), PgLocation::Ambiguous);
        std::fs::write(&p, "0::/\n").unwrap();
        let observed = root.join("cgroup.procs");
        std::fs::write(&observed, "11\n").unwrap();
        let c = ContainerRaw { procs: observed, ..Default::default() };
        let mut containers = BTreeMap::from([(("docker", a.clone()), c.clone())]);
        assert_eq!(find_postmaster(&root, btime, at(1_004), &containers), PgLocation::Process { container: Some(("docker", a)) });
        containers.insert(("docker", b), c);
        assert_eq!(find_postmaster(&root, btime, at(1_004), &containers), PgLocation::Ambiguous);
        // A second postmaster in the window: no link is claimed.
        stat(20, "postgres", 10, 1_060);
        assert_eq!(find_postmaster(&root, btime, at(1_100), &none), PgLocation::Ambiguous);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn postgres_identity_change_invalidates_a_fresh_cached_relationship() {
        let mut sampler = Sampler {
            cfg: HostConfig::default(),
            identity: CollectorIdentity { collector_id: "fixture".into(), instance_id: "fixture".into(), version: "fixture".into() },
            sequence: 0,
            host_key: "fixture".into(),
            hostname: None,
            prev: None,
            pg: None,
            pg_location: None,
        };
        let mut pg = PgIdentity {
            system_identifier: "42".into(),
            postmaster_start: OffsetDateTime::UNIX_EPOCH,
            server_version_num: 170000,
            local_address: true,
        };
        sampler.set_pg_identity(Some(pg.clone()));
        sampler.pg_location = Some((PgLocation::Process { container: None }, Instant::now()));
        sampler.set_pg_identity(Some(pg.clone()));
        assert!(sampler.pg_location.is_some());
        pg.postmaster_start += time::Duration::minutes(1);
        sampler.set_pg_identity(Some(pg));
        assert!(sampler.pg_location.is_none());
    }

    #[test]
    fn cpu_ratios_include_steal_and_skip_resets() {
        let p = CpuTimes { user: 100, nice: 0, system: 50, idle: 800, iowait: 30, irq: 5, softirq: 5, steal: 10 };
        let c = CpuTimes { user: 160, nice: 0, system: 70, idle: 880, iowait: 50, irq: 5, softirq: 5, steal: 30 };
        let r = cpu_ratios(&c, &p).unwrap();
        // total delta 200: busy = 200 - 80 idle - 20 iowait = 100.
        assert!((r[0] - 0.5).abs() < 1e-12);
        assert!((r[4] - 0.1).abs() < 1e-12);
        assert!((r[3] - 0.1).abs() < 1e-12);
        let sum: f64 = r[1..].iter().sum();
        assert!((sum - 1.0).abs() < 1e-12, "user+system+iowait+steal+irq+idle covers all time");
        assert!(cpu_ratios(&p, &c).is_none(), "a decrease is a reset, not a negative ratio");
        assert!(cpu_ratios(&p, &p).is_none(), "no elapsed ticks: no ratio");
    }

    #[test]
    fn shares_tolerate_jitter_but_not_garbage() {
        assert_eq!(share(1_030_000, 0, 1.0), Some(1.0));
        assert_eq!(share(2_000_000, 0, 1.0), None);
        assert_eq!(share(0, 10, 1.0), None);
        assert_eq!(rate(5, 10, 1.0), None);
        assert_eq!(rate(15, 10, 2.0), Some(2.5));
    }

    #[test]
    fn put_never_invents_values() {
        let mut o = Out::default();
        let h = o.res(ResourceKind::Host, "host", &[]);
        o.put(h, "host.cpu.utilization", None);
        o.put(h, "host.cpu.utilization", Some(f64::NAN));
        o.put(h, "host.cpu.utilization", Some(-0.1));
        assert!(o.samples.is_empty());
        let d = o.res(ResourceKind::BlockDevice, "sda", &[("devno", "8:0".into())]);
        assert_eq!(o.res(ResourceKind::BlockDevice, "sda", &[]), d);
        assert_eq!(o.relations.len(), 1, "children are contained by the host");
    }
}
