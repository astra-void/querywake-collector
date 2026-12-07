//! Parsers for Linux kernel interfaces (procfs, sysfs). Pure: each takes the
//! file's text, so every rule is tested against captured kernel output.
//! Units follow the kernel documentation (Documentation/filesystems/proc.rst,
//! Documentation/admin-guide/iostats.rst, Documentation/accounting/psi.rst).
use std::collections::BTreeMap;

/// One `cpu`/`cpuN` line of /proc/stat, in USER_HZ ticks. `guest` time is
/// already included in `user`, so it is not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    pub fn total(&self) -> u64 {
        [self.user, self.nice, self.system, self.idle, self.iowait, self.irq, self.softirq, self.steal]
            .iter()
            .fold(0, |a, b| a.saturating_add(*b))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub total: Option<CpuTimes>,
    pub cpus: BTreeMap<u32, CpuTimes>,
    pub ctxt: Option<u64>,
    pub btime: Option<i64>,
    pub procs_running: Option<u64>,
    pub procs_blocked: Option<u64>,
}

fn nums(it: std::str::SplitWhitespace<'_>) -> Vec<u64> {
    it.map_while(|v| v.parse().ok()).collect()
}

pub fn stat(text: &str) -> Stat {
    let mut s = Stat::default();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(key) = it.next() else { continue };
        if let Some(rest) = key.strip_prefix("cpu") {
            let v = nums(it);
            // Fields before steal exist since 2.6.11; a shorter line is not trusted.
            if v.len() < 8 {
                continue;
            }
            let t = CpuTimes { user: v[0], nice: v[1], system: v[2], idle: v[3], iowait: v[4], irq: v[5], softirq: v[6], steal: v[7] };
            if rest.is_empty() {
                s.total = Some(t);
            } else if let Ok(n) = rest.parse() {
                s.cpus.insert(n, t);
            }
            continue;
        }
        let v = it.next().and_then(|v| v.parse::<i64>().ok());
        match key {
            "ctxt" => s.ctxt = v.and_then(|v| u64::try_from(v).ok()),
            "btime" => s.btime = v,
            "procs_running" => s.procs_running = v.and_then(|v| u64::try_from(v).ok()),
            "procs_blocked" => s.procs_blocked = v.and_then(|v| u64::try_from(v).ok()),
            _ => {}
        }
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    pub entities: u64,
}

pub fn loadavg(text: &str) -> Option<LoadAvg> {
    let mut it = text.split_whitespace();
    let one = it.next()?.parse().ok()?;
    let five = it.next()?.parse().ok()?;
    let fifteen = it.next()?.parse().ok()?;
    let entities = it.next()?.split_once('/')?.1.parse().ok()?;
    Some(LoadAvg { one, five, fifteen, entities })
}

/// `Key: value kB` lines, in bytes. Keys without a unit are counts.
pub fn meminfo(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|l| {
            let (k, rest) = l.split_once(':')?;
            let mut it = rest.split_whitespace();
            let n: u64 = it.next()?.parse().ok()?;
            let n = match it.next() {
                Some("kB") => n.checked_mul(1024)?,
                None => n,
                Some(_) => return None,
            };
            Some((k.trim().to_string(), n))
        })
        .collect()
}

/// `key value` lines (/proc/vmstat, cgroup `*.stat`, `memory.events`).
pub fn flat_keyed(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_string(), it.next()?.parse().ok()?))
        })
        .collect()
}

/// Pages scanned for reclaim: kswapd and direct. Newer kernels also export
/// totals by LRU (`pgscan_anon`, `pgscan_file`) and other scanners, which
/// would double count; older kernels split the counters per zone.
pub fn reclaim_scanned(vm: &BTreeMap<String, u64>) -> (Option<u64>, Option<u64>) {
    let sum = |prefix: &str| {
        let mut found = false;
        let v = vm.iter().filter(|(k, _)| k.starts_with(prefix) && *k != "pgscan_direct_throttle").fold(0u64, |a, (_, v)| {
            found = true;
            a.saturating_add(*v)
        });
        found.then_some(v)
    };
    (sum("pgscan_kswapd"), sum("pgscan_direct"))
}

/// Pressure stall totals in microseconds (`some`, `full`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pressure {
    pub some: Option<u64>,
    pub full: Option<u64>,
}

pub fn pressure(text: &str) -> Pressure {
    let mut p = Pressure::default();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let kind = it.next();
        let total = it.find_map(|f| f.strip_prefix("total=")).and_then(|v| v.parse().ok());
        match kind {
            Some("some") => p.some = total,
            Some("full") => p.full = total,
            _ => {}
        }
    }
    p
}

/// One /proc/diskstats line. Sectors are 512 bytes regardless of the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskCounters {
    pub major: u32,
    pub minor: u32,
    pub reads: u64,
    pub read_sectors: u64,
    pub read_ms: u64,
    pub writes: u64,
    pub write_sectors: u64,
    pub write_ms: u64,
    pub in_flight: u64,
    pub io_ms: u64,
    pub weighted_ms: u64,
}

impl DiskCounters {
    pub fn untouched(&self) -> bool {
        self.reads == 0 && self.writes == 0 && self.in_flight == 0
    }
}

pub fn diskstats(text: &str) -> BTreeMap<String, DiskCounters> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 14 {
                return None;
            }
            let n = |i: usize| f[i].parse::<u64>().ok();
            Some((
                f[2].to_string(),
                DiskCounters {
                    major: f[0].parse().ok()?,
                    minor: f[1].parse().ok()?,
                    reads: n(3)?,
                    read_sectors: n(5)?,
                    read_ms: n(6)?,
                    writes: n(7)?,
                    write_sectors: n(9)?,
                    write_ms: n(10)?,
                    in_flight: n(11)?,
                    io_ms: n(12)?,
                    weighted_ms: n(13)?,
                },
            ))
        })
        .collect()
}

/// Devices that are not storage a database uses: RAM disks, loop devices for
/// images and snaps, and never-used network block devices.
pub fn ignored_device(name: &str, c: &DiskCounters) -> bool {
    name.starts_with("loop") || name.starts_with("ram") || c.untouched()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub major: u32,
    pub minor: u32,
    pub mount_point: String,
    pub fs_type: String,
    pub source: String,
}

/// Octal escapes in mount points (`\040` for a space).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\'
            && let Some(oct) = s.get(i.saturating_add(1)..i.saturating_add(4))
            && let Ok(v) = u8::from_str_radix(oct, 8)
        {
            out.push(v);
            i = i.saturating_add(4);
            continue;
        }
        out.push(b[i]);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// /proc/self/mountinfo (fields per proc(5)).
pub fn mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|l| {
            let (pre, post) = l.split_once(" - ")?;
            let pre: Vec<&str> = pre.split_whitespace().collect();
            let mut post = post.split_whitespace();
            let (maj, min) = pre.get(2)?.split_once(':')?;
            Some(Mount {
                major: maj.parse().ok()?,
                minor: min.parse().ok()?,
                mount_point: unescape(pre.get(4)?),
                fs_type: post.next()?.to_string(),
                source: post.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// Local block filesystems a database can fill. Network filesystems are left
/// out on purpose: `statvfs` on an unresponsive server blocks indefinitely.
pub fn capacity_filesystem(fs_type: &str) -> bool {
    matches!(fs_type, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "zfs" | "f2fs" | "jfs" | "reiserfs" | "bcachefs" | "vfat" | "exfat")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

pub fn net_dev(text: &str) -> BTreeMap<String, NetCounters> {
    text.lines()
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let v: Vec<u64> = rest.split_whitespace().map_while(|x| x.parse().ok()).collect();
            if v.len() < 16 {
                return None;
            }
            Some((
                name.trim().to_string(),
                NetCounters {
                    rx_bytes: v[0],
                    rx_packets: v[1],
                    rx_errors: v[2],
                    rx_drops: v[3],
                    tx_bytes: v[8],
                    tx_packets: v[9],
                    tx_errors: v[10],
                    tx_drops: v[11],
                },
            ))
        })
        .collect()
}

/// Loopback, container veth peers and never-used tunnel devices.
pub fn ignored_interface(name: &str, c: &NetCounters) -> bool {
    name == "lo" || name.starts_with("veth") || (c.rx_packets == 0 && c.tx_packets == 0)
}

/// `Proto: names…` / `Proto: values…` pairs of /proc/net/snmp.
pub fn snmp(text: &str, proto: &str) -> BTreeMap<String, i64> {
    let lines: Vec<&str> = text.lines().filter(|l| l.split_once(':').is_some_and(|(p, _)| p == proto)).collect();
    let mut out = BTreeMap::new();
    for pair in lines.chunks(2) {
        if let [names, values] = pair {
            let names = names.split_whitespace().skip(1);
            let values = values.split_whitespace().skip(1);
            for (n, v) in names.zip(values) {
                if let Ok(v) = v.parse() {
                    out.insert(n.to_string(), v);
                }
            }
        }
    }
    out
}

pub fn sockets_used(text: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix("sockets: used ")).and_then(|v| v.trim().parse().ok())
}

/// /proc/sys/fs/file-nr: allocated, unused (always 0 since 2.6), maximum.
pub fn file_nr(text: &str) -> Option<(u64, u64)> {
    let v: Vec<u64> = text.split_whitespace().map_while(|x| x.parse().ok()).collect();
    Some((*v.first()?, *v.get(2)?))
}

pub fn uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok().filter(|v: &f64| v.is_finite() && *v >= 0.0)
}

/// PRETTY_NAME from os-release(5).
pub fn os_release(text: &str) -> Option<String> {
    let v = text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME="))?;
    let v = v.trim().trim_matches('"').trim_matches('\'');
    let v: String = v.chars().filter(|c| !c.is_control()).take(120).collect();
    (!v.is_empty()).then_some(v)
}

/// Fields of /proc/<pid>/stat this collector reads: comm, parent pid and the
/// start time in clock ticks after boot. comm may contain spaces and
/// parentheses, so it is delimited by the last `)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcStat {
    pub comm: String,
    pub ppid: u32,
    pub start_ticks: u64,
}

pub fn proc_stat(text: &str) -> Option<ProcStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open.saturating_add(1)..close)?.to_string();
    let rest: Vec<&str> = text.get(close.saturating_add(1)..)?.split_whitespace().collect();
    // rest[0] is state (field 3); ppid is field 4, starttime field 22.
    Some(ProcStat { comm, ppid: rest.get(1)?.parse().ok()?, start_ticks: rest.get(19)?.parse().ok()? })
}

/// The innermost PID of `NSpid:` in /proc/<pid>/status: the pid a process
/// has in its own PID namespace (what PostgreSQL reports as its pid).
pub fn innermost_pid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("NSpid:")).and_then(|v| v.split_whitespace().last()).and_then(|v| v.parse().ok())
}

/// Container runtime and id from a cgroup path or directory name.
/// Recognized: Docker (systemd and cgroupfs drivers), containerd/CRI, CRI-O
/// and Podman. Anything else is not called a container.
pub fn container_id(path: &str) -> Option<(&'static str, String)> {
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    for seg in path.rsplit('/') {
        let seg = seg.strip_suffix(".scope").unwrap_or(seg);
        for (prefix, runtime) in [("docker-", "docker"), ("cri-containerd-", "containerd"), ("crio-", "crio"), ("libpod-", "podman")] {
            if let Some(id) = seg.strip_prefix(prefix)
                && hex(id)
            {
                return Some((runtime, id.to_string()));
            }
        }
    }
    // cgroupfs driver: /docker/<id>, /kubepods/<qos>/pod<uid>/<id>.
    let mut parts = path.rsplit('/');
    let last = parts.next()?;
    let parent = parts.next()?;
    if hex(last) {
        if parent == "docker" {
            return Some(("docker", last.to_string()));
        }
        if path.contains("/kubepods") {
            return Some(("containerd", last.to_string()));
        }
    }
    None
}

/// cgroup v2 path of a process (`0::<path>`), or the v1 path of a controller.
pub fn cgroup_path<'a>(text: &'a str, v1_controller: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let mut it = l.splitn(3, ':');
        let (id, ctrls, path) = (it.next()?, it.next()?, it.next()?);
        ((id == "0" && ctrls.is_empty()) || ctrls.split(',').any(|c| c == v1_controller)).then_some(path)
    })
}

/// cgroup v2 `cpu.max`: (quota, period) in µs; `max` is no limit.
pub fn cpu_max(text: &str) -> Option<Option<(u64, u64)>> {
    let mut it = text.split_whitespace();
    let quota = it.next()?;
    let period: u64 = it.next()?.parse().ok()?;
    if quota == "max" {
        return Some(None);
    }
    Some(Some((quota.parse().ok()?, period)).filter(|(_, p)| *p > 0))
}

/// cgroup v2 `memory.max` / v1 `memory.limit_in_bytes`: `None` when unlimited
/// (`max`, or v1's page-aligned LONG_MAX).
pub fn memory_limit(text: &str) -> Option<Option<u64>> {
    let t = text.trim();
    if t == "max" {
        return Some(None);
    }
    let v: u64 = t.parse().ok()?;
    Some((v < (1u64 << 62)).then_some(v))
}

/// cgroup v2 io.stat, summed over devices: (rbytes, wbytes, rios, wios).
pub fn io_stat(text: &str) -> (u64, u64, u64, u64) {
    let mut s = (0u64, 0u64, 0u64, 0u64);
    for f in text.split_whitespace() {
        let Some((k, v)) = f.split_once('=') else { continue };
        let Ok(v) = v.parse::<u64>() else { continue };
        match k {
            "rbytes" => s.0 = s.0.saturating_add(v),
            "wbytes" => s.1 = s.1.saturating_add(v),
            "rios" => s.2 = s.2.saturating_add(v),
            "wios" => s.3 = s.3.saturating_add(v),
            _ => {}
        }
    }
    s
}

/// cgroup v1 blkio.throttle.io_service_bytes / io_serviced: (read, write).
pub fn blkio_v1(text: &str) -> (u64, u64) {
    let mut s = (0u64, 0u64);
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if let [_, op, v] = f.as_slice()
            && let Ok(v) = v.parse::<u64>()
        {
            match *op {
                "Read" => s.0 = s.0.saturating_add(v),
                "Write" => s.1 = s.1.saturating_add(v),
                _ => {}
            }
        }
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // Captured from a Linux 6.x arm64 Docker VM (cgroup v2), Dec 2026.
    const STAT: &str = "cpu  1208411 0 1083281 32454533 52029 0 167595 0 0 0\ncpu0 118084 0 106709 3216726 7119 0 86493 0 0 0\ncpu1 120991 0 108110 3245987 6800 0 21341 0 0 0\nintr 1 2 3\nctxt 1859012345\nbtime 1764900000\nprocesses 99\nprocs_running 3\nprocs_blocked 1\n";

    #[test]
    fn stat_reads_cpu_lines_and_counters() {
        let s = stat(STAT);
        let t = s.total.unwrap();
        assert_eq!((t.user, t.system, t.idle, t.iowait, t.softirq, t.steal), (1208411, 1083281, 32454533, 52029, 167595, 0));
        assert_eq!(s.cpus.len(), 2);
        assert_eq!(s.cpus[&1].softirq, 21341);
        assert_eq!((s.ctxt, s.btime, s.procs_running, s.procs_blocked), (Some(1859012345), Some(1764900000), Some(3), Some(1)));
        // A pre-steal kernel line is not trusted rather than read as zero steal.
        assert!(stat("cpu 1 2 3 4 5 6 7\n").total.is_none());
    }

    #[test]
    fn memory_and_vmstat() {
        let m = meminfo("MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\nHugePages_Total:       0\nCached: 10 kB\n");
        assert_eq!(m["MemTotal"], 16384000 * 1024);
        assert_eq!(m["HugePages_Total"], 0);
        let vm = flat_keyed(
            "pgfault 1105996866\npgmajfault 3007\npgscan_kswapd 848196\npgscan_direct 29069\npgscan_khugepaged 1063\npgscan_direct_throttle 5\npgscan_anon 0\npgscan_file 878328\noom_kill 0\n",
        );
        assert_eq!(reclaim_scanned(&vm), (Some(848196), Some(29069)));
        let old = flat_keyed("pgscan_kswapd_dma 1\npgscan_kswapd_normal 2\npgscan_direct_normal 3\n");
        assert_eq!(reclaim_scanned(&old), (Some(3), Some(3)));
        assert_eq!(reclaim_scanned(&flat_keyed("pgfault 1\n")), (None, None));
    }

    #[test]
    fn pressure_totals() {
        let p = pressure("some avg10=1.24 avg60=0.74 avg300=0.67 total=1557613633\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
        assert_eq!(p, Pressure { some: Some(1557613633), full: Some(0) });
        assert_eq!(pressure("some avg10=0.00 avg60=0.00 avg300=0.00 total=5\n").full, None);
    }

    #[test]
    fn diskstats_and_device_filter() {
        let d = diskstats(
            " 254       0 vda 50220 52175 3472714 150765 901252 513182 45974736 2678347 0 658606 3226572 139692 0 1120857064 119920 480100 277538\n   7       0 loop0 0 0 0 0 0 0 0 0 0 0 0\n 254      16 vdb 576 1 548832 986 0 0 0 0 0 444 986 0 0 0 0 0 0\n  43       0 nbd0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        );
        let v = d["vda"];
        assert_eq!(
            (v.major, v.reads, v.read_sectors, v.read_ms, v.writes, v.write_ms, v.io_ms, v.weighted_ms),
            (254, 50220, 3472714, 150765, 901252, 2678347, 658606, 3226572)
        );
        assert!(ignored_device("loop0", &d["loop0"]));
        assert!(ignored_device("nbd0", &d["nbd0"]));
        assert!(!ignored_device("vdb", &d["vdb"]));
    }

    #[test]
    fn mountinfo_with_escapes() {
        let m = mountinfo(
            "950 826 0:73 / / rw,relatime - overlay overlay rw,lowerdir=x\n36 35 8:1 / /var/lib/pg\\040data rw,noatime shared:1 - ext4 /dev/sda1 rw\n",
        );
        assert_eq!(m.len(), 2);
        assert_eq!((m[1].major, m[1].minor), (8, 1));
        assert_eq!(m[1].mount_point, "/var/lib/pg data");
        assert_eq!(m[1].fs_type, "ext4");
        assert!(capacity_filesystem("xfs") && !capacity_filesystem("overlay") && !capacity_filesystem("nfs4"));
    }

    #[test]
    fn network_counters() {
        let n = net_dev(
            "Inter-|   Receive |  Transmit\n face |bytes packets\n    lo:       5       1    0    0    0     0          0         0        5       1    0    0    0     0       0          0\n  eth0:     152       2    3    4    0     0          0         0       42       1    5    6    0     0       0          0\n gre0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        );
        let e = n["eth0"];
        assert_eq!((e.rx_bytes, e.rx_packets, e.rx_errors, e.rx_drops, e.tx_bytes, e.tx_errors, e.tx_drops), (152, 2, 3, 4, 42, 5, 6));
        assert!(ignored_interface("lo", &n["lo"]) && ignored_interface("gre0", &n["gre0"]) && !ignored_interface("eth0", &e));
        let t = snmp(
            "Ip: Forwarding DefaultTTL\nIp: 1 64\nTcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\nTcp: 1 200 120000 -1 10 11 0 0 7 1000 900 12 1 0 0\n",
            "Tcp",
        );
        assert_eq!((t["CurrEstab"], t["OutSegs"], t["RetransSegs"], t["MaxConn"]), (7, 900, 12, -1));
        assert_eq!(sockets_used("sockets: used 2\nTCP: inuse 0\n"), Some(2));
        assert_eq!(file_nr("2494\t0\t811746\n"), Some((2494, 811746)));
        assert_eq!(uptime("36245.97 324545.69\n"), Some(36245.97));
        assert_eq!(loadavg("0.50 0.40 0.30 2/345 6789\n").unwrap().entities, 345);
        assert_eq!(os_release("NAME=x\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n").as_deref(), Some("Ubuntu 24.04.1 LTS"));
    }

    #[test]
    fn process_identity() {
        let p = proc_stat(
            "1234 (postgres: walwriter (x)) S 1200 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 10 18446744073709551615",
        )
        .unwrap();
        assert_eq!((p.comm.as_str(), p.ppid, p.start_ticks), ("postgres: walwriter (x)", 1200, 98765));
        assert_eq!(innermost_pid("Name:\tpostgres\nNSpid:\t41231\t1\n"), Some(1));
        assert_eq!(innermost_pid("NSpid:\t77\n"), Some(77));
    }

    #[test]
    fn container_ids_from_cgroup_paths() {
        let id = "d89d3936c3639ff6405eaf8b9bc54168b834999c79e0e012905471cc48b488a2";
        assert_eq!(container_id(&format!("/system.slice/docker-{id}.scope")), Some(("docker", id.into())));
        assert_eq!(container_id(&format!("/docker/{id}")), Some(("docker", id.into())));
        assert_eq!(
            container_id(&format!("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-{id}.scope")),
            Some(("containerd", id.into()))
        );
        assert_eq!(container_id(&format!("/kubepods/burstable/pod1/{id}")), Some(("containerd", id.into())));
        assert_eq!(container_id(&format!("/machine.slice/libpod-{id}.scope/container")), Some(("podman", id.into())));
        assert_eq!(container_id("/user.slice/user-1000.slice/session-2.scope"), None);
        assert_eq!(container_id(&format!("/other/{id}")), None);
        assert_eq!(cgroup_path("12:memory:/docker/x\n0::/system.slice/a\n", "memory"), Some("/docker/x"));
        assert_eq!(cgroup_path("0::/system.slice/a\n", "memory"), Some("/system.slice/a"));
    }

    #[test]
    fn cgroup_limits() {
        assert_eq!(cpu_max("max 100000\n"), Some(None));
        assert_eq!(cpu_max("200000 100000\n"), Some(Some((200000, 100000))));
        assert_eq!(memory_limit("max\n"), Some(None));
        assert_eq!(memory_limit("9223372036854771712\n"), Some(None));
        assert_eq!(memory_limit("536870912\n"), Some(Some(536870912)));
        assert_eq!(
            io_stat("8:0 rbytes=10 wbytes=20 rios=1 wios=2 dbytes=0 dios=0\n254:0 rbytes=5 wbytes=0 rios=1 wios=0\n"),
            (15, 20, 2, 2)
        );
        assert_eq!(blkio_v1("8:0 Read 10\n8:0 Write 20\n8:0 Sync 30\nTotal 60\n"), (10, 20));
    }
}
