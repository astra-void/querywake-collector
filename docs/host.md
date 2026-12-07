# Host collector: `querywake host`

The same `querywake` binary as the PostgreSQL collector, Linux only
(`crates/collector/src/host/`). It reports with the instance's existing
collector credential, so a host belongs to exactly one database in Querywake.

## Configuration

A `[host]` section in the collector configuration enables it; the rest of the
file (`[cloud]` endpoint and token file, `[target]`) is shared.

```toml
[host]
interval = "30s"          # 10s–10m; the plan's min_interval_s is the floor
root = "/"                # "/host" in a container with the host mounted read-only
include_hostname = false  # true sends the kernel hostname
containers = true         # discover containers from the cgroup tree
per_cpu = true            # per-CPU utilization, steal, iowait
link_postgres = true      # find the postmaster and its container
max_containers = 50
max_devices = 32
max_filesystems = 32
max_interfaces = 16
```

```
querywake host -c collector.toml --inspect --count 2   # print two reports, send nothing
querywake host -c collector.toml                        # run until SIGTERM
```

## Deployment

* **On the host (preferred).** A systemd service as the same unprivileged
  user as the collector. No capabilities, no supplementary groups.
* **In a container.** `--pid=host` (to see the postmaster and containers'
  processes), `-v /:/host:ro` and `root = "/host"`. Without them the
  collector sees only its own container and says so in coverage.
  Distroless containers also need a readable machine ID. With the full host
  mount it comes from the host root. For a container-only inspection, mount
  only the machine ID file at `/etc/machine-id` read-only. Infrastructure
  upload still requires workspace enrollment and entitlement.
  Network counters come from `/proc/1/net/dev`; if PID 1's namespace is not
  readable the collector falls back to its own namespace and marks the host
  `namespaced`.

## What it reads

| Domain | Files |
|---|---|
| CPU | `/proc/stat`, `/proc/loadavg`, `/proc/pressure/cpu` |
| Memory | `/proc/meminfo`, `/proc/vmstat`, `/proc/pressure/memory` |
| Disk | `/proc/diskstats`, `/sys/block` (whole disks only; loop, ram and never-used devices skipped), `/proc/pressure/io` |
| Filesystems | `/proc/self/mountinfo`, `statvfs(2)`; local block filesystems only (no NFS, tmpfs, overlay), one per device |
| Network | `/proc/1/net/dev`, `/proc/net/snmp`, `/proc/net/sockstat`; `lo`, `veth*` and idle interfaces skipped |
| System | `/proc/uptime`, `/proc/sys/fs/file-nr`, `/proc/sys/kernel/random/boot_id`, `/etc/os-release`, `/etc/machine-id` (hashed) |
| Containers | cgroup v2: `cpu.stat`, `cpu.max`, `memory.current`, `memory.max`, `memory.stat`, `memory.events`, `*.pressure`, `io.stat`, `pids.current`; cgroup v1: `cpuacct`, `cpu`, `memory`, `blkio`, `pids` controllers |
| PostgreSQL link | `/proc/<pid>/stat` (name, parent, start time) and `/proc/<pid>/cgroup` of processes named `postgres`/`postmaster` only |

Never read: process command lines, environments, memory, open files,
`/proc/<pid>/fd`, file contents beyond the system files listed, sockets of
other processes, the Docker or containerd API.

## Correctness

* **Intervals.** Rates and ratios are computed from the previous snapshot of
  the same boot. The first report after start or boot carries gauges only
  (coverage `first_sample`).
* **Resets.** A counter that decreases, a new `boot_id` or a container whose
  cgroup directory inode changed (recreated) skips that interval for that
  resource; ingest records a `boot` or `container_restart` event.
* **Bounds.** PSI shares above 1 by up to 5 % (kernel accounting jitter) are
  clamped to 1; larger are dropped. Ratios outside 0–1 are dropped, never
  clamped silently.
* **Caps.** Containers, devices, filesystems and interfaces are capped locally;
  the server caps again by plan (host first, then what runs PostgreSQL, then
  the rest) and reports dropped samples in its response.

## PostgreSQL ↔ process ↔ container

1. The collector asks PostgreSQL for `pg_postmaster_start_time()` and
   `system_identifier` over its existing connection.
2. It scans `/proc/*/stat` for processes named `postgres` or `postmaster`
   whose parent is not also one, and converts their start time
   (`btime + starttime / USER_HZ`) to wall time.
3. Exactly one matching process, started at most 120 seconds before or 3 seconds after the reported PostgreSQL start, can yield a `runs` relation with basis `verified` and method
   `postmaster_start_time`; its container is found from `/proc/<pid>/cgroup`,
   or, inside a cgroup namespace, from the discovered containers'
   `cgroup.procs` (`postmaster_start_time+cgroup`). The allowance before the reported start covers container entrypoints that initialize the database before executing PostgreSQL.
4. Multiple candidate postmasters, conflicting controller paths or multiple retained cgroup process-list matches produce ambiguous coverage. None but a local socket
   connection → `inferred` (`local_connection`). Otherwise, no relation: the
   database is remote or hosted, and nothing is correlated.

The scan repeats every five minutes. A newly observed database identity or host boot invalidates the previous process match before the next report. Previously retained relations describe older observations.

## Delivery

Reports are zstd-compressed and POSTed with the collector's bearer token.
429 and 5xx are retried from a bounded in-memory queue (120 reports, oldest
dropped first); `403 infrastructure_disabled` or a plan refusal pauses
sending for 15 minutes; other 4xx drop the report and log why.
