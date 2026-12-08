# Querywake Collector

A read-only Rust collector for PostgreSQL 14–19. It samples PostgreSQL
statistics, converts cumulative counters into intervals, and writes versioned
NDJSON locally or sends it to [Querywake](https://querywake.dev/).

Query text and object names are off by default. The database connection
string stays on the collector host. The collector uses a dedicated
`pg_monitor` login and read-only sessions. It does not run `EXPLAIN`.

## Install

Download the Linux x86-64 or ARM64 archive and its checksum from
[GitHub Releases](https://github.com/astra-void/querywake-collector/releases).
Verify the archive with `sha256sum -c <archive>.sha256` before extracting it.

To build from source, use Rust 1.98 and a C toolchain:

```sh
cargo build --release --locked -p querywake-collector
./target/release/querywake --help
```

For a container, run `docker build -t querywake-collector .` from the repository
root. The container runs as UID 65532. Mount the config and credentials read-only
under `/etc/querywake` and grant that UID read access. Use a writable volume for
`/var/lib/querywake/spool`.

## Set up PostgreSQL

The database administrator must preload `pg_stat_statements` and restart
PostgreSQL if the preload setting changes. In the database to monitor, run this
once as an administrator in `psql`:

```sql
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE ROLE querywake LOGIN CONNECTION LIMIT 5;
GRANT pg_monitor TO querywake;
\password querywake
```

Make the direct connection string available to the collector through
`QUERYWAKE_DATABASE_URL` or a permissions-restricted file using `target.url_file`.
Use `tls_mode = "verify-full"` and configure `target.tls_root_cert` if the server
uses a private CA.

For Querywake Cloud, use the config from the database setup screen. The
[example config](infrastructure/collector/collector.example.toml) shows the
expected fields. Keep the collector token in its own file readable only by the
collector user.

For local collection, use the following minimal `collector.toml`:

```toml
collector_id = "db-host-1"

[target]
name = "primary"
url_env = "QUERYWAKE_DATABASE_URL"
tls_mode = "verify-full"

[output]
path = "telemetry.ndjson"
```

```sh
querywake probe -c collector.toml
querywake collect -c collector.toml
querywake validate telemetry.ndjson
```

`querywake probe` connects once, checks PostgreSQL and prints JSON. Its exit
status says whether collection can work as configured:

| Exit | Meaning |
|---|---|
| 0 | Ready: `"diagnostics"` is empty. |
| 1 | Could not connect or check. The last log line names the category, for example `postgres_authentication`, `postgres_tls` (including an unreadable `tls_root_cert` file) or `postgres_connectivity`. |
| 2 | Command-line usage error. |
| 3 | Connected, but `"diagnostics"` lists problems to fix: `unsupported_postgres_version` (PostgreSQL older than 14), `extension_missing`, `extension_not_loaded`, `extension_unverified` or `monitoring_role`. |

With a `[cloud]` section, a running `collect` rewrites `status.json` in
`cloud.spool_dir` every 30 seconds. `querywake status -c collector.toml`
prints it as JSON. Run it as the collector's user. The output holds no connection string, token,
endpoint, host, database or collector name and no query text, so it can be
sent to support. It shows the last collection, the last accepted batch, the
backlog, the last upload error and, while the uploader waits out a backoff
(up to `cloud.max_backoff`, 300 s by default) or a credential pause,
`next_upload_at`.

| Exit | Meaning |
|---|---|
| 0 | Healthy: `"problems"` is empty. |
| 1 | No readable status: the collector was not started with this configuration, or it has no `[cloud]` section. |
| 3 | `"problems"` lists `collector_not_running`, `postgres_disconnected`, `no_recent_collection`, `upload_failing`, `telemetry_dropped` or `spool_nearly_full`. |

`collect` also logs a `credential_file_permissions` warning when the database
URL file or token file is readable by other users. Make those files mode 0600,
owned by the collector's user.

Use `querywake plan capture --help` and `querywake logs --help` for opt-in
passive collection from PostgreSQL JSON logs.

## Optional: host, containers and application logs

These are opt-in and Linux only. Querywake Cloud does not accept host or log
telemetry for workspaces yet; use `--inspect` to see what would be sent.

- `querywake host` reports host and container CPU, memory, disk, filesystem and
  network metrics from `/proc` and cgroups, and links PostgreSQL to the process
  and container it runs in. Enable it with a `[host]` section. See
  [docs/host.md](docs/host.md).
- `querywake log-forward` forwards application, journal, container or syslog
  records you export to files. See `querywake log-forward --help`.

## Tests

```sh
bash infrastructure/docker/gen-certs.sh
cargo test --workspace --locked
```

The certificate script generates local test fixtures. The collector's
credential-leakage integration tests additionally require PostgreSQL test
instances and are ignored by the default test command.

## License

Copyright 2026 Aspect Studio. Licensed under the [Apache License, Version 2.0](LICENSE).
