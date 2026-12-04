//! Runs the real `querywake` binary and verifies that credentials and
//! synthetic secrets never appear in logs (even at TRACE) or exported data.
//! Requires the infrastructure/docker containers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use sqlx::Connection;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_querywake");
const MONITOR_PW: &str = "qw-fixture-monitor-pw";

fn tmp(name: &str) -> std::path::PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let d = std::env::temp_dir().join(format!("qw-leak-{n}"));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn write_config(path: &std::path::Path, out: &std::path::Path) {
    std::fs::write(
        path,
        format!(
            "collector_id = \"leak-test\"\n[target]\nname = \"leak\"\nurl_env = \"QW_LEAK_URL\"\ntls_mode = \"disable\"\nconnect_timeout = \"2s\"\n\
             [sampling]\nstatements = {{ interval = \"1s\" }}\nactivity = {{ interval = \"1s\" }}\nlocks = {{ interval = \"1s\" }}\n\
             database = {{ interval = \"1s\" }}\nrelations = {{ interval = \"1s\" }}\n\
             [privacy]\ncollect_query_text = true\n[output]\npath = \"{}\"\n",
            out.display()
        ),
    )
    .unwrap();
}

fn run(args: &[&str], url: &str) -> (String, String) {
    let o = Command::new(BIN).args(args).env("QW_LEAK_URL", url).env("QUERYWAKE_LOG", "trace").output().expect("run binary");
    (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
#[ignore = "requires infrastructure/docker containers"]
fn failed_connections_do_not_leak_passwords() {
    let cfg = tmp("c.toml");
    write_config(&cfg, &tmp("o.ndjson"));
    let secret = "QW-SYNTHETIC-PW-7f3a9c";
    for url in [
        format!("postgres://querywake:{secret}@127.0.0.1:55414/appdb"), // wrong password
        format!("postgres://querywake:{secret}@127.0.0.1:1/appdb"),     // refused
        format!("postgres://querywake:{secret}@no-such-host.invalid:5432/appdb"),
        format!("postgres://querywake:{secret}@[::1/appdb"), // unparsable
    ] {
        let (out, err) = run(&["probe", "-c", cfg.to_str().unwrap()], &url);
        assert!(!out.contains(secret) && !err.contains(secret), "leak for {url}:\n{err}");
        assert!(!err.contains("QW-SYNTHETIC"), "partial leak:\n{err}");
    }
}

#[tokio::test]
#[ignore = "requires infrastructure/docker containers"]
async fn collection_output_contains_no_secrets() {
    let out = tmp("o.ndjson");
    let cfg = tmp("c.toml");
    write_config(&cfg, &out);
    let url = format!("postgres://querywake:{MONITOR_PW}@127.0.0.1:55417/appdb");
    // Synthetic secrets placed where pg_stat_statements keeps raw text:
    // utility statements, comments and string literals.
    let secrets = ["QWSECRETalpha91", "QWSECRETbeta27", "QWSECRETgamma44", "QWSECRETdelta03"];
    let collector = std::thread::spawn({
        let cfg = cfg.clone();
        let url = url.clone();
        move || run(&["collect", "-c", cfg.to_str().unwrap(), "--duration-secs", "6"], &url)
    });
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let mut app =
        sqlx::postgres::PgConnection::connect("postgres://postgres:qw-fixture-superuser-pw@127.0.0.1:55417/appdb?sslmode=disable")
            .await
            .unwrap();
    let role = format!("qw_tmp_{}", std::process::id());
    for _ in 0..3 {
        sqlx::query(sqlx::AssertSqlSafe(format!("set application_name = '{}'", secrets[0]))).execute(&mut app).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("/* {} */ select 1", secrets[1]))).execute(&mut app).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("select '{}'::text", secrets[2]))).execute(&mut app).await.unwrap();
    }
    sqlx::query(sqlx::AssertSqlSafe(format!("create role {role} password '{}'", secrets[3]))).execute(&mut app).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("drop role {role}"))).execute(&mut app).await.unwrap();
    // Keep the session (with the secret application_name) open during sampling.
    tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
    let (stdout, stderr) = collector.join().unwrap();
    let data = std::fs::read_to_string(&out).unwrap();
    assert!(data.lines().count() > 5, "collector produced output");
    // Sanity: the secrets are really in pg_stat_statements (raw text).
    let (n,): (i64,) =
        sqlx::query_as("select count(*) from pg_stat_statements where query like '%QWSECRET%'").fetch_one(&mut app).await.unwrap();
    assert!(n >= 2, "fixture secrets must exist server-side for this test to be meaningful");
    for s in secrets.iter().chain([MONITOR_PW, "qw-fixture-superuser-pw"].iter()) {
        assert!(!data.contains(s), "secret {s} leaked into export");
        assert!(!stderr.contains(s), "secret {s} leaked into logs");
        assert!(!stdout.contains(s), "secret {s} leaked into stdout");
    }
    // Opt-in text is present and sanitized (proves the path was exercised).
    assert!(data.contains("\"state\":\"sanitized\""), "sanitized text expected");
}
