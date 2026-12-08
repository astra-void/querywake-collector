//! `querywake probe` exit status and categories that need no database.
#![allow(clippy::unwrap_used)]

use std::process::Command;

#[test]
fn an_unreadable_ca_file_is_reported_as_tls() {
    let dir = std::env::temp_dir().join(format!("qw-probe-exit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("c.toml");
    std::fs::write(
        &cfg,
        "collector_id = \"probe-test\"\n[target]\nname = \"t\"\nurl_env = \"QW_PROBE_URL\"\ntls_mode = \"verify-full\"\n\
         tls_root_cert = \"/nonexistent/querywake-ca.pem\"\nconnect_timeout = \"2s\"\n[output]\npath = \"/dev/null\"\n",
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_querywake"))
        .args(["probe", "-c", cfg.to_str().unwrap()])
        .env("QW_PROBE_URL", "postgres://monitor:pw@127.0.0.1:1/app")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("postgres_tls") && !err.contains("postgres_connectivity"), "{err}");
    assert!(err.contains("tls_root_cert"), "the next action names the file setting: {err}");
}
