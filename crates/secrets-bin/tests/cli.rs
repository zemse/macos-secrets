//! End-to-end CLI test: drives the real `secrets` binary against a fake-backed
//! `secretsd` (testkit) over a temp socket. No hardware.

use secrets_core::{AccessEngine, Policy, SystemClock, Vault};
use secrets_testkit::{
    FakeCallerVerifier, InMemoryStore, ScriptedApprovalProvider, SeededRng, TestCustodian, caller,
};
use secretsd::Daemon;
use std::{
    io::Write,
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    thread,
};

const CODE: &str = "code:in.privacytech.secrets.cli";

fn spawn_daemon() -> PathBuf {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    std::mem::forget(dir); // outlive the test process

    let rng = SeededRng::arc(1);
    let vault = Vault::new(
        Box::new(InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    let mut policy = Policy::new();
    policy.trust(CODE);
    let engine = AccessEngine::new(
        vault,
        Box::new(ScriptedApprovalProvider::always_approve()),
        policy,
        Box::new(SystemClock),
    );
    let daemon = Arc::new(Daemon::new(
        engine,
        Arc::new(FakeCallerVerifier::new(caller("secrets", CODE))),
        secrets_core::Profiles::open(sock.with_file_name("profiles.json")).unwrap(),
    ));
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = daemon.serve(listener);
    });
    sock
}

fn secrets_cmd(sock: &PathBuf) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_secrets"));
    c.env("SECRETS_SOCK", sock);
    // The in-process test daemon isn't code-signed, so skip the client→daemon
    // mutual-auth check (debug-only escape hatch; no effect in release builds).
    c.env("SECRETS_INSECURE_SKIP_DAEMON_VERIFY", "1");
    c
}

#[test]
fn cli_set_get_list_run_roundtrip() {
    let sock = spawn_daemon();

    // set (value from stdin)
    let mut set = secrets_cmd(&sock)
        .args(["set", "db/url"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    set.stdin
        .take()
        .unwrap()
        .write_all(b"postgres://secret")
        .unwrap();
    assert!(set.wait().unwrap().success());

    // get → stdout is the exact value
    let out = secrets_cmd(&sock).args(["get", "db/url"]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"postgres://secret");

    // list → contains the name
    let out = secrets_cmd(&sock).arg("list").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "db/url");

    // run -s → only the selected secret is injected as $DB_URL
    let out = secrets_cmd(&sock)
        .args([
            "run",
            "-s",
            "db/url",
            "--",
            "sh",
            "-c",
            "printf %s \"$DB_URL\"",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"postgres://secret");

    // run with no selection → nothing injected ($DB_URL empty)
    let out = secrets_cmd(&sock)
        .args(["run", "--", "sh", "-c", "printf %s \"$DB_URL\""])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"");

    // profile create + run -p injects the profile's secrets
    assert!(
        secrets_cmd(&sock)
            .args(["profile", "set", "backend", "db/url"])
            .status()
            .unwrap()
            .success()
    );
    let out = secrets_cmd(&sock)
        .args([
            "run",
            "-p",
            "backend",
            "--",
            "sh",
            "-c",
            "printf %s \"$DB_URL\"",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"postgres://secret");

    // status
    let out = secrets_cmd(&sock).arg("status").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok=true"));
}

#[test]
fn cli_reports_missing_daemon() {
    // A socket path with nothing listening → clear error, exit code 2.
    let out = Command::new(env!("CARGO_BIN_EXE_secrets"))
        .env("SECRETS_SOCK", "/nonexistent/secretsd.sock")
        .arg("status")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot reach secretsd"));
}
