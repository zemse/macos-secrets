//! End-to-end transport test: a real `secretsd` over a temp Unix socket, driven
//! by a `secrets_proto::Client`. Uses testkit fakes (no hardware).

use secrets_core::{AccessEngine, Policy, SystemClock, Vault};
use secrets_proto::{Client, Request, Response};
use secrets_testkit::{
    FakeCallerVerifier, InMemoryStore, ScriptedApprovalProvider, SeededRng, TestCustodian, caller,
};
use secretsd::Daemon;
use std::{os::unix::net::UnixListener, sync::Arc, thread};

const CLI: &str = "code:in.privacytech.secrets.cli";

fn spawn_daemon() -> std::path::PathBuf {
    let dir = tempfile::tempdir().unwrap();
    // Keep the dir alive for the process by leaking it (test process is short-lived).
    let sock = dir.path().join("s.sock");
    std::mem::forget(dir);

    let rng = SeededRng::arc(1);
    let vault = Vault::new(
        Box::new(InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    let mut policy = Policy::new();
    policy.trust(CLI); // the CLI identity may manage + read everything

    let engine = AccessEngine::new(
        vault,
        Box::new(ScriptedApprovalProvider::always_approve()),
        policy,
        Box::new(SystemClock),
    );
    let verifier = Arc::new(FakeCallerVerifier::new(caller("secrets", CLI)));
    let daemon = Arc::new(Daemon::new(
        engine,
        verifier,
        secrets_core::Profiles::open(sock.with_file_name("profiles.json")).unwrap(),
    ));

    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = daemon.serve(listener);
    });
    sock
}

#[test]
fn full_crud_over_socket() {
    let sock = spawn_daemon();
    let mut client = Client::connect(&sock).unwrap();

    // Status
    match client.request(&Request::Status).unwrap() {
        Response::Status {
            protocol_version,
            ok,
        } => {
            assert!(ok);
            assert_eq!(protocol_version, secrets_proto::PROTOCOL_VERSION);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Set
    assert!(matches!(
        client
            .request(&Request::Set {
                name: "db/url".into(),
                value: b"postgres://secret".to_vec(),
                approval: secrets_proto::ApprovalMode::Always,
            })
            .unwrap(),
        Response::Ok
    ));

    // Get
    match client
        .request(&Request::Get {
            name: "db/url".into(),
        })
        .unwrap()
    {
        Response::Value(v) => assert_eq!(v, b"postgres://secret"),
        other => panic!("unexpected: {other:?}"),
    }

    // List
    match client.request(&Request::List).unwrap() {
        Response::Names(n) => assert_eq!(n, vec!["db/url".to_string()]),
        other => panic!("unexpected: {other:?}"),
    }

    // ApprovalOf reflects the stored mode; SetApproval changes it.
    match client
        .request(&Request::ApprovalOf {
            name: "db/url".into(),
        })
        .unwrap()
    {
        Response::Approval(m) => assert_eq!(m, secrets_proto::ApprovalMode::Always),
        other => panic!("unexpected: {other:?}"),
    }
    assert!(matches!(
        client
            .request(&Request::SetApproval {
                name: "db/url".into(),
                approval: secrets_proto::ApprovalMode::Never,
            })
            .unwrap(),
        Response::Ok
    ));
    match client
        .request(&Request::ApprovalOf {
            name: "db/url".into(),
        })
        .unwrap()
    {
        Response::Approval(m) => assert_eq!(m, secrets_proto::ApprovalMode::Never),
        other => panic!("unexpected: {other:?}"),
    }

    // Delete then Get → error
    assert!(matches!(
        client
            .request(&Request::Delete {
                name: "db/url".into()
            })
            .unwrap(),
        Response::Ok
    ));
    assert!(matches!(
        client
            .request(&Request::Get {
                name: "db/url".into()
            })
            .unwrap(),
        Response::Error(_)
    ));
}

#[test]
fn untrusted_caller_cannot_manage() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    std::mem::forget(dir);

    let rng = SeededRng::arc(2);
    let vault = Vault::new(
        Box::new(InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    // Empty policy → nobody is trusted.
    let engine = AccessEngine::new(
        vault,
        Box::new(ScriptedApprovalProvider::always_approve()),
        Policy::new(),
        Box::new(SystemClock),
    );
    let verifier = Arc::new(FakeCallerVerifier::new(caller(
        "stranger",
        "code:com.stranger",
    )));
    let daemon = Arc::new(Daemon::new(
        engine,
        verifier,
        secrets_core::Profiles::open(sock.with_file_name("profiles.json")).unwrap(),
    ));
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = daemon.serve(listener);
    });

    let mut client = Client::connect(&sock).unwrap();
    assert!(matches!(
        client
            .request(&Request::Set {
                name: "x".into(),
                value: b"y".to_vec(),
                approval: secrets_proto::ApprovalMode::Always,
            })
            .unwrap(),
        Response::Error(_)
    ));
}
