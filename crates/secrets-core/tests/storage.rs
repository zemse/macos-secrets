//! Per-file storage backends: encrypted `PerFileStore` and plaintext `PlaintextStore`.

use secrets_core::{ApprovalMode, PerFileStore, PlaintextStore, SecretBackend, Vault, paths};
use secrets_testkit::{SeededRng, TestCustodian};

fn per_file_vault(dir: &std::path::Path, seed: u64) -> Vault {
    let rng = SeededRng::arc(seed);
    Vault::new(
        Box::new(PerFileStore::open(dir).unwrap()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap()
}

#[test]
fn per_file_roundtrip_list_delete() {
    let dir = tempfile::tempdir().unwrap();
    let v = per_file_vault(dir.path(), 1);

    v.set("db/url", b"postgres://secret", ApprovalMode::Always)
        .unwrap();
    v.set("api/key", b"hunter2", ApprovalMode::Never).unwrap();
    assert_eq!(&v.get("db/url").unwrap()[..], b"postgres://secret");

    let names: Vec<String> = v.list().unwrap().into_iter().map(|n| n.0).collect();
    assert_eq!(names, vec!["api/key".to_string(), "db/url".to_string()]);

    v.delete("db/url").unwrap();
    assert!(v.get("db/url").is_err());
    assert!(v.delete("db/url").is_err());
    assert_eq!(v.list().unwrap().len(), 1);
}

#[test]
fn per_file_one_file_per_secret_and_encrypted() {
    let dir = tempfile::tempdir().unwrap();
    let v = per_file_vault(dir.path(), 2);
    v.set("a/b", b"plaintextvalue", ApprovalMode::Never)
        .unwrap();

    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files, vec![format!("{}.json", paths::encode("a/b"))]);

    // The record file must not contain the plaintext value.
    let bytes = std::fs::read(dir.path().join(&files[0])).unwrap();
    assert!(
        !String::from_utf8_lossy(&bytes).contains("plaintextvalue"),
        "value must be encrypted at rest"
    );
}

#[test]
fn per_file_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    per_file_vault(dir.path(), 3)
        .set("k", b"v", ApprovalMode::Always)
        .unwrap();
    assert_eq!(&per_file_vault(dir.path(), 4).get("k").unwrap()[..], b"v");
}

#[test]
fn plaintext_roundtrip_list_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = PlaintextStore::open(dir.path()).unwrap();

    s.set("db/url", b"postgres://localhost/db", ApprovalMode::Always)
        .unwrap();
    s.set("api/key", b"sk-123", ApprovalMode::Never).unwrap();
    assert_eq!(&s.get("db/url").unwrap()[..], b"postgres://localhost/db");
    assert_eq!(s.approval_mode("db/url").unwrap(), ApprovalMode::Always);
    assert_eq!(s.approval_mode("api/key").unwrap(), ApprovalMode::Never);

    let names: Vec<String> = s.list().unwrap().into_iter().map(|n| n.0).collect();
    assert_eq!(names, vec!["api/key".to_string(), "db/url".to_string()]);

    s.delete("db/url").unwrap();
    assert!(s.get("db/url").is_err());
    assert!(s.delete("db/url").is_err());
    assert_eq!(s.list().unwrap().len(), 1);
}

#[test]
fn plaintext_value_file_is_the_raw_value() {
    let dir = tempfile::tempdir().unwrap();
    let s = PlaintextStore::open(dir.path()).unwrap();
    s.set("db/url", b"postgres://localhost/db", ApprovalMode::Always)
        .unwrap();

    // The on-disk value file is the verbatim value (catable), not a record.
    let value_file = dir.path().join(paths::encode("db/url"));
    assert_eq!(
        std::fs::read(value_file).unwrap(),
        b"postgres://localhost/db"
    );
}

#[test]
fn plaintext_missing_secret_errors() {
    let dir = tempfile::tempdir().unwrap();
    let s = PlaintextStore::open(dir.path()).unwrap();
    assert!(s.get("nope").is_err());
    assert!(s.approval_mode("nope").is_err());
}
