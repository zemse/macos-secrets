//! On-disk format migration: an older version upgrades cleanly; a newer one is
//! rejected rather than guessed.

use secrets_core::{ApprovalMode, FileStore, SecretId, SecretStore, Vault};
use secrets_testkit::{SeededRng, TestCustodian};
use std::fs;

fn seed_v1_store(path: &std::path::Path) {
    let rng = SeededRng::arc(1);
    let v = Vault::new(
        Box::new(FileStore::open(path).unwrap()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    v.set("k", b"v", ApprovalMode::Never).unwrap();
}

#[test]
fn v0_store_upgrades_to_current_and_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.json");
    seed_v1_store(&path);

    // Downgrade the on-disk version header to 0.
    let content = fs::read_to_string(&path).unwrap();
    let downgraded = content.replacen("\"version\": 1", "\"version\": 0", 1);
    assert_ne!(
        content, downgraded,
        "expected to rewrite the version header"
    );
    fs::write(&path, &downgraded).unwrap();

    // Reopen → migrate in memory; a write persists the upgraded header.
    let store = FileStore::open(&path).unwrap();
    let rec = store.get(&SecretId("k".into())).unwrap();
    store.put(&rec).unwrap();
    let after = fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("\"version\": 1"),
        "header upgraded to current"
    );

    // Data still decrypts after migration.
    let rng = SeededRng::arc(2);
    let v = Vault::new(
        Box::new(FileStore::open(&path).unwrap()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    assert_eq!(&v.get("k").unwrap()[..], b"v");
}

#[test]
fn future_version_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.json");
    seed_v1_store(&path);

    let content = fs::read_to_string(&path).unwrap();
    let bumped = content.replacen("\"version\": 1", "\"version\": 99", 1);
    fs::write(&path, &bumped).unwrap();

    assert!(
        FileStore::open(&path).is_err(),
        "a store newer than we understand must be refused, not guessed"
    );
}
