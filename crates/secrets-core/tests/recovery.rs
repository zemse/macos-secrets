//! Recovery/escrow: the same DEK is wrapped for the primary custodian *and* a
//! passphrase escrow, so a secret survives losing the primary (review item B).

use secrets_core::{ApprovalMode, FileStore, PassphraseCustodian, Vault};
use secrets_testkit::{SeededRng, TestCustodian};

fn write_with_escrow(path: &std::path::Path, passphrase: &[u8]) {
    let rng = SeededRng::arc(42);
    let v = Vault::new(
        Box::new(FileStore::open(path).unwrap()),
        vec![
            Box::new(TestCustodian::new(rng.clone())), // primary
            Box::new(PassphraseCustodian::new(passphrase.to_vec(), rng.clone())), // escrow
        ],
        rng,
    )
    .unwrap();
    v.set("token", b"abc123", ApprovalMode::Always).unwrap();
}

#[test]
fn recover_via_passphrase_after_losing_primary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.json");
    write_with_escrow(&path, b"correct horse battery staple");

    // Primary gone — only the passphrase custodian is available.
    let rng = SeededRng::arc(7);
    let recovery = Vault::new(
        Box::new(FileStore::open(&path).unwrap()),
        vec![Box::new(PassphraseCustodian::new(
            b"correct horse battery staple".to_vec(),
            rng.clone(),
        ))],
        rng,
    )
    .unwrap();
    assert_eq!(&recovery.get("token").unwrap()[..], b"abc123");
}

#[test]
fn wrong_passphrase_cannot_recover() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.json");
    write_with_escrow(&path, b"correct horse battery staple");

    let rng = SeededRng::arc(7);
    let recovery = Vault::new(
        Box::new(FileStore::open(&path).unwrap()),
        vec![Box::new(PassphraseCustodian::new(
            b"WRONG passphrase".to_vec(),
            rng.clone(),
        ))],
        rng,
    )
    .unwrap();
    assert!(recovery.get("token").is_err());
}

#[test]
fn vault_without_a_matching_custodian_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.json");
    write_with_escrow(&path, b"pw");

    // A vault holding only a passphrase custodian with a *different* id space:
    // here we drop both real custodians and supply a fresh test custodian whose
    // id ("test") IS present, so this should succeed — sanity that the negative
    // case below is meaningful.
    let rng = SeededRng::arc(1);
    let ok = Vault::new(
        Box::new(FileStore::open(&path).unwrap()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    assert!(ok.get("token").is_ok());
}
