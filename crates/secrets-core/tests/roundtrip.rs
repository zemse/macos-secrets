//! Store/custodian round-trip behaviour across the in-memory and file backends.

use secrets_core::{ApprovalMode, FileStore, Vault};
use secrets_testkit::{SeededRng, TestCustodian, in_memory_vault};

#[test]
fn set_get_roundtrip_in_memory() {
    let v = in_memory_vault(1);
    v.set("api/key", b"hunter2", ApprovalMode::Always).unwrap();
    assert_eq!(&v.get("api/key").unwrap()[..], b"hunter2");
}

#[test]
fn list_and_delete() {
    let v = in_memory_vault(2);
    v.set("a", b"1", ApprovalMode::Never).unwrap();
    v.set("b", b"2", ApprovalMode::Never).unwrap();
    let mut names: Vec<String> = v.list().unwrap().into_iter().map(|n| n.0).collect();
    names.sort();
    assert_eq!(names, vec!["a".to_string(), "b".to_string()]);

    v.delete("a").unwrap();
    assert!(v.get("a").is_err());
    assert_eq!(v.list().unwrap().len(), 1);
    assert!(v.delete("a").is_err(), "deleting a missing secret errors");
}

#[test]
fn empty_and_large_values() {
    let v = in_memory_vault(3);
    v.set("empty", b"", ApprovalMode::Never).unwrap();
    assert_eq!(&v.get("empty").unwrap()[..], b"");

    let big = vec![0xABu8; 1_000_000];
    v.set("big", &big, ApprovalMode::Never).unwrap();
    assert_eq!(&v.get("big").unwrap()[..], &big[..]);
}

#[test]
fn duplicate_name_overwrites() {
    let v = in_memory_vault(4);
    v.set("k", b"v1", ApprovalMode::Never).unwrap();
    v.set("k", b"v2", ApprovalMode::Never).unwrap();
    assert_eq!(&v.get("k").unwrap()[..], b"v2");
}

#[test]
fn file_store_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");

    let rng = SeededRng::arc(9);
    {
        let v = Vault::new(
            Box::new(FileStore::open(&path).unwrap()),
            vec![Box::new(TestCustodian::new(rng.clone()))],
            rng.clone(),
        )
        .unwrap();
        v.set("db/url", b"postgres://secret", ApprovalMode::Always)
            .unwrap();
    }

    // TestCustodian uses a fixed key, so a fresh process/seed still unwraps.
    let rng2 = SeededRng::arc(10);
    let v2 = Vault::new(
        Box::new(FileStore::open(&path).unwrap()),
        vec![Box::new(TestCustodian::new(rng2.clone()))],
        rng2,
    )
    .unwrap();
    assert_eq!(&v2.get("db/url").unwrap()[..], b"postgres://secret");
}

#[test]
fn vault_requires_a_custodian() {
    let err = Vault::new(
        Box::new(secrets_testkit::InMemoryStore::new()),
        vec![],
        SeededRng::arc(1),
    );
    assert!(err.is_err());
}
