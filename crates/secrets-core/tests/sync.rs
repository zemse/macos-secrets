//! Sync engine: key-separation, LWW merge + conflict detection, and two-device
//! convergence over a FakeCloud (no Apple ID / CloudKit).

use secrets_core::sync::{self, SyncRecord};
use secrets_testkit::FakeCloud;
use std::collections::BTreeMap;

fn rec(name: &str, ct: &[u8], rev: u64, at: u64) -> SyncRecord {
    SyncRecord {
        name: name.into(),
        ciphertext: ct.to_vec(),
        wraps: BTreeMap::new(),
        revision: rev,
        updated_at: at,
        deleted: false,
    }
}

#[test]
fn key_separation_strips_device_bound_wraps() {
    let wraps = [
        ("secure-enclave".to_string(), vec![1, 2, 3]), // device-bound → must drop
        ("passphrase".to_string(), vec![4, 5, 6]),     // syncable → keep
    ];
    let s = sync::to_syncable("db", vec![9], wraps, &["passphrase"], 1, 100);
    assert!(s.wraps.contains_key("passphrase"));
    assert!(
        !s.wraps.contains_key("secure-enclave"),
        "SE wrap must never sync"
    );
}

#[test]
fn merge_takes_one_sided_and_newer_revisions() {
    let local = [rec("a", b"1", 1, 10), rec("b", b"L", 2, 20)];
    let remote = [rec("b", b"R", 1, 99), rec("c", b"3", 1, 10)];
    let m = sync::merge(&local, &remote);
    let by: BTreeMap<_, _> = m.records.iter().map(|r| (r.name.as_str(), r)).collect();
    assert_eq!(by["a"].ciphertext, b"1"); // only local
    assert_eq!(by["c"].ciphertext, b"3"); // only remote
    assert_eq!(by["b"].ciphertext, b"L"); // higher revision wins over newer time
    assert!(m.conflicts.is_empty());
}

#[test]
fn same_revision_different_content_is_a_conflict() {
    let local = [rec("x", b"LEFT", 3, 50)];
    let remote = [rec("x", b"RIGHT", 3, 40)];
    let m = sync::merge(&local, &remote);
    assert_eq!(m.conflicts, vec!["x".to_string()]);
    // deterministic winner (local on the (rev,time) tie-or-greater)
    assert_eq!(m.records[0].ciphertext, b"LEFT");
}

#[test]
fn two_devices_converge() {
    let mut cloud = FakeCloud::new();

    // Device A creates a secret and syncs.
    let a = [rec("token", b"v1", 1, 100)];
    let a_state = sync::sync_once(&a, &mut cloud).records;
    assert_eq!(a_state.len(), 1);

    // Device B syncs (empty) → pulls A's record.
    let b_state = sync::sync_once(&[], &mut cloud).records;
    assert_eq!(b_state[0].ciphertext, b"v1");

    // Device B edits (revision bump) and syncs.
    let b_edit = [rec("token", b"v2", 2, 200)];
    sync::sync_once(&b_edit, &mut cloud);

    // Device A syncs again → converges on v2.
    let a_again = sync::sync_once(&a_state, &mut cloud).records;
    assert_eq!(a_again[0].ciphertext, b"v2");
}
