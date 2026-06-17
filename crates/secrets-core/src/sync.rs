//! Sync engine (Phase 8, RESEARCH §9). Only *client-side-encrypted* blobs leave
//! the device, and **device-bound (Secure Enclave) DEK wraps are never synced**
//! (key-separation invariant) — a peer device re-wraps with its own custodian.
//!
//! This module is the platform-agnostic merge/conflict logic plus a
//! [`CloudBackend`] seam; the CloudKit private-DB + iCloud-Keychain FFI is the
//! macOS piece (deferred, `objc2-cloudkit`).

use std::collections::BTreeMap;

/// A record as it travels through the cloud: encrypted payload + only the
/// *syncable* DEK wraps, with a revision + timestamp for merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRecord {
    pub name: String,
    pub ciphertext: Vec<u8>,
    /// Wraps for syncable custodians only (e.g. passphrase); device-bound ones excluded.
    pub wraps: BTreeMap<String, Vec<u8>>,
    pub revision: u64,
    pub updated_at: u64,
    pub deleted: bool,
}

/// The cloud store (CloudKit private DB). Real impl is macOS-only.
pub trait CloudBackend {
    fn fetch_all(&self) -> Vec<SyncRecord>;
    fn push(&mut self, records: &[SyncRecord]);
}

/// Build a syncable record, dropping any wrap whose custodian isn't in
/// `syncable_custodians` (key-separation: SE/device-bound wraps stay local).
pub fn to_syncable(
    name: &str,
    ciphertext: Vec<u8>,
    all_wraps: impl IntoIterator<Item = (String, Vec<u8>)>,
    syncable_custodians: &[&str],
    revision: u64,
    updated_at: u64,
) -> SyncRecord {
    let wraps = all_wraps
        .into_iter()
        .filter(|(id, _)| syncable_custodians.contains(&id.as_str()))
        .collect();
    SyncRecord {
        name: name.to_string(),
        ciphertext,
        wraps,
        revision,
        updated_at,
        deleted: false,
    }
}

/// Result of merging two record sets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Merged {
    pub records: Vec<SyncRecord>,
    /// Names where both sides advanced concurrently (same revision, different content).
    pub conflicts: Vec<String>,
}

/// Merge `local` and `remote` by last-writer-wins on `(revision, updated_at)`,
/// with a deterministic tiebreak (local wins ties). A *conflict* is recorded
/// when both sides have the same revision but different ciphertext — the winner
/// is still chosen deterministically so the two devices converge.
pub fn merge(local: &[SyncRecord], remote: &[SyncRecord]) -> Merged {
    let mut sides: BTreeMap<&str, (Option<&SyncRecord>, Option<&SyncRecord>)> = BTreeMap::new();
    for r in local {
        sides.entry(&r.name).or_default().0 = Some(r);
    }
    for r in remote {
        sides.entry(&r.name).or_default().1 = Some(r);
    }

    let mut out = Merged::default();
    for (name, (l, r)) in sides {
        let winner = match (l, r) {
            (Some(l), None) => l.clone(),
            (None, Some(r)) => r.clone(),
            (Some(l), Some(r)) => {
                if l.revision == r.revision && l.ciphertext != r.ciphertext {
                    out.conflicts.push(name.to_string());
                }
                if (l.revision, l.updated_at) >= (r.revision, r.updated_at) {
                    l.clone()
                } else {
                    r.clone()
                }
            }
            (None, None) => continue,
        };
        out.records.push(winner);
    }
    out
}

/// One sync round for `local`: pull remote, merge, push the merged set back.
/// Returns the merged set (the device's new local state).
pub fn sync_once(local: &[SyncRecord], cloud: &mut dyn CloudBackend) -> Merged {
    let remote = cloud.fetch_all();
    let merged = merge(local, &remote);
    cloud.push(&merged.records);
    merged
}
