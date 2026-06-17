//! Test doubles shared across the `secrets` workspace, so every phase is
//! testable without a Secure Enclave, YubiKey, or Touch ID (PLAN testing §).
//!
//! Nothing here is cryptographically suitable for production: `SeededRng` is
//! deterministic and `TestCustodian` uses a fixed key.

use secrets_core::{
    ApprovalMode, ApprovalProvider, CallerIdentity, CallerVerifier, Clock, CustodianCapabilities,
    Error, KeyCustodian, Platform, Result, Rng, SecretId, SecretName, SecretRecord, SecretStore,
    StoreCapabilities,
    crypto::{self, KEY_LEN},
};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use zeroize::Zeroizing;

// ----------------------------------------------------------------------------
// SeededRng — deterministic, NOT secure. xorshift64* over a Mutex-held seed.
// ----------------------------------------------------------------------------

pub struct SeededRng {
    state: Mutex<u64>,
}

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: Mutex::new(seed.max(1)),
        }
    }
    pub fn arc(seed: u64) -> Arc<dyn Rng> {
        Arc::new(Self::new(seed))
    }
}

impl Rng for SeededRng {
    fn fill(&self, buf: &mut [u8]) {
        let mut s = self.state.lock().unwrap();
        for chunk in buf.chunks_mut(8) {
            let mut x = *s;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *s = x;
            let bytes = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

// ----------------------------------------------------------------------------
// FakeClock — manually advanced.
// ----------------------------------------------------------------------------

#[derive(Default)]
pub struct FakeClock {
    now: AtomicU64,
}

impl FakeClock {
    pub fn new(start: u64) -> Self {
        Self {
            now: AtomicU64::new(start),
        }
    }
    /// Move the clock forward by `secs`.
    pub fn advance(&self, secs: u64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_unix(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

// ----------------------------------------------------------------------------
// InMemoryStore — a SecretStore over a HashMap.
// ----------------------------------------------------------------------------

pub const IN_MEMORY_STORE_ID: &str = "in-memory";

#[derive(Default)]
pub struct InMemoryStore {
    records: Mutex<HashMap<String, SecretRecord>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemoryStore {
    fn capabilities(&self) -> StoreCapabilities {
        StoreCapabilities {
            id: IN_MEMORY_STORE_ID,
            max_value_bytes: None,
            supports_large_files: true,
            syncable: false,
            platforms: &[Platform::MacOS, Platform::Linux],
        }
    }
    fn put(&self, record: &SecretRecord) -> Result<()> {
        self.records
            .lock()
            .unwrap()
            .insert(record.id.0.clone(), record.clone());
        Ok(())
    }
    fn get(&self, id: &SecretId) -> Result<SecretRecord> {
        self.records
            .lock()
            .unwrap()
            .get(&id.0)
            .cloned()
            .ok_or_else(|| Error::NotFound(id.0.clone()))
    }
    fn list(&self) -> Result<Vec<SecretName>> {
        Ok(self
            .records
            .lock()
            .unwrap()
            .values()
            .map(|r| r.name.clone())
            .collect())
    }
    fn delete(&self, id: &SecretId) -> Result<()> {
        if self.records.lock().unwrap().remove(&id.0).is_none() {
            return Err(Error::NotFound(id.0.clone()));
        }
        Ok(())
    }
}

// ----------------------------------------------------------------------------
// TestCustodian — software AEAD wrap under a fixed key (stands in for SE/YubiKey).
// ----------------------------------------------------------------------------

pub const TEST_CUSTODIAN_ID: &str = "test";

pub struct TestCustodian {
    key: [u8; KEY_LEN],
    rng: Arc<dyn Rng>,
}

impl TestCustodian {
    /// A custodian with a fixed default key (deterministic across runs).
    pub fn new(rng: Arc<dyn Rng>) -> Self {
        Self {
            key: [7u8; KEY_LEN],
            rng,
        }
    }
    pub fn with_key(key: [u8; KEY_LEN], rng: Arc<dyn Rng>) -> Self {
        Self { key, rng }
    }
}

impl KeyCustodian for TestCustodian {
    fn capabilities(&self) -> CustodianCapabilities {
        CustodianCapabilities {
            id: TEST_CUSTODIAN_ID,
            hardware_bound: false,
            per_access_presence: false,
            needs_device_present: false,
            platforms: &[Platform::MacOS, Platform::Linux],
        }
    }
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>> {
        crypto::seal(&self.key, dek, self.rng.as_ref())
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        crypto::open(&self.key, wrapped)
    }
}

// ----------------------------------------------------------------------------
// ScriptedApprovalProvider — programmed verdicts + a call counter, so
// never/cached/always behaviour is directly assertable (PLAN Phase 2).
// ----------------------------------------------------------------------------

pub struct ScriptedApprovalProvider {
    verdicts: Mutex<std::collections::VecDeque<bool>>,
    /// When the script is exhausted, return this verdict.
    default_verdict: bool,
    calls: AtomicUsize,
}

impl ScriptedApprovalProvider {
    pub fn new(verdicts: impl IntoIterator<Item = bool>, default_verdict: bool) -> Self {
        Self {
            verdicts: Mutex::new(verdicts.into_iter().collect()),
            default_verdict,
            calls: AtomicUsize::new(0),
        }
    }
    pub fn always_approve() -> Self {
        Self::new(std::iter::empty(), true)
    }
    pub fn always_deny() -> Self {
        Self::new(std::iter::empty(), false)
    }
    /// Number of times `require_approval` has been called.
    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ApprovalProvider for ScriptedApprovalProvider {
    fn id(&self) -> &'static str {
        "scripted"
    }
    fn require_approval(&self, _reason: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let verdict = self
            .verdicts
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(self.default_verdict);
        if verdict {
            Ok(())
        } else {
            Err(Error::ApprovalDenied)
        }
    }
}

// ----------------------------------------------------------------------------
// FakeCallerVerifier — returns a chosen identity (stands in for code-signing /
// SO_PEERCRED). Use `caller(...)` to build identities directly in tests.
// ----------------------------------------------------------------------------

pub struct FakeCallerVerifier {
    identity: CallerIdentity,
}

impl FakeCallerVerifier {
    pub fn new(identity: CallerIdentity) -> Self {
        Self { identity }
    }
}

impl CallerVerifier for FakeCallerVerifier {
    fn verify(&self, _peer: std::os::fd::BorrowedFd<'_>) -> Result<CallerIdentity> {
        Ok(self.identity.clone())
    }
}

/// Build a verified caller identity for tests.
pub fn caller(display_name: &str, code_id: &str) -> CallerIdentity {
    CallerIdentity::new(display_name, Some(code_id.to_string()))
}

/// An unverifiable caller (no code id) — always default-denied.
pub fn anonymous_caller(display_name: &str) -> CallerIdentity {
    CallerIdentity::new(display_name, None)
}

// ----------------------------------------------------------------------------
// FakeCloud — an in-memory CloudBackend for sync tests (no Apple ID / CloudKit).
// ----------------------------------------------------------------------------

#[derive(Default)]
pub struct FakeCloud {
    records: std::collections::HashMap<String, secrets_core::sync::SyncRecord>,
}

impl FakeCloud {
    pub fn new() -> Self {
        Self::default()
    }
}

impl secrets_core::sync::CloudBackend for FakeCloud {
    fn fetch_all(&self) -> Vec<secrets_core::sync::SyncRecord> {
        self.records.values().cloned().collect()
    }
    fn push(&mut self, records: &[secrets_core::sync::SyncRecord]) {
        // Upsert by name, keeping the higher revision (the server's merge view).
        for r in records {
            let keep = self
                .records
                .get(&r.name)
                .map(|cur| r.revision >= cur.revision)
                .unwrap_or(true);
            if keep {
                self.records.insert(r.name.clone(), r.clone());
            }
        }
    }
}

/// Convenience: a vault built on an in-memory store with a single test custodian,
/// using a seeded RNG — the standard fixture for crypto/store round-trip tests.
pub fn in_memory_vault(seed: u64) -> secrets_core::Vault {
    let rng = SeededRng::arc(seed);
    secrets_core::Vault::new(
        Box::new(InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .expect("vault construction")
}

/// Touch the re-exported types so the imports are all used even before Phase 2
/// wires approval into the engine.
#[doc(hidden)]
pub fn _approval_mode_smoke() -> ApprovalMode {
    ApprovalMode::default()
}
