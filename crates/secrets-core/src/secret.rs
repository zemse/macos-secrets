//! Core data types describing a stored secret.

use serde::{Deserialize, Serialize};

/// Stable, opaque identifier for a secret.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretId(pub String);

/// A human-facing, possibly namespaced name, e.g. `prod/db/password`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretName(pub String);

/// How aggressively a fresh user-presence approval is required to *use* a secret,
/// layered on top of caller identity (RESEARCH §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ApprovalMode {
    /// Caller-identity check only; no presence prompt.
    Never,
    /// One approval, then a reuse window of `seconds`; re-prompt after it lapses.
    Cached { seconds: u64 },
    /// Fresh presence prompt on *every* access — the high-assurance default.
    #[default]
    Always,
}

/// One copy of a record's Data Encryption Key, wrapped by a particular custodian.
///
/// A record carries one entry per custodian that can unlock it — typically the
/// primary (Secure Enclave / YubiKey) **plus** a passphrase-escrow entry, so the
/// secret is recoverable if the primary device/key is lost (RESEARCH §4, review
/// item B). Each entry wraps the *same* DEK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedDek {
    /// `CustodianCapabilities::id` of the custodian that produced `blob`.
    pub custodian_id: String,
    /// Opaque wrapped-DEK blob, meaningful only to that custodian.
    pub blob: Vec<u8>,
}

/// An opaque, already-encrypted secret record as persisted by a [`SecretStore`].
///
/// The store never sees plaintext: `ciphertext` is AEAD output and every entry in
/// `wrapped_deks` is the DEK wrapped by some custodian.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRecord {
    pub id: SecretId,
    pub name: SecretName,
    /// AEAD ciphertext of the secret value (`nonce || ct || tag`).
    pub ciphertext: Vec<u8>,
    /// The DEK, wrapped once per custodian that may unlock this record.
    pub wrapped_deks: Vec<WrappedDek>,
    /// `StoreCapabilities::id` of the storage backend holding this record.
    pub store_id: String,
    pub approval_mode: ApprovalMode,
    /// On-disk format version, for migration.
    pub version: u32,
}

impl SecretRecord {
    /// The wrapped-DEK entry for a given custodian, if present.
    pub fn wrapped_for(&self, custodian_id: &str) -> Option<&WrappedDek> {
        self.wrapped_deks
            .iter()
            .find(|w| w.custodian_id == custodian_id)
    }
}
