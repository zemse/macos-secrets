//! Core data types describing a stored secret.

use serde::{Deserialize, Serialize};

/// Stable, opaque identifier for a secret.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretId(pub String);

/// A human-facing, possibly namespaced name, e.g. `prod/db/password`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Which storage backend + custodian protect a given record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendRefs {
    /// `StoreCapabilities::id` of the storage backend holding the bytes.
    pub store: String,
    /// `CustodianCapabilities::id` of the custodian wrapping the DEK.
    pub custodian: String,
}

/// An opaque, already-encrypted secret record as persisted by a [`SecretStore`].
///
/// The store never sees plaintext: `ciphertext` is AEAD output and the DEK that
/// produced it is wrapped by the record's custodian.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRecord {
    pub id: SecretId,
    pub name: SecretName,
    /// AEAD ciphertext (nonce + tag embedded per the store's on-disk format).
    pub ciphertext: Vec<u8>,
    /// The DEK for this record, wrapped by `backend_refs.custodian`.
    pub wrapped_dek: Vec<u8>,
    pub backend_refs: BackendRefs,
    pub approval_mode: ApprovalMode,
    /// On-disk format version, for migration.
    pub version: u32,
}
