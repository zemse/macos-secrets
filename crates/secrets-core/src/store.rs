//! The storage axis: *where* encrypted secret bytes live (RESEARCH §4.1).

use crate::{
    Platform, Result,
    secret::{SecretId, SecretName, SecretRecord},
};

/// What a storage backend can do; surfaced to UIs for per-secret backend selection.
#[derive(Debug, Clone)]
pub struct StoreCapabilities {
    /// Stable identifier, e.g. `"sandbox-file"` / `"keychain"`.
    pub id: &'static str,
    /// Max value size in bytes; `None` = effectively unbounded (large files).
    pub max_value_bytes: Option<u64>,
    pub supports_large_files: bool,
    /// Whether records can be synced (e.g. iCloud Keychain, or our encrypted blob).
    pub syncable: bool,
    pub platforms: &'static [Platform],
}

/// Holds opaque, already-encrypted [`SecretRecord`]s. Encryption is *not* this
/// trait's concern — a [`crate::KeyCustodian`] wraps the DEK and the store only
/// ever persists ciphertext.
pub trait SecretStore: Send + Sync {
    fn capabilities(&self) -> StoreCapabilities;
    fn put(&self, record: &SecretRecord) -> Result<()>;
    fn get(&self, id: &SecretId) -> Result<SecretRecord>;
    fn list(&self) -> Result<Vec<SecretName>>;
    fn delete(&self, id: &SecretId) -> Result<()>;
}
