//! The value-storage interface the daemon's [`crate::AccessEngine`] talks to.
//!
//! This abstracts *how* a secret's bytes are kept so the engine (caller auth +
//! approval) is identical regardless of the at-rest model:
//!
//! - [`Vault`](crate::Vault) — envelope encryption (DEK + custodian wrap). The
//!   on-disk bytes are ciphertext; used on Linux (passphrase custodian) and as
//!   the recovery path everywhere.
//! - [`PlaintextStore`](crate::PlaintextStore) — raw per-file values, relying on
//!   OS file permissions. Used on macOS, where the data dir is user-owned and the
//!   daemon's caller/approval checks gate the mediated path (RESEARCH §3 caveat:
//!   this does *not* protect against a same-user process reading files directly).

use crate::{Result, secret::ApprovalMode, secret::SecretName};
use zeroize::Zeroizing;

/// A named-secret store the access engine can read, write, and enumerate.
pub trait SecretBackend: Send + Sync {
    /// Return the plaintext value for `name` (decrypting if the backend encrypts).
    fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>>;
    /// Store `value` under `name` with the given approval mode.
    fn set(&self, name: &str, value: &[u8], approval_mode: ApprovalMode) -> Result<()>;
    /// The approval mode recorded for `name`.
    fn approval_mode(&self, name: &str) -> Result<ApprovalMode>;
    /// Change `name`'s approval mode without touching its value.
    fn set_approval_mode(&self, name: &str, approval_mode: ApprovalMode) -> Result<()>;
    /// All stored secret names.
    fn list(&self) -> Result<Vec<SecretName>>;
    /// Remove `name`.
    fn delete(&self, name: &str) -> Result<()>;
}
