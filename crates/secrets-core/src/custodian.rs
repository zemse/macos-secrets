//! The protection axis: holds non-exportable key material and wraps/unwraps the
//! Data Encryption Key without ever releasing it (RESEARCH §4.1).

use crate::{Platform, Result};
use zeroize::Zeroizing;

/// What a custodian can do; surfaced to UIs for per-secret custodian selection.
#[derive(Debug, Clone)]
pub struct CustodianCapabilities {
    /// Stable identifier, e.g. `"secure-enclave"` / `"yubikey"` / `"passphrase"`.
    pub id: &'static str,
    /// Key material never leaves hardware (Secure Enclave, YubiKey).
    pub hardware_bound: bool,
    /// Each use can be gated on fresh user presence.
    pub per_access_presence: bool,
    /// Requires a token/enclave to be physically present to operate.
    pub needs_device_present: bool,
    pub platforms: &'static [Platform],
}

/// Wraps/unwraps a Data Encryption Key. Implementors: Secure Enclave, YubiKey,
/// passphrase (software); later AWS KMS, TPM, Ledger (TASKS.md).
///
/// `unwrap` may trigger a hardware presence check (e.g. a YubiKey touch); the
/// returned DEK is wrapped in [`Zeroizing`] so it is scrubbed on drop.
pub trait KeyCustodian: Send + Sync {
    fn capabilities(&self) -> CustodianCapabilities;
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>>;
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}
