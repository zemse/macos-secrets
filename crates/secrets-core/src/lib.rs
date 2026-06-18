//! `secrets-core` — platform-agnostic core for the `secrets` manager.
//!
//! Three orthogonal axes (RESEARCH §4.1, §5.1); a protected secret is one point
//! on each:
//! - [`SecretStore`] — *where* the encrypted bytes live (storage).
//! - [`KeyCustodian`] — *what* protects the DEK / signs, without releasing key
//!   material (protection).
//! - [`ApprovalProvider`] — *who* approved this access (presence).
//!
//! [`Vault`] is the engine that ties a store + custodians together with
//! envelope encryption. Concrete cross-platform backends live here too
//! ([`FileStore`], [`PassphraseCustodian`]); OS-specific ones (Secure Enclave,
//! Keychain, YubiKey) live in `secrets-platform`.
//!
//! This crate carries **no platform `cfg`** and compiles on every target.

mod access;
mod approval;
mod backend;
mod caller;
pub mod clock;
pub mod crypto;
mod custodian;
mod error;
pub mod file_store;
mod fsutil;
pub mod gpg;
mod passphrase;
pub mod paths;
pub mod per_file_store;
mod plaintext_store;
mod policy;
pub mod profile;
pub mod rng;
mod secret;
mod store;
pub mod sync;
pub mod template;
mod vault;

pub use access::{AccessEngine, AuditEntry};
pub use approval::ApprovalProvider;
pub use backend::SecretBackend;
pub use caller::{CallerIdentity, CallerVerifier};
pub use clock::{Clock, SystemClock};
pub use custodian::{CustodianCapabilities, KeyCustodian};
pub use error::{Error, Result};
pub use file_store::FileStore;
pub use passphrase::PassphraseCustodian;
pub use per_file_store::PerFileStore;
pub use plaintext_store::PlaintextStore;
pub use policy::{Policy, Rule};
pub use profile::Profiles;
pub use rng::{OsRng, Rng, RngExt};
pub use secret::{ApprovalMode, SecretId, SecretName, SecretRecord, WrappedDek};
pub use store::{SecretStore, StoreCapabilities};
pub use vault::Vault;

/// Target platforms a backend/custodian/provider can run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOS,
    Linux,
}
