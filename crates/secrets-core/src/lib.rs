//! `secrets-core` — platform-agnostic core for the `secrets` manager.
//!
//! Three orthogonal axes (RESEARCH §4.1, §5.1); a protected secret is one point
//! on each:
//! - [`SecretStore`] — *where* the encrypted bytes live (storage).
//! - [`KeyCustodian`] — *what* protects the DEK / signs, without releasing key
//!   material (protection).
//! - [`ApprovalProvider`] — *who* approved this access (presence).
//!
//! This crate carries **no platform `cfg`** and compiles on every target.
//! OS-specific implementations live in `secrets-platform` and are registered
//! at runtime; selecting one unavailable on the running OS is a clean
//! [`Error::Unsupported`], never a panic.

mod approval;
mod custodian;
mod error;
mod secret;
mod store;

pub use approval::ApprovalProvider;
pub use custodian::{CustodianCapabilities, KeyCustodian};
pub use error::{Error, Result};
pub use secret::{ApprovalMode, BackendRefs, SecretId, SecretName, SecretRecord};
pub use store::{SecretStore, StoreCapabilities};

/// Target platforms a backend/custodian/provider can run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOS,
    Linux,
}
