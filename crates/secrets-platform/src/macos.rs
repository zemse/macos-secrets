//! macOS platform backends (Phases 1/2). All `unsafe`/FFI is confined here.
//!
//! - [`secure_enclave`] — Secure-Enclave `KeyCustodian` (P-256, ECIES DEK wrap).
//! - [`keychain`] — data-protection-keychain `SecretStore`.
//! - [`caller`] — audit-token + code-signing `CallerVerifier` (Team ID pinned).
//! - [`approval`] — `LAContext` biometric `ApprovalProvider`.
//!
//! ⚠️ These compile against the real Apple frameworks but their *runtime*
//! behaviour (Secure Enclave, Touch ID, code-signing) is exercised only by
//! `#[ignore]`d hardware tests — CI cannot run them. See PLAN testing §.

pub mod approval;
pub mod caller;
pub mod keychain;
pub mod secure_enclave;

pub use approval::BiometricApproval;
pub use caller::CodeSignVerifier;
pub use keychain::{KeychainKekCustodian, KeychainStore};
pub use secure_enclave::SecureEnclaveCustodian;

/// The PRIVACYTECH SOFTWARE Apple Developer Team ID (Phase 0 decision).
pub const TEAM_ID: &str = "F6243N2BNU";

/// Code-signing identifier all first-party binaries are signed with
/// (`codesign -i`). Pinned in the caller requirement so that *only* the genuine
/// secrets binaries authenticate — not just anything signed by the team.
pub const BUNDLE_ID: &str = "in.privacytech.secrets";
