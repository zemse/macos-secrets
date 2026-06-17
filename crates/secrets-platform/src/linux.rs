//! Linux platform backends (Phase 2). No Secure Enclave or system keychain on
//! Linux: confidentiality rests entirely on the custodian + approval (RESEARCH
//! §4.2). Caller identity is best-effort (`SO_PEERCRED` + `/proc/<pid>/exe`),
//! weaker than macOS code-signing (RESEARCH §10.2).
//!
//! YubiKey (PC/SC) custodian lands later; the passphrase custodian (in
//! `secrets-core`) is the cross-platform baseline.

pub mod approval;
pub mod caller;

pub use approval::AutoApprove;
pub use caller::PeerCredVerifier;
