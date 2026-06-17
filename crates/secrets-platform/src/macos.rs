//! macOS backends (Phases 1/2):
//! - Secure-Enclave [`KeyCustodian`](secrets_core::KeyCustodian) — P-256 key,
//!   ECIES DEK wrap/unwrap, `SecAccessControl` biometric ACL.
//! - Keychain [`SecretStore`](secrets_core::SecretStore) — data-protection
//!   keychain, ACL'd, optionally iCloud-syncable.
//! - Code-signing caller verification — `audit_token` → `SecCode` →
//!   `SecRequirement` (Team ID `F6243N2BNU`).
//! - [`ApprovalProvider`](secrets_core::ApprovalProvider) — `LAContext`
//!   biometric prompt (objc2; reference shape from `../gm`).
//!
//! Stubs only in Phase 0.
