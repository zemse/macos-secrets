//! Linux backends (Phases 1/2):
//! - YubiKey [`KeyCustodian`](secrets_core::KeyCustodian) via PC/SC (`pcsc`).
//! - `SO_PEERCRED` caller identity (`nix`) + `/proc/<pid>/exe` — best-effort,
//!   no code-signing chain (RESEARCH §10.2).
//! - [`ApprovalProvider`](secrets_core::ApprovalProvider) — YubiKey touch, or a
//!   passphrase / TTY confirmation.
//!
//! No Secure Enclave or system keychain on Linux: confidentiality rests entirely
//! on the custodian + approval. Stubs only in Phase 0.
