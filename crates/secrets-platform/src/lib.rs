//! `secrets-platform` — the **only** crate carrying platform `cfg` and
//! `unsafe`/FFI. Everything OS-specific is quarantined here behind a common
//! trait surface from [`secrets_core`]; the rest of the workspace stays
//! platform-agnostic (RESEARCH §10.2).
//!
//! - **macOS** ([`macos`]): Secure-Enclave custodian, Keychain store,
//!   code-signing caller verification, `LAContext` biometric approval.
//! - **Linux** ([`linux`]): PC/SC (YubiKey) custodian, `SO_PEERCRED` caller
//!   identity, passphrase / TTY approval.
//! - **Cross-platform** custodians (passphrase; later AWS KMS) carry no `cfg`
//!   and will live in their own module.
//!
//! Phase 0 is the module skeleton only — implementations land in Phases 1/2.

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

/// The platform this build targets.
pub const fn platform_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "unsupported"
    }
}
