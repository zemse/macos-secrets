//! Hardware-gated macOS tests. These compile in CI (validating the public API)
//! but are `#[ignore]`d because they need a real Secure Enclave + user presence
//! (Touch ID / passcode) and would mutate the login keychain. Run locally with:
//!   cargo test -p secrets-platform -- --ignored
#![cfg(target_os = "macos")]

use secrets_core::{ApprovalProvider, KeyCustodian, OsRng};
use secrets_platform::macos::{BiometricApproval, KeychainKekCustodian, SecureEnclaveCustodian};
use std::sync::Arc;

#[test]
#[ignore = "requires Secure Enclave hardware + user presence"]
fn se_wrap_unwrap_roundtrip() {
    let custodian = SecureEnclaveCustodian::new("in.privacytech.secrets.hwtest");
    let dek = [42u8; 32];
    let wrapped = custodian.wrap(&dek).expect("wrap to SE public key");
    let unwrapped = custodian
        .unwrap(&wrapped)
        .expect("unwrap (prompts for presence)");
    assert_eq!(&unwrapped[..], &dek);
}

#[test]
#[ignore = "mutates the login keychain (creates a KEK item)"]
fn keychain_kek_wrap_unwrap_roundtrip() {
    let custodian = KeychainKekCustodian::new(Arc::new(OsRng));
    let dek = [7u8; 32];
    let wrapped = custodian.wrap(&dek).expect("wrap under keychain KEK");
    let unwrapped = custodian
        .unwrap(&wrapped)
        .expect("unwrap with keychain KEK");
    assert_eq!(&unwrapped[..], &dek);
}

#[test]
#[ignore = "requires Touch ID / passcode user presence"]
fn biometric_prompt_succeeds_when_approved() {
    BiometricApproval
        .require_approval("secrets hardware test wants to unlock \"demo\"")
        .expect("user approves the prompt");
}
