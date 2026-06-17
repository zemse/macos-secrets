//! Passphrase (software) key custodian — the portable, cross-platform baseline
//! and the recovery/escrow path (RESEARCH §4, §4.2).
//!
//! Wraps the DEK under a KEK derived from a passphrase via **Argon2id**. The
//! wrapped blob is `salt(16) || nonce(12) || ct || tag(16)`; the salt is random
//! per wrap, so wrapping the same DEK twice yields different blobs.
//!
//! ⚠️ Security ceiling: anyone who copies this blob can brute-force the
//! passphrase offline, bypassing any hardware custodian (review item B). Argon2id
//! cost params are therefore security-critical.

use crate::{
    Error, Result,
    crypto::{self, KEY_LEN},
    custodian::{CustodianCapabilities, KeyCustodian},
    rng::{Rng, RngExt},
};
use argon2::Argon2;
use std::sync::Arc;
use zeroize::Zeroizing;

const SALT_LEN: usize = 16;

/// Custodian id reported in [`CustodianCapabilities`] and `WrappedDek`.
pub const CUSTODIAN_ID: &str = "passphrase";

pub struct PassphraseCustodian {
    passphrase: Zeroizing<Vec<u8>>,
    rng: Arc<dyn Rng>,
}

impl PassphraseCustodian {
    pub fn new(passphrase: impl Into<Vec<u8>>, rng: Arc<dyn Rng>) -> Self {
        Self {
            passphrase: Zeroizing::new(passphrase.into()),
            rng,
        }
    }

    fn derive_kek(&self, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let mut kek = Zeroizing::new([0u8; KEY_LEN]);
        Argon2::default()
            .hash_password_into(&self.passphrase, salt, kek.as_mut_slice())
            .map_err(|e| Error::Backend(format!("Argon2id derivation failed: {e}")))?;
        Ok(kek)
    }
}

impl KeyCustodian for PassphraseCustodian {
    fn capabilities(&self) -> CustodianCapabilities {
        CustodianCapabilities {
            id: CUSTODIAN_ID,
            hardware_bound: false,
            per_access_presence: false,
            needs_device_present: false,
            platforms: &[crate::Platform::MacOS, crate::Platform::Linux],
        }
    }

    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>> {
        let salt: [u8; SALT_LEN] = self.rng.gen_array();
        let kek = self.derive_kek(&salt)?;
        let sealed = crypto::seal(&kek, dek, self.rng.as_ref())?;
        let mut blob = Vec::with_capacity(SALT_LEN + sealed.len());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&sealed);
        Ok(blob)
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if wrapped.len() < SALT_LEN {
            return Err(Error::DecryptionFailed);
        }
        let (salt, sealed) = wrapped.split_at(SALT_LEN);
        let kek = self.derive_kek(salt)?;
        crypto::open(&kek, sealed)
    }
}
