//! Secure-Enclave `KeyCustodian` (RESEARCH §4). A non-exportable P-256 key lives
//! in the Enclave, gated by a `SecAccessControl` (user presence). The DEK is
//! wrapped to the **public** key via ECIES (no auth needed) and unwrapped with
//! the **private** key (triggers Touch ID). Key material never leaves the chip.

use core_foundation::base::CFOptionFlags;
use secrets_core::{CustodianCapabilities, Error, KeyCustodian, Platform, Result};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    item::{ItemClass, ItemSearchOptions, KeyClass, Location, Reference, SearchResult},
    key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token},
};
use zeroize::Zeroizing;

pub const CUSTODIAN_ID: &str = "secure-enclave";

// SecAccessControlCreateFlags bits (from Security.framework).
const FLAG_USER_PRESENCE: CFOptionFlags = 1 << 0;
const FLAG_PRIVATE_KEY_USAGE: CFOptionFlags = 1 << 30;

// ECIES is symmetric in our use: same algorithm to wrap (encrypt to pubkey) and
// unwrap (decrypt with privkey).
const ECIES: Algorithm = Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM;

/// A Secure-Enclave-backed custodian identified by a keychain label.
pub struct SecureEnclaveCustodian {
    label: String,
}

impl SecureEnclaveCustodian {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
        }
    }

    /// Fetch the persisted SE key, if present.
    fn load_key(&self) -> Option<SecKey> {
        let mut opts = ItemSearchOptions::new();
        opts.class(ItemClass::key())
            .key_class(KeyClass::private())
            .label(&self.label)
            .load_refs(true)
            .limit(1);
        let results = opts.search().ok()?;
        results.into_iter().find_map(|r| match r {
            SearchResult::Ref(Reference::Key(k)) => Some(k),
            _ => None,
        })
    }

    /// Generate a new SE key, persisted in the data-protection keychain.
    fn create_key(&self) -> Result<SecKey> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            FLAG_PRIVATE_KEY_USAGE | FLAG_USER_PRESENCE,
        )
        .map_err(|e| Error::Backend(format!("SecAccessControl: {e}")))?;

        let mut opts = GenerateKeyOptions::default();
        opts.set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_location(Location::DataProtectionKeychain)
            .set_label(self.label.clone())
            .set_access_control(access);

        SecKey::new(&opts).map_err(|e| Error::Backend(format!("SE key generation failed: {e}")))
    }

    fn key(&self) -> Result<SecKey> {
        match self.load_key() {
            Some(k) => Ok(k),
            None => self.create_key(),
        }
    }
}

impl KeyCustodian for SecureEnclaveCustodian {
    fn capabilities(&self) -> CustodianCapabilities {
        CustodianCapabilities {
            id: CUSTODIAN_ID,
            hardware_bound: true,
            per_access_presence: true,
            needs_device_present: true,
            platforms: &[Platform::MacOS],
        }
    }

    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>> {
        let key = self.key()?;
        let public = key
            .public_key()
            .ok_or_else(|| Error::Backend("SE key has no public key".into()))?;
        public
            .encrypt_data(ECIES, dek)
            .map_err(|e| Error::Backend(format!("ECIES wrap failed: {e}")))
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.key()?;
        // Triggers the SecAccessControl gate (Touch ID / passcode).
        let pt = key
            .decrypt_data(ECIES, wrapped)
            .map_err(|_| Error::DecryptionFailed)?;
        Ok(Zeroizing::new(pt))
    }
}
