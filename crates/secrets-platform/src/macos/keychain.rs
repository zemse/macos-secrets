//! Data-protection-keychain `SecretStore` (RESEARCH §4.1). Each record is stored
//! as a generic-password item (encrypted at rest by the keychain; on Apple
//! silicon the class keys are SE-protected). KB-scale; not for large files.
//!
//! Note: this stores the *already-encrypted* `SecretRecord` (the keychain is a
//! second layer, not the custodian). Pairing it with the SE custodian gives an
//! ACL'd item whose payload is itself DEK-encrypted.

use secrets_core::{
    CustodianCapabilities, Error, KeyCustodian, Platform, Result, SecretId, SecretName,
    SecretRecord, SecretStore, StoreCapabilities,
    crypto::{self, KEY_LEN},
    rng::{Rng, RngExt},
};
use security_framework::{
    item::{ItemClass, ItemSearchOptions, Limit},
    passwords::{delete_generic_password, get_generic_password, set_generic_password},
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const STORE_ID: &str = "keychain";
const SERVICE: &str = "in.zemse.secrets";
/// Conservative KB-scale cap; the keychain is not meant for large blobs.
const MAX_VALUE_BYTES: u64 = 16 * 1024;

#[derive(Default)]
pub struct KeychainStore;

impl SecretStore for KeychainStore {
    fn capabilities(&self) -> StoreCapabilities {
        StoreCapabilities {
            id: STORE_ID,
            max_value_bytes: Some(MAX_VALUE_BYTES),
            supports_large_files: false,
            syncable: true,
            platforms: &[Platform::MacOS],
        }
    }

    fn put(&self, record: &SecretRecord) -> Result<()> {
        let bytes = serde_json::to_vec(record).map_err(|e| Error::Backend(e.to_string()))?;
        if bytes.len() as u64 > MAX_VALUE_BYTES {
            return Err(Error::Backend(format!(
                "record exceeds keychain size guard ({} > {MAX_VALUE_BYTES} bytes)",
                bytes.len()
            )));
        }
        set_generic_password(SERVICE, &record.id.0, &bytes)
            .map_err(|e| Error::Backend(e.to_string()))
    }

    fn get(&self, id: &SecretId) -> Result<SecretRecord> {
        let bytes =
            get_generic_password(SERVICE, &id.0).map_err(|_| Error::NotFound(id.0.clone()))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Backend(e.to_string()))
    }

    fn delete(&self, id: &SecretId) -> Result<()> {
        delete_generic_password(SERVICE, &id.0).map_err(|_| Error::NotFound(id.0.clone()))
    }

    fn list(&self) -> Result<Vec<SecretName>> {
        let mut opts = ItemSearchOptions::new();
        opts.class(ItemClass::generic_password())
            .load_attributes(true)
            .limit(Limit::All);
        let results = match opts.search() {
            Ok(r) => r,
            Err(_) => return Ok(Vec::new()), // errSecItemNotFound → empty
        };
        let mut names = Vec::new();
        for r in results {
            if let Some(attrs) = r.simplify_dict() {
                if attrs.get("svce").map(String::as_str) == Some(SERVICE) {
                    if let Some(acct) = attrs.get("acct") {
                        names.push(SecretName(acct.clone()));
                    }
                }
            }
        }
        Ok(names)
    }
}

pub const KEK_CUSTODIAN_ID: &str = "keychain-kek";
const KEK_ACCOUNT: &str = "wrapping-kek";

/// A [`KeyCustodian`] whose KEK is a random key kept as a login-keychain generic
/// password (encrypted at rest by the keychain; on Apple silicon its class keys
/// are SE-protected). It wraps each DEK with AES-256-GCM under that KEK.
///
/// Unlike [`super::SecureEnclaveCustodian`] this needs **no provisioning
/// profile** — the legacy generic-password APIs don't require the
/// `keychain-access-groups` entitlement — so it runs on a plain code-signed CLI.
/// The trade-off: the KEK is *extractable* by this app from the unlocked
/// keychain (`hardware_bound: false`), whereas an SE key never leaves the chip.
/// Per-access presence is still enforced one layer up by the daemon's approval
/// provider (LAContext), so values are not readable without Touch ID.
pub struct KeychainKekCustodian {
    account: String,
    rng: Arc<dyn Rng>,
}

impl KeychainKekCustodian {
    pub fn new(rng: Arc<dyn Rng>) -> Self {
        Self {
            account: KEK_ACCOUNT.to_string(),
            rng,
        }
    }

    /// Load the KEK from the keychain, creating + storing a fresh random one on
    /// first use.
    fn kek(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        match get_generic_password(SERVICE, &self.account) {
            Ok(bytes) => {
                let arr: [u8; KEY_LEN] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Backend("keychain KEK has unexpected length".into()))?;
                Ok(Zeroizing::new(arr))
            }
            Err(_) => {
                let kek: [u8; KEY_LEN] = self.rng.gen_array();
                set_generic_password(SERVICE, &self.account, &kek)
                    .map_err(|e| Error::Backend(format!("store keychain KEK: {e}")))?;
                Ok(Zeroizing::new(kek))
            }
        }
    }
}

impl KeyCustodian for KeychainKekCustodian {
    fn capabilities(&self) -> CustodianCapabilities {
        CustodianCapabilities {
            id: KEK_CUSTODIAN_ID,
            hardware_bound: false,
            per_access_presence: false,
            needs_device_present: false,
            platforms: &[Platform::MacOS],
        }
    }

    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>> {
        let kek = self.kek()?;
        crypto::seal(&kek, dek, self.rng.as_ref())
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let kek = self.kek()?;
        crypto::open(&kek, wrapped)
    }
}
