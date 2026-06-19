//! Data-protection-keychain `SecretStore` + a keychain-resident KEK custodian
//! (RESEARCH §4.1, §9). Generic-password items are encrypted at rest by the
//! keychain (on Apple silicon the class keys are SE-protected); KB-scale, not for
//! large files.
//!
//! Both types have a **synchronizable** mode (`kSecAttrSynchronizable`): items
//! ride **iCloud Keychain** (end-to-end encrypted by Apple) and propagate to the
//! user's other devices. Key-separation (RESEARCH §9): sync is only useful if the
//! *wrapping key* is device-independent, so the synced store is paired with the
//! synced KEK custodian — both ride iCloud Keychain, so any device decrypts.
//!
//! Note: the legacy generic-password APIs need **no** `keychain-access-groups`
//! entitlement (unlike the Secure Enclave path), so this runs on a plain
//! code-signed CLI.

use secrets_core::{
    CustodianCapabilities, Error, KeyCustodian, Platform, Result, SecretId, SecretName,
    SecretRecord, SecretStore, StoreCapabilities,
    crypto::{self, KEY_LEN},
    rng::{Rng, RngExt},
};
use security_framework::{
    item::{CloudSync, ItemClass, ItemSearchOptions, Limit},
    passwords::{
        PasswordOptions, delete_generic_password_options, generic_password,
        set_generic_password_options,
    },
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const STORE_ID: &str = "keychain";
const SERVICE: &str = "in.privacytech.secrets";
/// Conservative KB-scale cap; the keychain is not meant for large blobs.
const MAX_VALUE_BYTES: u64 = 16 * 1024;

/// Build generic-password options for `account`, scoped to the (non-)synced store.
fn password_options(service: &str, account: &str, synchronizable: bool) -> PasswordOptions {
    let mut opts = PasswordOptions::new_generic_password(service, account);
    if synchronizable {
        opts.set_access_synchronized(Some(true));
    }
    opts
}

/// A keychain-backed [`SecretStore`]. `synchronizable` items sync via iCloud Keychain.
pub struct KeychainStore {
    synchronizable: bool,
}

impl Default for KeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KeychainStore {
    /// Device-local items (not synced).
    pub fn new() -> Self {
        Self {
            synchronizable: false,
        }
    }

    /// iCloud-Keychain-synced items.
    pub fn synced() -> Self {
        Self {
            synchronizable: true,
        }
    }

    fn cloud_filter(&self) -> CloudSync {
        if self.synchronizable {
            CloudSync::MatchSyncYes
        } else {
            CloudSync::MatchSyncNo
        }
    }
}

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
        set_generic_password_options(
            &bytes,
            password_options(SERVICE, &record.id.0, self.synchronizable),
        )
        .map_err(|e| Error::Backend(e.to_string()))
    }

    fn get(&self, id: &SecretId) -> Result<SecretRecord> {
        let bytes = generic_password(password_options(SERVICE, &id.0, self.synchronizable))
            .map_err(|_| Error::NotFound(id.0.clone()))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Backend(e.to_string()))
    }

    fn delete(&self, id: &SecretId) -> Result<()> {
        delete_generic_password_options(password_options(SERVICE, &id.0, self.synchronizable))
            .map_err(|_| Error::NotFound(id.0.clone()))
    }

    fn list(&self) -> Result<Vec<SecretName>> {
        let mut opts = ItemSearchOptions::new();
        opts.class(ItemClass::generic_password())
            .service(SERVICE)
            .cloud_sync(self.cloud_filter())
            .load_attributes(true)
            .limit(Limit::All);
        let results = match opts.search() {
            Ok(r) => r,
            Err(_) => return Ok(Vec::new()), // errSecItemNotFound → empty
        };
        let mut names = Vec::new();
        for r in results {
            if let Some(attrs) = r.simplify_dict() {
                if let Some(acct) = attrs.get("acct") {
                    names.push(SecretName(acct.clone()));
                }
            }
        }
        names.sort();
        Ok(names)
    }
}

pub const KEK_CUSTODIAN_ID: &str = "keychain-kek";
/// Separate service so the KEK item never shows up in `KeychainStore::list`.
const KEK_SERVICE: &str = "in.privacytech.secrets.kek";
const KEK_ACCOUNT: &str = "wrapping-kek";

/// A [`KeyCustodian`] whose KEK is a random key kept as a keychain generic
/// password; it wraps each DEK with AES-256-GCM under that KEK.
///
/// In `synchronizable` mode the KEK rides **iCloud Keychain**, so every device
/// sharing the iCloud account holds the same KEK and can decrypt synced records
/// (RESEARCH §9 key-separation). Needs **no provisioning profile** (unlike
/// [`super::SecureEnclaveCustodian`]). Trade-off: the KEK is *extractable* by this
/// app from the unlocked keychain (`hardware_bound: false`); per-access presence
/// is enforced one layer up by the daemon's approval provider (LAContext).
pub struct KeychainKekCustodian {
    synchronizable: bool,
    rng: Arc<dyn Rng>,
}

impl KeychainKekCustodian {
    /// Device-local KEK (not synced).
    pub fn new(rng: Arc<dyn Rng>) -> Self {
        Self {
            synchronizable: false,
            rng,
        }
    }

    /// iCloud-Keychain-synced KEK (shared across the user's devices).
    pub fn synced(rng: Arc<dyn Rng>) -> Self {
        Self {
            synchronizable: true,
            rng,
        }
    }

    /// Load the KEK from the keychain, creating + storing a fresh random one on
    /// first use.
    fn kek(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        match generic_password(password_options(
            KEK_SERVICE,
            KEK_ACCOUNT,
            self.synchronizable,
        )) {
            Ok(bytes) => {
                let arr: [u8; KEY_LEN] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Backend("keychain KEK has unexpected length".into()))?;
                Ok(Zeroizing::new(arr))
            }
            Err(_) => {
                let kek: [u8; KEY_LEN] = self.rng.gen_array();
                set_generic_password_options(
                    &kek,
                    password_options(KEK_SERVICE, KEK_ACCOUNT, self.synchronizable),
                )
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
