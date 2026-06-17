//! Data-protection-keychain `SecretStore` (RESEARCH §4.1). Each record is stored
//! as a generic-password item (encrypted at rest by the keychain; on Apple
//! silicon the class keys are SE-protected). KB-scale; not for large files.
//!
//! Note: this stores the *already-encrypted* `SecretRecord` (the keychain is a
//! second layer, not the custodian). Pairing it with the SE custodian gives an
//! ACL'd item whose payload is itself DEK-encrypted.

use secrets_core::{
    Error, Platform, Result, SecretId, SecretName, SecretRecord, SecretStore, StoreCapabilities,
};
use security_framework::{
    item::{ItemClass, ItemSearchOptions, Limit},
    passwords::{delete_generic_password, get_generic_password, set_generic_password},
};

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
