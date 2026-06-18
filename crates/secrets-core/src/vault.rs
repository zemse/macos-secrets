//! The `Vault` engine ties a [`SecretStore`] to one or more [`KeyCustodian`]s and
//! performs the envelope-encryption dance (RESEARCH §4):
//!
//! - **set**: generate a fresh per-secret DEK → AEAD-encrypt the value under it →
//!   wrap the DEK with *every* configured custodian (primary + escrow) → persist.
//! - **get**: load the record → unwrap the DEK with the first custodian that can
//!   (may trigger hardware presence) → AEAD-decrypt the value.
//!
//! Per-secret DEKs mean per-secret unlock is *cryptographic*, not just policy
//! (review item A). Listing the passphrase custodian as one of `custodians`
//! transparently provides the recovery path (review item B): rebuild a `Vault`
//! with only the passphrase custodian to recover after losing the primary.
//!
//! Caller authentication and approval-mode enforcement live in the daemon
//! (Phase 2); this engine is the crypto/storage core.

use crate::{
    Error, Result,
    backend::SecretBackend,
    crypto::{self, KEY_LEN},
    custodian::KeyCustodian,
    rng::{Rng, RngExt},
    secret::{ApprovalMode, SecretId, SecretName, SecretRecord, WrappedDek},
    store::SecretStore,
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Vault {
    store: Box<dyn SecretStore>,
    /// At least one custodian; all wrap on `set`, any one can unwrap on `get`.
    custodians: Vec<Box<dyn KeyCustodian>>,
    rng: Arc<dyn Rng>,
}

impl Vault {
    /// Build a vault. `custodians` must be non-empty; the first is the primary,
    /// the rest are additional recipients (e.g. a passphrase escrow).
    pub fn new(
        store: Box<dyn SecretStore>,
        custodians: Vec<Box<dyn KeyCustodian>>,
        rng: Arc<dyn Rng>,
    ) -> Result<Self> {
        if custodians.is_empty() {
            return Err(Error::Backend(
                "a vault needs at least one custodian".into(),
            ));
        }
        Ok(Self {
            store,
            custodians,
            rng,
        })
    }

    fn id_for(name: &str) -> SecretId {
        SecretId(name.to_string())
    }

    /// Encrypt and store `value` under `name`, wrapping its DEK for every custodian.
    pub fn set(&self, name: &str, value: &[u8], approval_mode: ApprovalMode) -> Result<()> {
        let dek: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(self.rng.gen_array());
        let ciphertext = crypto::seal(&dek, value, self.rng.as_ref())?;

        let mut wrapped_deks = Vec::with_capacity(self.custodians.len());
        for c in &self.custodians {
            wrapped_deks.push(WrappedDek {
                custodian_id: c.capabilities().id.to_string(),
                blob: c.wrap(dek.as_slice())?,
            });
        }

        let record = SecretRecord {
            id: Self::id_for(name),
            name: SecretName(name.to_string()),
            ciphertext,
            wrapped_deks,
            store_id: self.store.capabilities().id.to_string(),
            approval_mode,
            version: crate::file_store::CURRENT_VERSION,
        };
        self.store.put(&record)
    }

    /// Fetch and decrypt the secret named `name`.
    pub fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let record = self.store.get(&Self::id_for(name))?;
        let dek = self.unwrap_dek(&record)?;
        let key: &[u8; KEY_LEN] = dek
            .as_slice()
            .try_into()
            .map_err(|_| Error::DecryptionFailed)?;
        crypto::open(key, &record.ciphertext)
    }

    /// Try each custodian we hold against the record's wrapped DEKs.
    fn unwrap_dek(&self, record: &SecretRecord) -> Result<Zeroizing<Vec<u8>>> {
        for c in &self.custodians {
            let id = c.capabilities().id;
            if let Some(w) = record.wrapped_for(id) {
                return c.unwrap(&w.blob);
            }
        }
        Err(Error::Backend(format!(
            "no held custodian can unwrap secret `{}` (have: {:?}, need one of: {:?})",
            record.name.0,
            self.custodians
                .iter()
                .map(|c| c.capabilities().id)
                .collect::<Vec<_>>(),
            record
                .wrapped_deks
                .iter()
                .map(|w| w.custodian_id.as_str())
                .collect::<Vec<_>>(),
        )))
    }

    /// The approval mode recorded for `name` (consulted by the access engine).
    pub fn approval_mode(&self, name: &str) -> Result<ApprovalMode> {
        Ok(self.store.get(&Self::id_for(name))?.approval_mode)
    }

    /// Change `name`'s approval mode in place — re-reads the encrypted record,
    /// updates the field, and re-persists. No decryption of the value.
    pub fn set_approval_mode(&self, name: &str, mode: ApprovalMode) -> Result<()> {
        let mut record = self.store.get(&Self::id_for(name))?;
        record.approval_mode = mode;
        self.store.put(&record)
    }

    pub fn list(&self) -> Result<Vec<SecretName>> {
        self.store.list()
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        self.store.delete(&Self::id_for(name))
    }
}

/// The vault is the encrypting backend: bytes on disk are ciphertext.
impl SecretBackend for Vault {
    fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        Vault::get(self, name)
    }
    fn set(&self, name: &str, value: &[u8], approval_mode: ApprovalMode) -> Result<()> {
        Vault::set(self, name, value, approval_mode)
    }
    fn approval_mode(&self, name: &str) -> Result<ApprovalMode> {
        Vault::approval_mode(self, name)
    }
    fn set_approval_mode(&self, name: &str, mode: ApprovalMode) -> Result<()> {
        Vault::set_approval_mode(self, name, mode)
    }
    fn list(&self) -> Result<Vec<SecretName>> {
        Vault::list(self)
    }
    fn delete(&self, name: &str) -> Result<()> {
        Vault::delete(self, name)
    }
}
