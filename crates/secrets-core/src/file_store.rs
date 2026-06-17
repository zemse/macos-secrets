//! Sandbox-file storage backend (🌐 cross-platform): a single JSON file holding
//! all encrypted records. Arbitrary size; portable. Confidentiality comes from
//! the custodian, not from this file's location (RESEARCH §3, §4.2).
//!
//! Writes are atomic (write-temp-then-rename). A version header drives migration.

use crate::{
    Error, Platform, Result,
    secret::{SecretId, SecretName, SecretRecord},
    store::{SecretStore, StoreCapabilities},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Store id reported in [`StoreCapabilities`] and `SecretRecord::store_id`.
pub const STORE_ID: &str = "sandbox-file";

/// Current on-disk format version.
pub const CURRENT_VERSION: u32 = 1;

#[derive(Default, Serialize, Deserialize)]
struct OnDisk {
    version: u32,
    /// Keyed by `SecretId.0`.
    records: BTreeMap<String, SecretRecord>,
}

pub struct FileStore {
    path: PathBuf,
    state: Mutex<OnDisk>,
}

impl FileStore {
    /// Open (or create) a store at `path`, migrating an older format if needed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let state = if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| Error::Backend(e.to_string()))?;
            let mut disk: OnDisk =
                serde_json::from_slice(&bytes).map_err(|e| Error::Backend(e.to_string()))?;
            migrate(&mut disk)?;
            disk
        } else {
            OnDisk {
                version: CURRENT_VERSION,
                records: BTreeMap::new(),
            }
        };
        Ok(Self {
            path,
            state: Mutex::new(state),
        })
    }

    fn persist(&self, disk: &OnDisk) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(disk).map_err(|e| Error::Backend(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| Error::Backend(e.to_string()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| Error::Backend(e.to_string()))?;
        Ok(())
    }
}

/// Upgrade an older on-disk format to [`CURRENT_VERSION`]. Each step is additive
/// and idempotent; unknown future versions are rejected rather than guessed.
fn migrate(disk: &mut OnDisk) -> Result<()> {
    if disk.version > CURRENT_VERSION {
        return Err(Error::Backend(format!(
            "store version {} is newer than supported {}",
            disk.version, CURRENT_VERSION
        )));
    }
    // v0 → v1: same record shape, just stamp the current version.
    if disk.version < CURRENT_VERSION {
        disk.version = CURRENT_VERSION;
    }
    Ok(())
}

impl SecretStore for FileStore {
    fn capabilities(&self) -> StoreCapabilities {
        StoreCapabilities {
            id: STORE_ID,
            max_value_bytes: None,
            supports_large_files: true,
            syncable: true,
            platforms: &[Platform::MacOS, Platform::Linux],
        }
    }

    fn put(&self, record: &SecretRecord) -> Result<()> {
        let mut disk = self.state.lock().unwrap();
        disk.records.insert(record.id.0.clone(), record.clone());
        let snapshot = OnDisk {
            version: disk.version,
            records: disk.records.clone(),
        };
        self.persist(&snapshot)
    }

    fn get(&self, id: &SecretId) -> Result<SecretRecord> {
        let disk = self.state.lock().unwrap();
        disk.records
            .get(&id.0)
            .cloned()
            .ok_or_else(|| Error::NotFound(id.0.clone()))
    }

    fn list(&self) -> Result<Vec<SecretName>> {
        let disk = self.state.lock().unwrap();
        Ok(disk.records.values().map(|r| r.name.clone()).collect())
    }

    fn delete(&self, id: &SecretId) -> Result<()> {
        let mut disk = self.state.lock().unwrap();
        if disk.records.remove(&id.0).is_none() {
            return Err(Error::NotFound(id.0.clone()));
        }
        let snapshot = OnDisk {
            version: disk.version,
            records: disk.records.clone(),
        };
        self.persist(&snapshot)
    }
}
