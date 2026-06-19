//! Per-secret file storage (🌐 cross-platform): one JSON [`SecretRecord`] file per
//! secret, named `<encoded-id>.json`, instead of one combined blob. A `get` reads
//! and parses only the one secret it needs (O(1)), and `list` decodes filenames
//! without opening any file — so cost no longer grows with the number of secrets.
//!
//! Like [`FileStore`](crate::FileStore) the records are opaque ciphertext;
//! confidentiality is the custodian's job. Writes are atomic
//! (write-temp-then-rename) and files are created `0600`.

use crate::{
    Error, Platform, Result, fsutil, paths,
    secret::{SecretId, SecretName, SecretRecord},
    store::{SecretStore, StoreCapabilities},
};
use std::path::{Path, PathBuf};

/// Store id reported in [`StoreCapabilities`] and `SecretRecord::store_id`.
pub const STORE_ID: &str = "per-file";

const RECORD_EXT: &str = "json";

pub struct PerFileStore {
    dir: PathBuf,
}

impl PerFileStore {
    /// Open (creating the directory if needed) a per-file store rooted at `dir`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).map_err(|e| Error::Backend(e.to_string()))?;
        Ok(Self { dir })
    }

    fn record_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{}.{RECORD_EXT}", paths::encode(id)))
    }
}

impl SecretStore for PerFileStore {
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
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| Error::Backend(e.to_string()))?;
        fsutil::write_atomic(&self.record_path(&record.id.0), &bytes)
    }

    fn get(&self, id: &SecretId) -> Result<SecretRecord> {
        let path = self.record_path(&id.0);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NotFound(id.0.clone()));
            }
            Err(e) => return Err(Error::Backend(e.to_string())),
        };
        serde_json::from_slice(&bytes).map_err(|e| Error::Backend(e.to_string()))
    }

    fn list(&self) -> Result<Vec<SecretName>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| Error::Backend(e.to_string()))? {
            let entry = entry.map_err(|e| Error::Backend(e.to_string()))?;
            // Only regular files are secret records — never a subdir (e.g. `.state`).
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let file = entry.file_name();
            let Some(file) = file.to_str() else { continue };
            let Some(stem) = file.strip_suffix(&format!(".{RECORD_EXT}")) else {
                continue;
            };
            if let Some(name) = paths::decode(stem) {
                names.push(SecretName(name));
            }
        }
        names.sort();
        Ok(names)
    }

    fn delete(&self, id: &SecretId) -> Result<()> {
        match std::fs::remove_file(self.record_path(&id.0)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(Error::NotFound(id.0.clone()))
            }
            Err(e) => Err(Error::Backend(e.to_string())),
        }
    }
}
