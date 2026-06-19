//! Plaintext per-file backend (macOS).
//!
//! Each secret is two files in the data dir:
//! - `<encoded-name>` — the **raw value** bytes (so `cat` returns it verbatim);
//! - `<encoded-name>.meta` — a tiny JSON sidecar with non-secret metadata
//!   (the approval mode). Encoded names never contain a `.`, so the `.meta`
//!   suffix can never collide with a value file.
//!
//! ⚠️ There is **no encryption** here: confidentiality rests entirely on the
//! data dir's `0700` permissions. That protects against *other user accounts*
//! and disk theft (FileVault), but **not** against another process running as
//! the same user, which can read the files directly and bypass the daemon's
//! caller/approval checks (RESEARCH §3). This mirrors how `gh`/`aws-cli` keep
//! tokens; it is a deliberate trade-off, not the hardware-backed threat model.

use crate::{
    Error, Result, backend::SecretBackend, fsutil, paths, secret::ApprovalMode, secret::SecretName,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const META_EXT: &str = "meta";

#[derive(Serialize, Deserialize)]
struct Meta {
    approval_mode: ApprovalMode,
}

pub struct PlaintextStore {
    dir: PathBuf,
}

impl PlaintextStore {
    /// Open (creating it `0700` if needed) a plaintext store rooted at `dir`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).map_err(|e| Error::Backend(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::Backend(e.to_string()))?;
        }
        Ok(Self { dir })
    }

    fn value_path(&self, name: &str) -> PathBuf {
        self.dir.join(paths::encode(name))
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{}.{META_EXT}", paths::encode(name)))
    }
}

impl SecretBackend for PlaintextStore {
    fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        match std::fs::read(self.value_path(name)) {
            Ok(b) => Ok(Zeroizing::new(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(Error::NotFound(name.to_string()))
            }
            Err(e) => Err(Error::Backend(e.to_string())),
        }
    }

    fn set(&self, name: &str, value: &[u8], approval_mode: ApprovalMode) -> Result<()> {
        fsutil::write_atomic(&self.value_path(name), value)?;
        let meta = serde_json::to_vec(&Meta { approval_mode })
            .map_err(|e| Error::Backend(e.to_string()))?;
        fsutil::write_atomic(&self.meta_path(name), &meta)
    }

    fn approval_mode(&self, name: &str) -> Result<ApprovalMode> {
        // A missing/unreadable sidecar falls back to the secure default rather
        // than failing the read — the value file is the source of truth.
        match std::fs::read(self.meta_path(name)) {
            Ok(b) => Ok(serde_json::from_slice::<Meta>(&b)
                .map(|m| m.approval_mode)
                .unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.value_path(name).exists() {
                    Ok(ApprovalMode::default())
                } else {
                    Err(Error::NotFound(name.to_string()))
                }
            }
            Err(e) => Err(Error::Backend(e.to_string())),
        }
    }

    fn set_approval_mode(&self, name: &str, approval_mode: ApprovalMode) -> Result<()> {
        if !self.value_path(name).exists() {
            return Err(Error::NotFound(name.to_string()));
        }
        let meta = serde_json::to_vec(&Meta { approval_mode })
            .map_err(|e| Error::Backend(e.to_string()))?;
        fsutil::write_atomic(&self.meta_path(name), &meta)
    }

    fn list(&self) -> Result<Vec<SecretName>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| Error::Backend(e.to_string()))? {
            let entry = entry.map_err(|e| Error::Backend(e.to_string()))?;
            // Only regular files are value files — never a subdir (e.g. `.state`).
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let file = entry.file_name();
            let Some(file) = file.to_str() else { continue };
            // Value files have no extension; skip `.meta`/`.tmp` and anything else.
            if file.contains('.') {
                continue;
            }
            if let Some(name) = paths::decode(file) {
                names.push(SecretName(name));
            }
        }
        names.sort();
        Ok(names)
    }

    fn delete(&self, name: &str) -> Result<()> {
        match std::fs::remove_file(self.value_path(name)) {
            Ok(()) => {
                let _ = std::fs::remove_file(self.meta_path(name));
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(Error::NotFound(name.to_string()))
            }
            Err(e) => Err(Error::Backend(e.to_string())),
        }
    }
}
