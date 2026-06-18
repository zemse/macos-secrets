//! Profiles — named groups of secret names, a DX convenience so a caller can
//! expose a whole set at once (e.g. `secrets run -p backend`). Profiles are *not*
//! secrets: they hold only names and are persisted as plain JSON in the data dir.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Default, Serialize, Deserialize)]
struct OnDisk {
    /// profile name → the secret names it points to.
    profiles: BTreeMap<String, Vec<String>>,
}

/// A file-backed collection of profiles.
pub struct Profiles {
    path: PathBuf,
    state: OnDisk,
}

impl Profiles {
    /// Load profiles from `path` (an absent file is an empty set).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let state = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| Error::Backend(e.to_string()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::default(),
            Err(e) => return Err(Error::Backend(e.to_string())),
        };
        Ok(Self { path, state })
    }

    fn persist(&self) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(&self.state).map_err(|e| Error::Backend(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| Error::Backend(e.to_string()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| Error::Backend(e.to_string()))
    }

    /// All profile names, sorted.
    pub fn list(&self) -> Vec<String> {
        self.state.profiles.keys().cloned().collect()
    }

    /// The secret names in `profile`, or `None` if it doesn't exist.
    pub fn get(&self, profile: &str) -> Option<Vec<String>> {
        self.state.profiles.get(profile).cloned()
    }

    /// Create or replace `profile` with exactly `secrets`.
    pub fn set(&mut self, profile: impl Into<String>, secrets: Vec<String>) -> Result<()> {
        self.state.profiles.insert(profile.into(), secrets);
        self.persist()
    }

    /// Delete `profile`. Errors if it doesn't exist.
    pub fn delete(&mut self, profile: &str) -> Result<()> {
        if self.state.profiles.remove(profile).is_none() {
            return Err(Error::NotFound(profile.to_string()));
        }
        self.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_get_list_delete_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        {
            let mut p = Profiles::open(&path).unwrap();
            p.set("backend", vec!["db/url".into(), "redis/url".into()])
                .unwrap();
            p.set("ci", vec!["ci/token".into()]).unwrap();
            assert_eq!(p.list(), vec!["backend".to_string(), "ci".to_string()]);
            assert_eq!(
                p.get("backend"),
                Some(vec!["db/url".into(), "redis/url".into()])
            );
        }
        // Reopen: persisted.
        let mut p = Profiles::open(&path).unwrap();
        assert_eq!(p.get("ci"), Some(vec!["ci/token".to_string()]));
        p.delete("ci").unwrap();
        assert!(p.get("ci").is_none());
        assert!(p.delete("ci").is_err());
    }
}
