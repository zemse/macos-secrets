//! Small filesystem helpers shared by the per-file stores.

use crate::{Error, Result};
use std::path::Path;

/// Write `bytes` to `path` atomically (write-temp-then-rename), with `0600`
/// permissions on unix. The temp file carries a `.tmp` extension so a crash
/// between write and rename leaves a file the stores' listings skip.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| Error::Backend(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::Backend(e.to_string()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| Error::Backend(e.to_string()))?;
    Ok(())
}
