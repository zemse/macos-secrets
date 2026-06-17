//! Caller identity via `SO_PEERCRED` + `/proc/<pid>/exe` (RESEARCH §10.2).
//!
//! Best-effort: there is no code-signing chain on Linux, so the identity is the
//! peer's executable path (optionally hashable later for an allowlist). The
//! approval prompt therefore carries more of the trust than identity does.

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use secrets_core::{CallerIdentity, CallerVerifier, Error, Result};
use std::os::fd::BorrowedFd;

#[derive(Default)]
pub struct PeerCredVerifier;

impl CallerVerifier for PeerCredVerifier {
    fn verify(&self, peer: BorrowedFd<'_>) -> Result<CallerIdentity> {
        let cred = getsockopt(&peer, PeerCredentials)
            .map_err(|e| Error::CallerRejected(format!("SO_PEERCRED failed: {e}")))?;
        let pid = cred.pid();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".to_string());
        let display = exe.rsplit('/').next().unwrap_or(&exe).to_string();
        Ok(CallerIdentity::new(display, Some(exe)))
    }
}
