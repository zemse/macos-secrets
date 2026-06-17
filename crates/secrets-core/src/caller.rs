//! Caller identity + verification seam (RESEARCH §5). The daemon resolves a
//! connecting process to a [`CallerIdentity`] via a [`CallerVerifier`]; the real
//! impls (macOS code-signing, Linux `SO_PEERCRED`) live in `secrets-platform`,
//! tests use a fake. Identity answers "who is this"; the policy + approval layers
//! answer "may it read *this* secret".

use crate::Result;
use std::os::fd::BorrowedFd;

/// A verified identity of a process connected to the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    /// Human-facing name for prompts/audit (e.g. `"git"`, `"MyApp"`).
    pub display_name: String,
    /// Stable code identity used for authorization: Team ID + bundle id
    /// (macOS), or exe path / hash (Linux). `None` when unverifiable — such a
    /// caller is treated as untrusted (default-deny).
    pub code_id: Option<String>,
}

impl CallerIdentity {
    pub fn new(display_name: impl Into<String>, code_id: Option<String>) -> Self {
        Self {
            display_name: display_name.into(),
            code_id,
        }
    }
}

/// Resolves the verified identity of a connection's peer, given that peer's
/// socket file descriptor. Implementations must **never trust the PID**
/// (RESEARCH §5) — macOS reads the audit token, Linux `SO_PEERCRED`.
pub trait CallerVerifier: Send + Sync {
    fn verify(&self, peer: BorrowedFd<'_>) -> Result<CallerIdentity>;
}
