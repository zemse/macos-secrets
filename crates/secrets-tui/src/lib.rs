//! `secrets-tui` — ratatui-based terminal UI over the daemon IPC (Phase 5).
//! Cross-platform; the primary GUI surface on Linux.

use secrets_core::{Error, Result};

/// Launch the TUI. Stub until Phase 5.
pub fn run() -> Result<()> {
    Err(Error::Unsupported("TUI not yet implemented (Phase 5)"))
}
