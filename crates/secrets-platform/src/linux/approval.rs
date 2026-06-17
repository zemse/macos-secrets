//! Linux approval provider.
//!
//! ⚠️ Placeholder: Linux has no biometric and a background daemon can't draw a
//! prompt. Real Linux presence is a **YubiKey touch** (hardware) or a
//! polkit/pinentry desktop agent — both still to land. Until then this approves
//! automatically, so the daemon still enforces caller authorization and approval
//! *modes*, but the presence check itself is a no-op. NOT for production use.

use secrets_core::{ApprovalProvider, Result};

#[derive(Default)]
pub struct AutoApprove;

impl ApprovalProvider for AutoApprove {
    fn id(&self) -> &'static str {
        "auto-approve-linux-placeholder"
    }
    fn require_approval(&self, _reason: &str) -> Result<()> {
        Ok(())
    }
}
