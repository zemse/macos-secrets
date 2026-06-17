//! The presence axis: prove a human approved this access (RESEARCH §5.1).

use crate::Result;

/// Renders a user-presence challenge and blocks until it resolves.
///
/// Implementations: macOS biometric ([`LAContext`]), YubiKey touch-to-sign, or a
/// passphrase / TTY confirmation on Linux. The `reason` should name the verified
/// caller *and* the secret ("`git` wants `prod/deploy-key`") — caller verification
/// runs *before* this, so the prompt can be specific.
///
/// [`LAContext`]: https://developer.apple.com/documentation/localauthentication/lacontext
pub trait ApprovalProvider: Send + Sync {
    fn id(&self) -> &'static str;
    /// Block until the user approves; `Err(Error::ApprovalDenied)` on denial/cancel.
    fn require_approval(&self, reason: &str) -> Result<()>;
}
