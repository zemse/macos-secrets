//! Biometric `ApprovalProvider` via `LAContext` (Touch ID / Face ID / passcode).
//!
//! Adapted from the `../gm` `gm-macos::auth` shape: `evaluatePolicy` is async with
//! a completion block, bridged to a blocking call via a `DispatchSemaphore`.
//! Unlike gm, the `reason` names the verified caller + secret (set by the access
//! engine), and caller verification runs first.

use block2::StackBlock;
use dispatch2::{DispatchSemaphore, DispatchTime};
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use secrets_core::{ApprovalProvider, Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Presents a system biometric/passcode prompt and blocks until it resolves.
#[derive(Default)]
pub struct BiometricApproval;

impl ApprovalProvider for BiometricApproval {
    fn id(&self) -> &'static str {
        "biometric"
    }

    fn require_approval(&self, reason: &str) -> Result<()> {
        // SAFETY: standard LocalAuthentication usage; the completion block is
        // copied to the heap and the semaphore guarantees it has run before we
        // read `success`.
        unsafe {
            let ctx = LAContext::new();
            ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication)
                .map_err(|_| Error::Backend("no biometric/passcode available".into()))?;

            let success = Arc::new(AtomicBool::new(false));
            let sema = Arc::new(DispatchSemaphore::new(0));
            let success_cl = Arc::clone(&success);
            let sema_cl = Arc::clone(&sema);

            let reply = StackBlock::new(move |ok: Bool, _err: *mut NSError| {
                success_cl.store(ok.is_true(), Ordering::SeqCst);
                sema_cl.signal();
            })
            .copy();

            ctx.evaluatePolicy_localizedReason_reply(
                LAPolicy::DeviceOwnerAuthentication,
                &NSString::from_str(reason),
                &reply,
            );

            sema.wait(DispatchTime::FOREVER);

            if success.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(Error::ApprovalDenied)
            }
        }
    }
}
