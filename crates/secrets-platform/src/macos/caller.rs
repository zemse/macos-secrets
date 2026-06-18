//! Caller verification via the peer **audit token** + code-signing requirement
//! (RESEARCH §5). Never trusts the PID: reads `LOCAL_PEERTOKEN` (the audit token
//! embeds the PID generation, defeating reuse), turns it into a `SecCode`, and
//! checks it against a pinned `SecRequirement`.

use core_foundation::{base::TCFType, data::CFData};
use secrets_core::{CallerIdentity, CallerVerifier, Error, Result};
use security_framework::os::macos::code_signing::{
    Flags, GuestAttributes, SecCode, SecRequirement,
};
use std::os::fd::{AsRawFd, BorrowedFd};

/// Verifies a peer's audit token against a code-signing requirement.
///
/// The requirement is held as a string and parsed per call — `SecRequirement` is
/// a CoreFoundation ref and not `Send`/`Sync`, but the verifier must be shareable
/// across the daemon's connection handlers.
pub struct CodeSignVerifier {
    requirement: String,
}

impl CodeSignVerifier {
    /// Build from a raw code-signing requirement string
    /// (e.g. `anchor apple generic and certificate leaf[subject.OU] = "F6243N2BNU"`).
    pub fn new(requirement: &str) -> Result<Self> {
        // Validate eagerly so a bad requirement fails at construction.
        requirement
            .parse::<SecRequirement>()
            .map_err(|e| Error::Backend(format!("invalid code requirement: {e}")))?;
        Ok(Self {
            requirement: requirement.to_string(),
        })
    }

    /// Pin to a first-party binary: signed under our Team ID **and** carrying our
    /// designated identifier. Used both ways — the daemon verifies clients and the
    /// clients verify the daemon (mutual auth) — so only the genuine `secrets`
    /// binaries qualify, not any binary the team ever signed.
    pub fn first_party() -> Result<Self> {
        Self::new(&format!(
            "anchor apple generic and certificate leaf[subject.OU] = \"{}\" and identifier \"{}\"",
            super::TEAM_ID,
            super::BUNDLE_ID
        ))
    }
}

/// Read the peer's 32-byte `audit_token_t` from a Unix socket.
fn peer_audit_token(peer: BorrowedFd<'_>) -> Result<[u8; 32]> {
    let mut token = [0u8; 32];
    let mut len = token.len() as libc::socklen_t;
    // SAFETY: getsockopt writes up to `len` bytes into `token`; sizes match.
    let rc = unsafe {
        libc::getsockopt(
            peer.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(Error::CallerRejected(
            "could not read peer audit token (LOCAL_PEERTOKEN)".into(),
        ));
    }
    Ok(token)
}

impl CallerVerifier for CodeSignVerifier {
    fn verify(&self, peer: BorrowedFd<'_>) -> Result<CallerIdentity> {
        let requirement = self
            .requirement
            .parse::<SecRequirement>()
            .map_err(|e| Error::Backend(format!("invalid code requirement: {e}")))?;

        let token = peer_audit_token(peer)?;
        let data = CFData::from_buffer(&token);

        let mut attrs = GuestAttributes::new();
        attrs.set_audit_token(data.as_concrete_TypeRef());

        let code = SecCode::copy_guest_with_attribues(None, &attrs, Flags::NONE)
            .map_err(|e| Error::CallerRejected(format!("cannot resolve peer code: {e}")))?;

        code.check_validity(Flags::NONE, &requirement)
            .map_err(|e| Error::CallerRejected(format!("caller failed code requirement: {e}")))?;

        // Use the on-disk path as the stable code id + display name. `path()`
        // yields a CFURL (`file://…`); convert to a plain filesystem path so the
        // code id matches what operators put in `SECRETS_TRUST_CODE_ID` and stays
        // consistent with Linux's `/proc/<pid>/exe`. (Extracting Team ID + bundle
        // id needs SecCodeCopySigningInformation; deferred.)
        let path = code
            .path(Flags::NONE)
            .ok()
            .and_then(|u| u.to_path())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_string());
        let display = path.rsplit('/').next().unwrap_or(&path).to_string();
        Ok(CallerIdentity::new(display, Some(path)))
    }
}
