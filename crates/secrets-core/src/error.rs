use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Core error type. Platform crates map their native errors into these.
#[derive(Debug, Error)]
pub enum Error {
    /// The requested backend/custodian/provider does not exist on this OS.
    #[error("not available on this platform: {0}")]
    Unsupported(&'static str),

    #[error("secret not found: {0}")]
    NotFound(String),

    /// The user denied or cancelled a presence prompt (Touch ID / token touch / passphrase).
    #[error("user approval was denied or cancelled")]
    ApprovalDenied,

    /// The connecting process failed caller verification (signature / peer creds).
    #[error("caller verification failed: {0}")]
    CallerRejected(String),

    /// AEAD authentication failed — ciphertext was tampered with or the wrong key was used.
    #[error("decryption/authentication failed")]
    DecryptionFailed,

    #[error("backend error: {0}")]
    Backend(String),
}
