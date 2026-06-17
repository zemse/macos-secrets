//! AEAD primitives shared by stores and custodians.
//!
//! Default: **AES-256-GCM** (hardware-accelerated on Apple silicon and modern
//! x86). Nonces are 96-bit, drawn from the injected [`Rng`] and prepended to the
//! ciphertext — `sealed = nonce(12) || ciphertext || tag(16)`. We control nonce
//! generation, so GCM is safe here (RESEARCH §4); XChaCha20-Poly1305 / AES-GCM-SIV
//! can be added as alternate algorithms behind the same API.

use crate::{
    Error, Result,
    rng::{Rng, RngExt},
};
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use zeroize::Zeroizing;

/// Size of an AES-256 key in bytes.
pub const KEY_LEN: usize = 32;
/// Size of the 96-bit GCM nonce in bytes.
pub const NONCE_LEN: usize = 12;

/// Encrypt `plaintext` under `key`, returning `nonce || ciphertext || tag`.
pub fn seal(key: &[u8; KEY_LEN], plaintext: &[u8], rng: &dyn Rng) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce_bytes: [u8; NONCE_LEN] = rng.gen_array();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| Error::Backend("AEAD encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a `nonce || ciphertext || tag` blob produced by [`seal`]. Returns
/// [`Error::DecryptionFailed`] on a wrong key or any tampering (AEAD auth).
pub fn open(key: &[u8; KEY_LEN], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN {
        return Err(Error::DecryptionFailed);
    }
    let (nonce_bytes, ct) = sealed.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| Error::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}
