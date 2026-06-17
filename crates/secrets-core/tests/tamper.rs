//! Negative/tamper tests: AEAD must reject any modification or wrong key.

use secrets_core::{Error, crypto};
use secrets_testkit::SeededRng;

#[test]
fn single_bit_flip_fails_auth() {
    let rng = SeededRng::new(1);
    let key = [3u8; 32];
    let mut sealed = crypto::seal(&key, b"topsecret", &rng).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    assert!(matches!(
        crypto::open(&key, &sealed),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn flip_in_ciphertext_body_fails() {
    let rng = SeededRng::new(2);
    let key = [9u8; 32];
    let mut sealed = crypto::seal(&key, b"abcdefghijklmnop", &rng).unwrap();
    // Flip a byte just after the 12-byte nonce (inside the ciphertext).
    sealed[13] ^= 0xFF;
    assert!(crypto::open(&key, &sealed).is_err());
}

#[test]
fn wrong_key_fails() {
    let rng = SeededRng::new(3);
    let sealed = crypto::seal(&[1u8; 32], b"x", &rng).unwrap();
    assert!(crypto::open(&[2u8; 32], &sealed).is_err());
}

#[test]
fn truncated_blob_fails_without_panic() {
    assert!(matches!(
        crypto::open(&[0u8; 32], b"short"),
        Err(Error::DecryptionFailed)
    ));
    assert!(crypto::open(&[0u8; 32], &[]).is_err());
}
