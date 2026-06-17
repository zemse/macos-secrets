//! Property tests: AEAD round-trips for arbitrary inputs, and nonce uniqueness.

use proptest::prelude::*;
use secrets_core::crypto;
use secrets_testkit::SeededRng;
use std::collections::HashSet;

proptest! {
    #[test]
    fn seal_open_roundtrip(plaintext in proptest::collection::vec(any::<u8>(), 0..4096), kb in any::<u8>()) {
        let key = [kb; 32];
        let rng = SeededRng::new(0xC0FFEE);
        let sealed = crypto::seal(&key, &plaintext, &rng).unwrap();
        let opened = crypto::open(&key, &sealed).unwrap();
        prop_assert_eq!(&opened[..], &plaintext[..]);
    }
}

#[test]
fn nonces_are_unique_under_os_rng() {
    let key = [0u8; 32];
    let rng = secrets_core::OsRng;
    let mut seen = HashSet::new();
    for _ in 0..2000 {
        let sealed = crypto::seal(&key, b"x", &rng).unwrap();
        let nonce = sealed[..12].to_vec();
        assert!(seen.insert(nonce), "nonce reuse detected");
    }
}
