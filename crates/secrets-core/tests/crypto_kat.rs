//! Known-answer test: pin that `crypto::open` really is AES-256-GCM, using the
//! McGrew–Viega GCM Test Case 14 (all-zero key + IV, 16 zero plaintext bytes).
//! Guards against an accidental cipher/parameter change.

use secrets_core::crypto;

#[test]
fn aes256gcm_known_answer_tc14() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let ciphertext = hex::decode("cea7403d4d606b6e074ec5d3baf39d18").unwrap();
    let tag = hex::decode("d0d1c8a799996bf0265b98b5d48ab919").unwrap();

    // Our on-wire layout is nonce || ciphertext || tag.
    let mut sealed = Vec::new();
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    sealed.extend_from_slice(&tag);

    let pt = crypto::open(&key, &sealed).expect("KAT vector must decrypt");
    assert_eq!(&pt[..], &[0u8; 16]);
}
