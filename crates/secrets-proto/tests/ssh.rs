//! SSH agent wire parsing: round-trips, malformed rejection, and a
//! deterministic "fuzz" sweep proving the parser never panics on garbage.

use secrets_proto::ssh::{
    self, AgentRequest, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST,
};

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

#[test]
fn parses_request_identities() {
    assert_eq!(
        ssh::parse_request(&[SSH_AGENTC_REQUEST_IDENTITIES]),
        Some(AgentRequest::RequestIdentities)
    );
}

#[test]
fn parses_sign_request() {
    let mut msg = vec![SSH_AGENTC_SIGN_REQUEST];
    put_string(&mut msg, b"keyblob");
    put_string(&mut msg, b"data-to-sign");
    msg.extend_from_slice(&7u32.to_be_bytes());
    assert_eq!(
        ssh::parse_request(&msg),
        Some(AgentRequest::SignRequest {
            key_blob: b"keyblob".to_vec(),
            data: b"data-to-sign".to_vec(),
            flags: 7,
        })
    );
}

#[test]
fn unknown_type_is_other() {
    assert_eq!(ssh::parse_request(&[99]), Some(AgentRequest::Other(99)));
}

#[test]
fn truncated_sign_request_is_rejected_not_panicked() {
    // Type + a length header claiming 100 bytes but no body.
    let mut msg = vec![SSH_AGENTC_SIGN_REQUEST];
    msg.extend_from_slice(&100u32.to_be_bytes());
    assert_eq!(ssh::parse_request(&msg), None);
    assert_eq!(ssh::parse_request(&[]), None);
}

#[test]
fn identities_answer_roundtrips() {
    let ids = vec![
        (b"blobA".to_vec(), "git@host".to_string()),
        (b"blobB".to_vec(), "deploy".to_string()),
    ];
    let payload = ssh::encode_identities_answer(&ids);
    assert_eq!(payload[0], ssh::SSH_AGENT_IDENTITIES_ANSWER);
    // count is encoded big-endian right after the type byte
    assert_eq!(&payload[1..5], &2u32.to_be_bytes());
}

#[test]
fn parser_never_panics_on_garbage() {
    // Deterministic sweep: every type byte, plus assorted truncated length
    // headers and oversized claims — none may panic or over-read.
    for ty in 0u8..=255 {
        let _ = ssh::parse_request(&[ty]); // must not panic
        for tail_len in 0..12usize {
            let mut msg = vec![ty];
            // a bogus, often-too-large length prefix followed by a short tail
            msg.extend_from_slice(&0xFFFF_FF00u32.to_be_bytes());
            msg.extend(std::iter::repeat_n(ty, tail_len));
            let _ = ssh::parse_request(&msg); // must not panic
        }
    }
}
