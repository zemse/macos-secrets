//! SSH agent protocol wire format (`draft-ietf-sshm-ssh-agent` / OpenSSH
//! `PROTOCOL.agent`). This is the **untrusted-bytes** surface (RESEARCH §6), so
//! parsing is *total*: it never panics or over-reads, returning `None` on any
//! malformed input. SE/YubiKey-backed signing is the platform piece (Phase 4
//! platform); this module is just the framing + message types.

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// A parsed agent request (the message payload, without the outer length frame).
#[derive(Debug, PartialEq, Eq)]
pub enum AgentRequest {
    RequestIdentities,
    SignRequest {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    /// Any other/unsupported message type — the agent answers FAILURE.
    Other(u8),
}

/// Cursor over SSH wire encoding: big-endian `u32`, and `string` = `u32` length
/// prefix + that many bytes. Every accessor is bounds-checked.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn u32(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(u32::from_be_bytes(s.try_into().ok()?))
    }
    fn string(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s.to_vec())
    }
}

/// Parse one agent request payload. Returns `None` on malformed input.
pub fn parse_request(msg: &[u8]) -> Option<AgentRequest> {
    let mut r = Reader::new(msg);
    match r.u8()? {
        SSH_AGENTC_REQUEST_IDENTITIES => Some(AgentRequest::RequestIdentities),
        SSH_AGENTC_SIGN_REQUEST => Some(AgentRequest::SignRequest {
            key_blob: r.string()?,
            data: r.string()?,
            flags: r.u32()?,
        }),
        other => Some(AgentRequest::Other(other)),
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Encode an `IDENTITIES_ANSWER` payload from `(key_blob, comment)` pairs.
pub fn encode_identities_answer(ids: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
    out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
    for (blob, comment) in ids {
        put_string(&mut out, blob);
        put_string(&mut out, comment.as_bytes());
    }
    out
}

/// Encode a `SIGN_RESPONSE` payload wrapping the signature blob.
pub fn encode_sign_response(signature: &[u8]) -> Vec<u8> {
    let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
    put_string(&mut out, signature);
    out
}

pub fn encode_failure() -> Vec<u8> {
    vec![SSH_AGENT_FAILURE]
}

/// Prefix a payload with its big-endian `u32` length for the wire.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}
