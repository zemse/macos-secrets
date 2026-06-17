//! `secrets-proto` — wire types for the client⇄daemon IPC, and (Phase 4) the
//! SSH-agent protocol (`draft-ietf-sshm-ssh-agent` / OpenSSH `PROTOCOL.agent`).
//!
//! Transport-agnostic; the daemon frames these length-prefixed over a Unix
//! socket. Kept deliberately small and `serde`-derived. Untrusted bytes (the SSH
//! wire path) are parsed in an isolated component — see PLAN Phase 4.

use serde::{Deserialize, Serialize};

/// Bumped on any breaking change to [`Request`] / [`Response`].
pub const PROTOCOL_VERSION: u32 = 0;

/// A request from a client (CLI / TUI / GUI) to `secretsd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Status,
    List,
    Get { name: String },
    Set { name: String, value: Vec<u8> },
    Delete { name: String },
}

/// The daemon's reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Status { protocol_version: u32, ok: bool },
    Names(Vec<String>),
    Value(Vec<u8>),
    Ok,
    Error(String),
}
