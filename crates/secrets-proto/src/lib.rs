//! `secrets-proto` — wire types + framing for the client⇄daemon IPC, and
//! (Phase 4) the SSH-agent protocol (`draft-ietf-sshm-ssh-agent` / OpenSSH
//! `PROTOCOL.agent`).
//!
//! Framing is length-prefixed JSON: a 4-byte big-endian length followed by that
//! many bytes of `serde_json`. Small and transport-agnostic; the daemon runs it
//! over a Unix socket. Frames are capped to reject oversized/garbage input.

pub mod ssh;

use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
};

/// Bumped on any breaking change to [`Request`] / [`Response`].
pub const PROTOCOL_VERSION: u32 = 0;

/// Maximum accepted frame size (16 MiB) — guards against oversized/garbage length headers.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

pub use secrets_core::ApprovalMode;

/// A request from a client (CLI / TUI / GUI) to `secretsd`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Request {
    Status,
    List,
    Get {
        name: String,
    },
    Set {
        name: String,
        value: Vec<u8>,
        /// Allow setting for this secret (ask / never / cached-for-duration).
        approval: ApprovalMode,
    },
    /// Change only the allow setting of an existing secret (no value change).
    SetApproval {
        name: String,
        approval: ApprovalMode,
    },
    Delete {
        name: String,
    },
    /// List profile names.
    ProfileList,
    /// The secret names in a profile.
    ProfileShow {
        name: String,
    },
    /// Create or replace a profile with exactly `secrets`.
    ProfileSet {
        name: String,
        secrets: Vec<String>,
    },
    /// Delete a profile.
    ProfileDelete {
        name: String,
    },
}

/// The daemon's reply.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Response {
    Status { protocol_version: u32, ok: bool },
    Names(Vec<String>),
    Value(Vec<u8>),
    Ok,
    Error(String),
}

/// Write a length-prefixed JSON frame.
pub fn write_frame<W: Write>(w: &mut W, msg: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(msg).map_err(io::Error::other)?;
    if bytes.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds MAX_FRAME_LEN",
        ));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())?;
    w.write_all(&bytes)?;
    w.flush()
}

/// Read a length-prefixed JSON frame. Returns `UnexpectedEof` at a clean stream end.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame exceeds MAX_FRAME_LEN",
        ));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(io::Error::other)
}

/// Where clients and the daemon rendezvous: `$SECRETS_SOCK`, else
/// `$XDG_RUNTIME_DIR/.secretsd.sock`, else `$HOME/.secretsd.sock`.
pub fn default_socket_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("SECRETS_SOCK") {
        return p.into();
    }
    let base = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .or_else(|| std::env::var("HOME").ok())
        .unwrap_or_else(|| "/tmp".to_string());
    std::path::Path::new(&base).join(".secretsd.sock")
}

/// A blocking client over a Unix-socket connection to `secretsd`.
pub struct Client {
    stream: UnixStream,
}

impl Client {
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self {
            stream: UnixStream::connect(path)?,
        })
    }

    /// Send one request and read the daemon's reply.
    pub fn request(&mut self, req: &Request) -> io::Result<Response> {
        write_frame(&mut self.stream, req)?;
        read_frame(&mut self.stream)
    }
}
