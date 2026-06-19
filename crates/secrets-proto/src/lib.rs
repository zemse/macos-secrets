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
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixStream,
    },
    path::Path,
};

/// Bumped on any breaking change to [`Request`] / [`Response`].
pub const PROTOCOL_VERSION: u32 = 0;

/// Maximum accepted frame size (16 MiB) — guards against oversized/garbage length headers.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

pub use secrets_core::ApprovalMode;

/// Parse an allow spec into an [`ApprovalMode`]: `ask` → prompt every time,
/// `never` → never prompt (insecure), or a duration (`30s`/`5m`/`1h`/`4h`) →
/// prompt once then reuse for that window. Shared by the CLI and GUI.
pub fn parse_allow(spec: &str) -> Result<ApprovalMode, String> {
    match spec.trim() {
        "ask" => Ok(ApprovalMode::Always),
        "never" => Ok(ApprovalMode::Never),
        other => Ok(ApprovalMode::Cached {
            seconds: parse_duration_secs(other)?,
        }),
    }
}

/// Render an [`ApprovalMode`] back into a compact allow spec for display —
/// the inverse of [`parse_allow`]. Shared by the CLI / TUI / GUI.
pub fn allow_label(mode: &ApprovalMode) -> String {
    match mode {
        ApprovalMode::Always => "ask".into(),
        ApprovalMode::Never => "never".into(),
        ApprovalMode::Cached { seconds } => fmt_duration(*seconds),
    }
}

/// Format a second count as the largest whole unit (`3600` → `1h`, `90` → `90s`).
fn fmt_duration(secs: u64) -> String {
    for (unit, sfx) in [(86400, 'd'), (3600, 'h'), (60, 'm')] {
        if secs % unit == 0 && secs >= unit {
            return format!("{}{sfx}", secs / unit);
        }
    }
    format!("{secs}s")
}

/// Parse `30s` / `5m` / `1h` / `4h` / `2d` (bare number = seconds) into seconds.
pub fn parse_duration_secs(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    let n: u64 = num.trim().parse().map_err(|_| {
        format!("invalid allow '{s}': use `ask`, `never`, or a duration like 5m/1h")
    })?;
    if n == 0 {
        return Err("allow duration must be > 0".into());
    }
    Ok(n * mult)
}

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
    /// Read a secret's current allow setting (no value, no presence prompt).
    ApprovalOf {
        name: String,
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
    Status {
        protocol_version: u32,
        ok: bool,
    },
    Names(Vec<String>),
    Value(Vec<u8>),
    /// A secret's current allow setting (reply to [`Request::ApprovalOf`]).
    Approval(ApprovalMode),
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

    /// The connected socket's fd — so the client can verify the *daemon's* peer
    /// identity (mutual auth) with a platform `CallerVerifier` before trusting it.
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}
