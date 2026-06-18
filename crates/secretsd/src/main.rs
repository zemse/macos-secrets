//! `secretsd` entry point. Builds a real daemon — software (passphrase)
//! custodian + the platform's caller verifier and approval provider — and serves
//! it on the per-user socket.
//!
//! Config via env:
//! - `SECRETS_PASSPHRASE` (required): KEK for the software custodian / escrow.
//! - `SECRETS_TRUST_CODE_ID` (optional, comma-separated): caller code ids treated
//!   as first-party (default-deny otherwise). On macOS a code id is the signed
//!   binary path; on Linux the `/proc/<pid>/exe` path.
//! - `SECRETS_SOCK` (optional): socket path override.
//! - `SECRETS_DIR` (optional): data-directory override. The default is a
//!   bundle-namespaced, platform-conventional path (see [`data_dir`]) — never a
//!   generic `~/.secrets`, which collides with unrelated tools.

use secrets_core::{
    AccessEngine, FileStore, OsRng, PassphraseCustodian, Policy, SystemClock, Vault,
};
use secrets_proto::default_socket_path;
use secretsd::Daemon;
use std::{error::Error, fs, os::unix::net::UnixListener, sync::Arc};

fn main() {
    if let Err(e) = run() {
        eprintln!("secretsd: {e}");
        std::process::exit(1);
    }
}

/// Bundle id used to namespace on-disk state (matches the launchd label / GUI).
const BUNDLE_ID: &str = "in.zemse.secrets";

/// Where the encrypted store lives. Resolution order:
/// 1. `SECRETS_DIR` — explicit override.
/// 2. `XDG_DATA_HOME/secrets` — honored on any platform when set.
/// 3. Platform default: macOS `~/Library/Application Support/<bundle id>`,
///    elsewhere `~/.local/share/secrets`.
///
/// Deliberately *not* `~/.secrets`: that generic name collides with other tools
/// (a root-owned `~/.secrets` from an unrelated daemon will silently break writes).
fn data_dir() -> std::path::PathBuf {
    use std::path::PathBuf;
    if let Ok(d) = std::env::var("SECRETS_DIR") {
        return PathBuf::from(d);
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("secrets");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let home = PathBuf::from(home);
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support").join(BUNDLE_ID)
    } else {
        home.join(".local/share/secrets")
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let sock = default_socket_path();
    let _ = fs::remove_file(&sock); // clear a stale socket

    let dir = data_dir();
    fs::create_dir_all(&dir)?;
    let store_path = dir.join("store.json");

    let passphrase = std::env::var("SECRETS_PASSPHRASE")
        .map_err(|_| "set SECRETS_PASSPHRASE (KEK for the software custodian / escrow)")?;

    let rng = Arc::new(OsRng);
    let vault = Vault::new(
        Box::new(FileStore::open(&store_path)?),
        vec![Box::new(PassphraseCustodian::new(
            passphrase.into_bytes(),
            rng.clone(),
        ))],
        rng,
    )?;

    // Default-deny; operators mark first-party callers explicitly.
    let mut policy = Policy::new();
    if let Ok(ids) = std::env::var("SECRETS_TRUST_CODE_ID") {
        for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            policy.trust(id);
        }
    }

    let engine = AccessEngine::new(
        vault,
        secrets_platform::default_approval(),
        policy,
        Box::new(SystemClock),
    );
    let verifier: Arc<dyn secrets_core::CallerVerifier> =
        Arc::from(secrets_platform::default_caller_verifier()?);
    let daemon = Daemon::new(engine, verifier);

    let listener = UnixListener::bind(&sock)?;
    {
        // Restrict the socket to this user (0600).
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    }
    eprintln!(
        "secretsd listening on {} ({})",
        sock.display(),
        secrets_platform::platform_name()
    );
    daemon.serve(listener)?;
    Ok(())
}
