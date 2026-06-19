//! `secretsd` entry point. Builds a real daemon — the platform's at-rest backend
//! + caller verifier + approval provider — and serves it on the per-user socket.
//!
//! At-rest model differs by platform (see [`build_engine`]):
//! - **macOS**: plaintext per-file store, no passphrase. The Secure Enclave /
//!   Touch ID approval gates the daemon-mediated path; confidentiality at rest
//!   rests on the `0700` data dir.
//! - **Linux**: encrypted per-file store; the passphrase custodian's KEK is taken
//!   from `SECRETS_PASSPHRASE` if set, else prompted on the TTY at startup.
//!
//! Config via env:
//! - `SECRETS_PASSPHRASE` (Linux): KEK for the passphrase custodian. If unset and
//!   a TTY is present, the daemon prompts for it. Ignored on macOS.
//! - `SECRETS_TRUST_CODE_ID` (comma-separated): caller code ids treated as
//!   first-party (default-deny otherwise). macOS: the signed binary path; Linux:
//!   the `/proc/<pid>/exe` path.
//! - `SECRETS_SOCK`: socket path override.
//! - `SECRETS_DIR`: data-directory override. The default is a bundle-namespaced,
//!   platform-conventional path (see [`data_dir`]) — never a generic `~/.secrets`,
//!   which collides with unrelated tools.

use secrets_core::{AccessEngine, Policy, SystemClock};
use secrets_proto::default_socket_path;
use secretsd::Daemon;
use std::{error::Error, fs, os::unix::net::UnixListener, path::Path, sync::Arc};

fn main() {
    if let Err(e) = run() {
        eprintln!("secretsd: {e}");
        std::process::exit(1);
    }
}

/// Bundle id used to namespace on-disk state (matches the launchd label / GUI).
const BUNDLE_ID: &str = "in.privacytech.secrets";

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

/// Default-deny policy; operators mark first-party callers via `SECRETS_TRUST_CODE_ID`.
fn build_policy() -> Policy {
    let mut policy = Policy::new();
    if let Ok(ids) = std::env::var("SECRETS_TRUST_CODE_ID") {
        for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            policy.trust(id);
        }
    }
    policy
}

/// macOS: encrypted per-file store. The DEK is wrapped by a keychain-resident KEK
/// ([`KeychainKekCustodian`]) — encryption at rest with no provisioning profile.
/// Each `get` is gated by the LAContext approval prompt. Toggles:
/// - `SECRETS_PLAINTEXT=1` — fall back to the unencrypted [`PlaintextStore`].
/// - `SECRETS_SE=1` — use the Secure Enclave custodian instead (hardware-bound
///   keys; requires the daemon to ship as a provisioned `.app`, else key
///   persistence fails with errSecMissingEntitlement).
/// - `SECRETS_ICLOUD=1` — store records + KEK as synchronizable keychain items so
///   they sync across the user's devices via iCloud Keychain (RESEARCH §9).
#[cfg(target_os = "macos")]
fn build_engine(dir: &Path) -> Result<AccessEngine, Box<dyn Error>> {
    use secrets_core::{KeyCustodian, OsRng, PerFileStore, PlaintextStore, Vault};
    use secrets_platform::macos::{KeychainKekCustodian, KeychainStore, SecureEnclaveCustodian};

    let approval = secrets_platform::default_approval();
    let clock = Box::new(SystemClock);

    if std::env::var_os("SECRETS_PLAINTEXT").is_some() {
        eprintln!("secretsd: SECRETS_PLAINTEXT set — storing values UNENCRYPTED (dir perms only)");
        return Ok(AccessEngine::new(
            PlaintextStore::open(dir)?,
            approval,
            build_policy(),
            clock,
        ));
    }

    let rng = Arc::new(OsRng);

    if std::env::var_os("SECRETS_ICLOUD").is_some() {
        eprintln!("secretsd: SECRETS_ICLOUD set — records + KEK sync via iCloud Keychain");
        let vault = Vault::new(
            Box::new(KeychainStore::synced()),
            vec![Box::new(KeychainKekCustodian::synced(rng.clone()))],
            rng,
        )?;
        return Ok(AccessEngine::new(vault, approval, build_policy(), clock));
    }
    let custodian: Box<dyn KeyCustodian> = if std::env::var_os("SECRETS_SE").is_some() {
        Box::new(SecureEnclaveCustodian::without_presence_gate(
            "in.privacytech.secrets.dek",
        ))
    } else {
        Box::new(KeychainKekCustodian::new(rng.clone()))
    };
    let vault = Vault::new(Box::new(PerFileStore::open(dir)?), vec![custodian], rng)?;
    Ok(AccessEngine::new(vault, approval, build_policy(), clock))
}

/// Linux: encrypted per-file store under a passphrase-derived KEK.
#[cfg(not(target_os = "macos"))]
fn build_engine(dir: &Path) -> Result<AccessEngine, Box<dyn Error>> {
    use secrets_core::{OsRng, PassphraseCustodian, PerFileStore, Vault};
    let passphrase = read_passphrase()?;
    let rng = Arc::new(OsRng);
    let vault = Vault::new(
        Box::new(PerFileStore::open(dir)?),
        vec![Box::new(PassphraseCustodian::new(
            passphrase.into_bytes(),
            rng.clone(),
        ))],
        rng,
    )?;
    Ok(AccessEngine::new(
        vault,
        secrets_platform::default_approval(),
        build_policy(),
        Box::new(SystemClock),
    ))
}

/// Linux passphrase source: `SECRETS_PASSPHRASE` if set (for systemd
/// `EnvironmentFile` use), otherwise an interactive TTY prompt at startup.
///
/// NOTE: the prompt currently echoes — switching to a no-echo read (rpassword /
/// termios) is a tracked follow-up.
#[cfg(not(target_os = "macos"))]
fn read_passphrase() -> Result<String, Box<dyn Error>> {
    use std::io::Write;
    if let Ok(p) = std::env::var("SECRETS_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    eprint!("Enter secrets passphrase: ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        return Err("no passphrase: set SECRETS_PASSPHRASE or run with a TTY".into());
    }
    let p = line.trim_end_matches(['\n', '\r']).to_string();
    if p.is_empty() {
        return Err("empty passphrase".into());
    }
    Ok(p)
}

fn run() -> Result<(), Box<dyn Error>> {
    let sock = default_socket_path();
    let _ = fs::remove_file(&sock); // clear a stale socket

    let dir = data_dir();
    let engine = build_engine(&dir)?;
    // Daemon aux state lives in a dotted subdir, NOT beside the per-secret files —
    // otherwise `profiles.json` would surface as a phantom secret named `profiles`
    // (and a real secret named `profiles` would collide with it). The stores skip
    // dotted names and non-files, so `.state/` is never enumerated.
    let state_dir = dir.join(".state");
    fs::create_dir_all(&state_dir)?;
    let profiles = secrets_core::Profiles::open(state_dir.join("profiles.json"))?;
    let verifier: Arc<dyn secrets_core::CallerVerifier> =
        Arc::from(secrets_platform::default_caller_verifier()?);
    let daemon = Daemon::new(engine, verifier, profiles);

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
