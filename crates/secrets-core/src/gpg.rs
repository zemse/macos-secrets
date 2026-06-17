//! GPG `gpg.program` interface (Phase 9, RESEARCH §6). git invokes our binary as
//! `gpg` and needs only **sign** + **verify**:
//! - sign:   `gpg --status-fd=2 -bsau <key>`  (payload on stdin, armored detached
//!           sig on stdout, `[GNUPG:] SIG_CREATED …` on fd 2)
//! - verify: `gpg --status-fd=1 --verify <sig> -`  (`GOODSIG`/`VALIDSIG` on fd 1)
//!
//! This module parses git's argument vector and formats the status lines git
//! looks for — both pure and testable. Emitting valid **OpenPGP** signature
//! packets from a Secure-Enclave P-256 key is the crypto/hardware piece
//! (deferred; P-256 OpenPGP interop is uncommon).

/// The operation git is asking `gpg.program` to perform.
#[derive(Debug, PartialEq, Eq)]
pub enum GpgOp {
    /// Detached, armored signature with the given key id (`-bsau <key>`).
    Sign { key: String },
    /// Verify a detached signature file (`--verify <sig> -`).
    Verify { signature_path: String },
    /// Anything else (e.g. `--version` probing) → behave like gpg or no-op.
    Other,
}

/// Parse the argument vector git passes to `gpg.program`.
pub fn parse_args(args: &[String]) -> GpgOp {
    if let Some(pos) = args.iter().position(|a| a == "--verify") {
        return match args.get(pos + 1) {
            Some(sig) => GpgOp::Verify {
                signature_path: sig.clone(),
            },
            None => GpgOp::Other,
        };
    }
    let signing = args.iter().any(|a| a == "-bsau")
        || (args.iter().any(|a| a == "-s") && args.iter().any(|a| a == "-b"));
    if signing {
        if let Some(pos) = args.iter().position(|a| a == "-u" || a == "-bsau") {
            if let Some(key) = args.get(pos + 1) {
                return GpgOp::Sign { key: key.clone() };
            }
        }
    }
    GpgOp::Other
}

/// Status-fd prefix git looks for after a successful sign.
pub const SIG_CREATED: &str = "[GNUPG:] SIG_CREATED ";

/// Status lines git looks for after a good verify (`GOODSIG` + `VALIDSIG`).
pub fn good_sig_status(key_id: &str) -> String {
    format!("[GNUPG:] GOODSIG {key_id}\n[GNUPG:] VALIDSIG {key_id}")
}
