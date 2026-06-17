//! GPG `gpg.program` argument parsing + status-fd formatting.

use secrets_core::gpg::{self, GpgOp};

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn parses_sign_invocation() {
    assert_eq!(
        gpg::parse_args(&args(&["--status-fd=2", "-bsau", "ABC123"])),
        GpgOp::Sign {
            key: "ABC123".into()
        }
    );
}

#[test]
fn parses_split_sign_flags() {
    assert_eq!(
        gpg::parse_args(&args(&["-b", "-s", "-a", "-u", "KEYID"])),
        GpgOp::Sign {
            key: "KEYID".into()
        }
    );
}

#[test]
fn parses_verify_invocation() {
    assert_eq!(
        gpg::parse_args(&args(&["--status-fd=1", "--verify", "sig.asc", "-"])),
        GpgOp::Verify {
            signature_path: "sig.asc".into()
        }
    );
}

#[test]
fn version_probe_is_other() {
    assert_eq!(gpg::parse_args(&args(&["--version"])), GpgOp::Other);
}

#[test]
fn status_lines_have_the_markers_git_parses() {
    assert!(gpg::SIG_CREATED.starts_with("[GNUPG:] SIG_CREATED"));
    let v = gpg::good_sig_status("KEYID");
    assert!(v.contains("[GNUPG:] GOODSIG KEYID"));
    assert!(v.contains("[GNUPG:] VALIDSIG KEYID"));
}
