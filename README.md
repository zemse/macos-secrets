# secrets

A hardware-backed secrets manager: a daemon (`secretsd`) holds secrets in an
encrypted store and vends them to *authorized* processes on request — instead of
secrets living in plaintext `.env` / config files that any process can scrape.
Surfaces: CLI (`secrets`), TUI, and a macOS AppKit GUI. Doubles as an SSH agent
(and, later, a GPG signer).

Confidentiality comes from **hardware-backed key custodians (Secure Enclave /
YubiKey) + a user-presence prompt**, not from where the file sits. See
[RESEARCH.md](./RESEARCH.md) for the security model and [PLAN.md](./PLAN.md) for
the build plan.

> **Status:** Phase 0 (scaffolding). The workspace builds on macOS and Linux;
> backends, daemon, and UIs are stubs. Backlog in [TASKS.md](./TASKS.md).

## Architecture: three orthogonal axes

A protected secret is one point on each axis (RESEARCH §4.1, §5.1):

- **Storage** — *where* the encrypted bytes live (`SecretStore`).
- **Custodian** — *what* protects the data-encryption key, without releasing it (`KeyCustodian`).
- **Approval** — *who* approved this access (`ApprovalProvider`).

## Platform support matrix

| Backend | Axis | macOS | Linux | Notes |
|---|---|:---:|:---:|---|
| Sandbox-file store | storage | ✅ | ✅ | Our AEAD format; arbitrary size / large files. Only as safe as its custodian. |
| Keychain store | storage | ✅ | ❌ | Apple data-protection keychain; KB-scale, ACL'd, iCloud-syncable. |
| Secure-Enclave custodian | custodian | ✅ | ❌ | P-256 key, ECIES DEK wrap; biometric ACL. macOS default. |
| YubiKey custodian | custodian | ✅ | ✅ | PIV via CryptoTokenKit (macOS) or PC/SC (Linux). |
| Passphrase custodian | custodian | ✅ | ✅ | Argon2id KEK; portable baseline + recovery/escrow. |
| AWS KMS custodian | custodian | ⏳ | ⏳ | Deferred (TASKS.md); cross-platform. |
| TPM 2.0 custodian | custodian | — | ⏳ | Deferred; Linux. |
| Biometric approval (LAContext) | presence | ✅ | ❌ | Touch ID. |
| YubiKey-touch / passphrase approval | presence | ✅ | ✅ | Hardware touch, or TTY/passphrase confirm. |

**Caller verification:** macOS uses the audit token + code-signing requirement
(Team ID pinned). Linux uses `SO_PEERCRED` + `/proc/<pid>/exe` (best-effort, no
signing chain) — so on Linux the approval prompt carries more of the trust
(RESEARCH §10.2).

## Workspace layout

| Crate | Kind | Role |
|---|---|---|
| `secrets-core` | lib | 🌐 Traits (store/custodian/approval), crypto, policy, audit. No platform `cfg`. |
| `secrets-proto` | lib | 🌐 IPC + (later) SSH-agent wire types. |
| `secrets-platform` | lib | The only crate with platform `cfg` + `unsafe`/FFI (macOS / Linux modules). |
| `secrets-tui` | lib | 🌐 ratatui UI (primary Linux GUI surface). |
| `secretsd` | bin | The broker daemon. |
| `secrets-bin` | bin | The `secrets` CLI (binary name: `secrets`). |
| `secrets-gui` | bin | 🍎 macOS AppKit GUI (objc2); stub on other targets. |

## Building

```sh
cargo build --workspace          # native build
cargo test --workspace
cargo check --target x86_64-unknown-linux-gnu --workspace   # cross-check the Linux cfg path from macOS
```

Requires Rust (edition 2024, ≥ 1.85). CI builds + tests on macOS and Linux, and
cross-checks the Linux path from macOS.

## License

MIT OR Apache-2.0.
