# secrets

A hardware-backed secrets manager. A daemon (`secretsd`) holds your secrets in
an encrypted, per-file store and vends them to *authorized* processes on request,
gated by a Touch ID prompt, instead of secrets living in plaintext `.env` /
config files that any process on your machine can read.

Confidentiality comes from **hardware-backed key custodians (Secure Enclave /
Keychain / YubiKey) plus a user-presence check**, not from where the file sits.
See [SECURITY.md](./SECURITY.md) and [RESEARCH.md](./RESEARCH.md) for the full
threat model.

<p align="center">
  <img src="docs/touchid-prompt.png" alt="Touch ID prompt: secretsd wants to use secret db/url" width="380">
</p>

Every daemon-mediated `get` is gated by a presence check like the one above. The
caller is verified by its code signature (Team ID pinned), so only first-party,
signed binaries can talk to the daemon, and the user still approves the access.

## What you get

- **`secrets` CLI** — `set` / `get` / `list` / `delete`, `allow` (per-secret
  approval mode), `run` (inject selected secrets as env vars into a child
  process), `profile` (named groups of secrets), and git `smudge`/`clean`
  filters that fill `{{secret:NAME}}` placeholders on checkout.
- **TUI** (`secrets tui`) — a full terminal manager: add / edit / delete /
  reveal secrets, manage profiles, set approval modes, live filter, clipboard
  copy via OSC 52.
- **macOS app** (`Secrets.app`) — an AppKit GUI, launchable from Finder /
  Spotlight.
- **`secretsd` daemon** — the broker. The CLI auto-spawns it on first use; it
  verifies every caller's signature and gates reads behind the approval prompt.

## Quick start (macOS)

```sh
./packaging/macos/install.sh          # builds release, installs to ~/.local/bin, signs, builds Secrets.app

secrets set db/url                                  # prompts (hidden, twice) on a TTY
echo -n "postgres://…" | secrets set db/url         # or pipe a value in
secrets set db/url "postgres://…"                   # or inline (lands in shell history; least preferred)

secrets list
secrets get db/url                                  # ← Touch ID prompt, returns the value
secrets run -s db/url -- ./app                      # run ./app with db/url injected as $DB_URL
```

The daemon needs no passphrase on macOS (per-file store, key wrapped under a
Keychain KEK by default). On Linux the store is encrypted with an Argon2id
passphrase custodian (`SECRETS_PASSPHRASE`, or a TTY prompt at startup).

## Approval modes

Each secret carries an approval mode, settable at `set` time or later with
`secrets allow <name> <spec>`:

- `ask` (default) — prompt on every read.
- `<duration>` (`30s` / `5m` / `1h`) — prompt once, then reuse for that window.
- `never` — always allow, no prompt (insecure; use sparingly).

## Architecture: three orthogonal axes

A protected secret is one point on each axis (RESEARCH §4.1, §5.1):

- **Storage** — *where* the encrypted bytes live (`SecretStore`).
- **Custodian** — *what* protects the data-encryption key, without releasing it (`KeyCustodian`).
- **Approval** — *who* approved this access (`ApprovalProvider`).

## Platform support matrix

| Backend | Axis | macOS | Linux | Notes |
|---|---|:---:|:---:|---|
| Per-file store | storage | ✅ | ✅ | One file per secret; O(1) get, cheap list. macOS plaintext (`0600`); Linux AES-256-GCM at rest. |
| Keychain KEK custodian | custodian | ✅ | ❌ | DEK wrapped under a login-keychain key; no provisioning profile needed. macOS default. |
| Secure-Enclave custodian | custodian | ✅ | ❌ | P-256 key, ECIES DEK wrap; biometric ACL. Needs a provisioned `.app` (`SECRETS_SE=1`). |
| Passphrase custodian | custodian | ✅ | ✅ | Argon2id KEK; Linux default + portable recovery/escrow. |
| YubiKey custodian | custodian | ⏳ | ⏳ | PIV via CryptoTokenKit (macOS) / PC/SC (Linux). Deferred. |
| AWS KMS / TPM 2.0 custodian | custodian | ⏳ | ⏳ | Deferred (TASKS.md). |
| Biometric approval (LAContext) | presence | ✅ | ❌ | Touch ID. |
| Passphrase approval | presence | ✅ | ✅ | TTY / passphrase confirm. |

**Caller verification:** macOS uses the audit token + a code-signing requirement
(Team ID *and* bundle identifier pinned). Linux uses `SO_PEERCRED` +
`/proc/<pid>/exe` (best-effort, no signing chain), so on Linux the approval
prompt carries more of the trust (RESEARCH §10.2).

## Workspace layout

| Crate | Kind | Role |
|---|---|---|
| `secrets-core` | lib | 🌐 Traits (store/custodian/approval), crypto, policy, audit. No platform `cfg`. |
| `secrets-proto` | lib | 🌐 IPC + (planned) SSH-agent wire types. |
| `secrets-platform` | lib | The only crate with platform `cfg` + `unsafe`/FFI (macOS / Linux modules). |
| `secrets-tui` | lib | 🌐 ratatui terminal UI. |
| `secretsd` | bin | The broker daemon. |
| `secrets-bin` | bin | The `secrets` CLI (binary name: `secrets`). |
| `secrets-gui` | bin | 🍎 macOS AppKit GUI (objc2); stub on other targets. |

## Building

```sh
cargo build --workspace          # native build
cargo test --workspace           # unit + integration tests
cargo check --target x86_64-unknown-linux-gnu --workspace   # cross-check the Linux cfg path from macOS
```

Requires Rust (edition 2024, ≥ 1.85). CI builds + tests on macOS and Linux,
cross-checks the Linux path from macOS, and runs `cargo-deny`. Hardware tests
(Secure Enclave / Touch ID / Keychain) are `#[ignore]` and only meaningful on a
real Mac with the right entitlements.

See [CLAUDE.md](./CLAUDE.md) for build/run notes, [SHIPPING.md](./SHIPPING.md)
for the signed-release pipeline, and [TASKS.md](./TASKS.md) for the backlog.

## Status

Working on macOS and Linux: encrypted per-file store, the `secretsd` broker with
mutual caller authentication and auto-spawn, the `secrets` CLI, the TUI, and the
`Secrets.app` GUI. SSH-agent / GPG-signer surfaces and the YubiKey / KMS / TPM
custodians are on the roadmap (see [TASKS.md](./TASKS.md)). Signed, notarized
distribution is wired up (`packaging/`) pending an organization Developer ID
certificate.

## License

Licensed under either of [MIT](./LICENSE-MIT) or
[Apache-2.0](./LICENSE-APACHE) at your option.
