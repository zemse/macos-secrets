# CLAUDE.md — build & run notes

See `README.md` for architecture, `RESEARCH.md` for the security model, `PLAN.md`
for the phase plan, `TASKS.md` for the backlog.

## Build / test gate

```sh
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets   # must be -D warnings clean
cargo test --workspace                    # 52 pass, 2 hardware #[ignore]
cargo check --target x86_64-unknown-linux-gnu --workspace   # cross-check Linux cfg from macOS
```

Hardware tests (Secure Enclave / Touch ID / Keychain) are `#[ignore]`:
`cargo test -- --ignored` — only meaningful on a real Mac with the entitlements.

## Installing into PATH (signed)

> **Policy: always update the installed binary after important changes.** Whenever
> you change `secrets` / `secretsd` / `secrets-gui` behaviour (not docs/tests-only),
> run `./packaging/macos/install.sh` so `~/.local/bin` + `~/Applications/Secrets.app`
> reflect the new code, then **retire the running daemon** so the new one is used:
> `pkill -f '\.local/bin/secretsd'; rm -f ~/.secretsd.sock` (it auto-spawns on the
> next CLI call). The CLI verifies the daemon's signature, so a stale daemon from a
> previous build/identifier is rejected until restarted. Don't report a change as
> "done/usable" until the installed binary carries it.

```sh
./packaging/macos/install.sh          # builds release, installs to ~/.local/bin, signs in place, builds Secrets.app
# PREFIX=/usr/local/bin SIGN_ID="Developer ID Application: …" ./packaging/macos/install.sh
# NO_APP=1 ./packaging/macos/install.sh   # skip the Secrets.app bundle
```

Signs **after** copying (signature is path-independent but must not be modified
afterwards) with team `F6243N2BNU`, **no entitlements** (the default keychain-KEK
custodian needs none; SE/iCloud modes need a provisioned .app). The daemon trusts
callers by installed path, so start it with:

```sh
export SECRETS_TRUST_CODE_ID="$HOME/.local/bin/secrets,$HOME/.local/bin/secrets-gui"
secretsd &
```

Re-run `install.sh` after any code change — rebuilding invalidates the signature.

## Running it on macOS (signed)

macOS caller verification pins callers to a code-signing requirement
(`anchor apple generic and certificate leaf[subject.OU] = "F6243N2BNU"`, the
**PrivacyTech** team — `TEAM_ID` in `crates/secrets-platform/src/macos.rs`).
Unsigned `cargo build` binaries are rejected at the socket. Sign both with a
cert whose OU is `F6243N2BNU`:

```sh
# find the identity (OU=F6243N2BNU, "PRIVACYTECH SOFTWARE (OPC) PRIVATE LIMITED")
security find-identity -v -p codesigning
ID="400F8033ABDC5B299EF7AA93479867784153333B"   # Apple Development: Soham Zemse (88UJ774YY4)

for b in secretsd secrets; do
  codesign --force --sign "$ID" --options runtime --timestamp ./target/debug/$b
done
codesign -dv --verbose=2 ./target/debug/secrets   # expect TeamIdentifier=F6243N2BNU
```

Then run the daemon + CLI (macOS needs **no passphrase** — plaintext per-file store):

```sh
export SECRETS_TRUST_CODE_ID="$PWD/target/debug/secrets"  # trust our signed CLI (code id = abs path)
export SECRETS_DIR="$HOME/Library/Application Support/in.privacytech.secrets"  # optional; this is the default
./target/debug/secretsd &

./target/debug/secrets set db/url                            # prompts (hidden, twice) on a TTY
echo -n "postgres://…" | ./target/debug/secrets set db/url   # or pipe / redirect a value in
./target/debug/secrets list
./target/debug/secrets get db/url                            # ← Touch ID prompt, returns value
./target/debug/secrets run -- ./app                         # inject secrets as env vars
```

## Config env vars (`secretsd`)

| Var | Required | Meaning |
|---|---|---|
| `SECRETS_PASSPHRASE` | Linux only | KEK for the passphrase custodian. If unset on Linux and a TTY is present, `secretsd` prompts at startup. Ignored on macOS (plaintext store). |
| `SECRETS_TRUST_CODE_ID` | yes (for mgmt) | Comma-sep code ids treated as first-party. macOS: signed binary's abs path; Linux: `/proc/<pid>/exe`. Default-deny otherwise. |
| `SECRETS_SOCK` | no | Unix socket path (default `$XDG_RUNTIME_DIR`/`$HOME` `/.secretsd.sock`, chmod 0600). |
| `SECRETS_DIR` | no | Data dir override. Default: macOS `~/Library/Application Support/in.privacytech.secrets`, Linux `~/.local/share/secrets` (or `$XDG_DATA_HOME/secrets`). |

## Storage (per-file, one file per secret)

The store is the data dir itself — one file per secret, so `get` parses only the
one it reads and `list` decodes filenames (cost doesn't grow with secret count).
Names are percent-encoded (`db/url` → `db%2Furl`); encoded names never contain
`.`, so `.meta`/`.tmp` extensions never collide.

- **macOS** (`PlaintextStore`): `<dir>/<enc-name>` is the **raw value** (catable),
  `<dir>/<enc-name>.meta` holds the approval mode. **No encryption** — dir `0700`,
  files `0600`. Readable by same-user processes (gh/aws-cli model), *not* the
  hardware threat model. Touch ID still gates daemon-mediated `get`.
- **Linux** (`PerFileStore` + Vault): `<dir>/<enc-name>.json` is an encrypted
  `SecretRecord` — AES-256-GCM `ciphertext` (`nonce||ct||tag`) + the DEK wrapped
  by the passphrase custodian. Only as safe as the passphrase.

## Gotchas (learned the hard way)

- **Daemon aux state lives in `<dir>/.state/`** (e.g. `profiles.json`), never beside
  the per-secret files — otherwise it surfaces as a phantom secret (`profiles`) and
  collides with a real secret of that name. Stores skip dotted names + non-files.
- **Default dir is NOT `~/.secrets`** — that generic name collides; a root-owned
  `~/.secrets` from an unrelated tool silently breaks writes with `os error 13`.
- **macOS code id is the binary's filesystem path** (via `CFURL::to_path`), not a
  `file://` URL — must match `SECRETS_TRUST_CODE_ID` exactly.
- **Entitlements plists can't contain XML comments** — AMFI's parser rejects them
  (`AMFIUnserializeXML: syntax error`) and `codesign --entitlements` fails.
- **Touch ID `localizedReason`** is shown after an OS "<app> is trying to "
  prefix — keep `reason()` a verb phrase so the sentence reads correctly.
- **Ad-hoc signing won't satisfy** the requirement (`anchor apple generic` needs
  a real Apple-issued cert).
- **Distribution** needs a **Developer ID Application** cert under team
  `F6243N2BNU` + notarization (`packaging/macos/release.sh`, full runbook in
  `SHIPPING.md`) — the Apple Development cert above is fine for local runtime
  verification only. The personal-team Developer ID cert (`Q85C5Q4JLB`) can't
  ship either: it'd fail the OU-pinned caller requirement.
