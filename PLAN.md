# `secrets` — Implementation Plan

Step-by-step, checkboxed. Built bottom-up: encrypted store → daemon + caller auth → CLI → SSH agent → TUI → GUI → packaging → (later) sync/GPG/FSKit. Rationale and citations live in [RESEARCH.md](./RESEARCH.md); this file is the build backlog.

Legend: 🔒 security-critical (needs review + tests) · 🍎 macOS-only, `#[cfg(target_os="macos")]` (Apple/ObjC FFI, no Swift) · 🐧 Linux-only, `#[cfg(target_os="linux")]` · 🌐 cross-platform · ⏳ deferred / later phase.

**Cross-platform invariant:** the workspace MUST compile and test on **both Linux and macOS**. macOS-only APIs (Keychain, Secure Enclave, code-signing, LAContext) are `cfg`-gated and unavailable backends fail at runtime with a clear error — never a panic or compile break (RESEARCH §4.2, §10.2).

---

## Phase 0 — Decisions & scaffolding ✅
- [x] Confirm the four open decisions (RESEARCH §11) — **all four recommendations adopted**: direct-download/Homebrew only for v1 (no MAS build); explicit shims + defer FSKit; custom `LAContext` prompt early; SSH-signing first, GPG later/optional.
- [x] Apple Developer **Team ID**: **`F6243N2BNU`** (PRIVACYTECH SOFTWARE) — used for the macOS code-signing `SecRequirement` and signing/notarization. (Personal team `Q85C5Q4JLB` available as fallback.)
- [x] Bundle identifiers: `in.zemse.secrets` (GUI/host), `in.zemse.secrets.daemon` (agent), `in.zemse.secrets.parser` (untrusted-input parser), shared `keychain-access-groups = $(AppIdentifierPrefix)in.zemse.secrets`.
- [x] `git init` (branch `main`); Cargo workspace created (`resolver = "3"`, edition 2024, MSRV 1.85) under `crates/`.
- [x] Workspace crates: `secrets-core` (🌐 traits — no `cfg`), `secrets-proto` (🌐 IPC/SSH wire), `secrets-platform` (cfg-split FFI), `secrets-tui` (🌐 lib), `secretsd` (daemon bin), `secrets-bin` (CLI — binary `secrets`; package renamed from `secrets-cli`, which is taken on crates.io), `secrets-gui` (🍎 AppKit, macOS-only, stub elsewhere). `unsafe`/FFI quarantined to `secrets-platform`/`secrets-gui`. *(Crates are `publish = false` until a publish pass — names verified free on crates.io; `secrets`/`secrets-cli` are taken so binary≠package name.)*
- [x] **Cross-platform scaffolding:** `secrets-platform` has `#[cfg(target_os="macos")]`/`#[cfg(target_os="linux")]` modules; platform deps go under `[target.'cfg(...)'.dependencies]`; `secrets-gui` is macOS-only and compiles to a stub on Linux. **Verified: `cargo build`+`clippy -D warnings`+`test` pass natively, and `cargo check --target x86_64-unknown-linux-gnu --workspace` passes (Linux cfg path type-checks from macOS).**
- [x] CI (`.github/workflows/ci.yml`): fmt + clippy(-Dwarnings) + build + test on **macOS and Linux** runners; a cross-check-linux-from-macOS job; `cargo-deny` (advisories/licenses/sources via `deny.toml`). *(`cargo-audit` overlaps `cargo-deny advisories`; using deny.)*
- [x] **Platform-support matrix** in `README.md` (backends/custodians/approval per OS + caller-auth degradation).
- [x] `TASKS.md` created (deferred backends, deferred phases, open items).
- [ ] ⏳ *Deferred to when signing matters (Phase 7):* enroll the App IDs / `keychain-access-groups` under team `F6243N2BNU` in the Developer portal (needs the paid account active).

## Phase 1 — Encrypted store, backend abstraction, key custodians (🔒 foundation)
Two orthogonal axes — **storage backends** (where bytes live) × **key custodians** (what protects the DEK / signs). RESEARCH §4.1.

**Backend abstraction (🌐 all in `secrets-core`, no `cfg`):**
- [ ] `SecretStore` trait (storage axis): `put`/`get`/`list`/`delete` of opaque encrypted records + a `Capabilities` descriptor (max size, supports-large-files, syncable, platforms). 🔒
- [ ] `KeyCustodian` trait (protection axis): `wrap(dek)` / `unwrap(blob)` (and later `sign`) without releasing key material + `Capabilities` (hardware-bound, per-access-presence, needs-device-present, platforms). 🔒
- [ ] `ApprovalProvider` trait (presence axis — RESEARCH §5.1): `require_approval(reason)`; impls registered per platform. (Providers built in Phase 2.) 🔒
- [ ] Backend registry: expose only backends/custodians/providers available on the **running OS** (RESEARCH §4.2); selecting an unavailable one → clean runtime error, never panic. Capability/combo validation; per-machine default (macOS: sandbox-file × SE; Linux: sandbox-file × {YubiKey \| passphrase}). Surface capabilities to CLI/TUI/GUI for per-secret / per-namespace selection.

**Storage backends:**
- [ ] 🌐 **Sandbox-file store** (arbitrary size, large files): secret schema `{ id, name/namespace, value (ciphertext+nonce+tag), backend-refs, approval-mode, metadata, created/updated, version }` (encrypted SQLite via `rusqlite` vs structured encrypted blob); path resolution, atomic writes, versioning/migration header. AEAD: AES-256-GCM default (`ring` or RustCrypto `aes-gcm`); pluggable XChaCha20-Poly1305 / AES-GCM-SIV (**RustCrypto only — `ring` supports neither**). Per-secret unique nonces; `zeroize` all key/plaintext buffers. *Portable — but it is only as safe as its custodian (esp. on Linux, where there's no OS store behind it).* 🔒
- [ ] 🍎 **Keychain store** (KB-scale, ACL'd, iCloud-syncable): `kSecClassGenericPassword` + `kSecUseDataProtectionKeychain` + `SecAccessControl`; enforce a size guard; expose a `synchronizable` option. *macOS-only; not registered on Linux.* 🔒

**Key custodians:**
- [ ] 🍎 **Secure-Enclave custodian** (macOS default): create P-256 key (`security-framework` / `secure-enclave-rs`) with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + `SecAccessControl` (`.userPresence` / `.biometryCurrentSet`); ECIES wrap/unwrap of the DEK (`ECIESEncryptionCofactorVariableIVX963SHA256AESGCM`); store SE key as opaque blob in a `kSecClassGenericPassword` item (Secretive pattern). 🔒
- [ ] 🌐 **YubiKey custodian:** PIV ECC key wrap/sign. **Prefer a single `pcsc`/`yubikey`-crate path that works on both OSes**; (macOS alt: CryptoTokenKit→`SecKey`, Secretive `SmartCardSecretKit` pattern). Handle token-absent / touch-required / PIN states. The token's **touch-to-sign is the natural Linux presence proof** (§5.1). 🔒
- [ ] 🌐 **Passphrase (software) custodian:** Argon2id-derived KEK; the portable baseline + recovery/escrow path (below). 🔒
- [ ] ⏳ AWS KMS custodian (🌐, `aws-sdk-kms`) and TPM 2.0 (🐧, `tss-esapi`) — deferred to TASKS.md; the abstraction must not preclude them.

**DEK lifecycle & recovery:**
- [ ] Per-secret (or per-namespace) DEK: generate, wrap with the secret's chosen custodian, hold in memory only transiently, `zeroize` after use. (Per-secret wrapping makes per-secret biometric gating *cryptographic*, not just policy — review item A.) 🔒
- [ ] **Recovery:** the passphrase custodian independently wraps each DEK as escrow (mechanism here in core; `secrets recover` command in Phase 3). Threat-model note: the escrow blob is brute-forceable offline → security ceiling = max(SE/biometric, passphrase strength); Argon2id params are security-critical (review item B). 🔒

**Tests & docs:**
- [ ] Unit tests per backend/custodian combo: round-trip encrypt/decrypt, tamper detection (AEAD failure), wrong-key/wrong-custodian failure, recovery from passphrase, migration, keychain size-guard, YubiKey token-absent handling. Core tests run on **both** OS runners; macOS-only backend tests `cfg`-gated.
- [ ] Threat-model doc: confidentiality rests on the chosen **custodian (SE / YubiKey) + presence**, not on container/keychain location (RESEARCH §3); document each backend's guarantees **and the weaker Linux story** (no SE/keychain; protection = custodian + approval).

## Phase 2 — Daemon + caller authentication (🔒 the core security mechanism)
- [ ] `secretsd`: bind a Unix domain socket in a known per-user location; accept loop; per-connection session handling.
- [ ] IPC protocol in `secrets-proto`: request/response framing (length-prefixed), versioned; ops `get`, `list`, `set`, `delete`, `grant`, `policy`, `sign` (SSH).
- [ ] 🔒 **Caller authentication (never trust PID) — `cfg`-split in `secrets-platform`:**
  - [ ] 🍎 macOS: read peer `audit_token_t` via raw **`libc::getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`** (NOT `nix` — it lacks this; review fix); `audit_token` → `CFData` → `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` → `SecCodeCheckValidity` against a `SecRequirement` (Team ID + identifier) (`security-framework` `os::macos::code_signing`). Reject `get-task-allow` / `cs.disable-library-validation` / `cs.allow-dyld-environment-variables`; require Hardened Runtime (RESEARCH §5, verify CVE-2020-0984).
  - [ ] 🐧 Linux: **`SO_PEERCRED`** via `nix` `PeerCredentials` (uid/gid/pid) + `/proc/<pid>/exe` + optional binary-hash allowlist. *Best-effort identity — no code-signing chain; document the weaker guarantee (RESEARCH §10.2).*
  - [ ] 🌐 Resolve caller identity (name/path) and parent-process chain for display (Secretive `SigningRequestTracer` pattern).
- [ ] 🔒 **Authorization + approval-mode engine (RESEARCH §5.1):** per-secret rules keyed by caller identity; default-deny for unknown callers. Each secret carries an **approval mode — `never` / `cached(duration)` / `always`**; `always` forces a fresh presence prompt on every access regardless of cache.
- [ ] **`ApprovalProvider` impls (presence axis):**
  - [ ] 🍎 macOS biometric: `LAContext` + `LAPolicy::DeviceOwnerAuthentication` + `evaluatePolicy_localizedReason_reply` (`block2::StackBlock`) bridged to blocking via `dispatch2::DispatchSemaphore` (`objc2-local-authentication`). **Reference `../gm` `gm-macos::auth`** for the mechanism; **improve on it**: put the verified caller *and* secret name in the reason string; gate on caller verification first. (gm's `Guard` authenticate-before-access invariant is worth keeping.) 🔒
  - [ ] 🐧/🌐 Linux: YubiKey **touch-to-sign** as hardware presence; else passphrase/PIN or TTY/GUI confirmation. 🔒
- [ ] **Witness/audit hook:** pre-request veto + post-request append-only audit log ("secret X accessed by app Y at T") (Secretive `SigningWitness` pattern).
- [ ] Agent lifecycle: 🍎 macOS — register the daemon as a per-user agent via `SMAppService` (managed bundled plist, not hand-authored). 🐧 Linux — a **systemd user service** (or XDG autostart). Common trait; on-demand or login launch.
- [ ] 🔒 Integration tests: legit signed caller allowed; unsigned/foreign-team caller denied; PID-reuse race resistance; `always` re-prompts every access while `cached` reuses; denied-without-grant; audit-log correctness. (macOS code-signing assertions `cfg`-gated; Linux runs the `SO_PEERCRED`/approval paths.)

## Phase 3 — CLI client
- [ ] `secrets` CLI (`clap`): `set`, `get`, `list`, `delete`, `rm`, `grant`/`revoke`, `policy`, `status`, `recover`, `init`.
- [ ] Connects to daemon socket; renders Touch ID prompts triggered by the daemon; clear errors when daemon not running / not authorized.
- [ ] `secrets run -- <cmd>` — inject named secrets as env vars into a child process (direnv / `op run` model; the primary "use a secret" UX — RESEARCH §7).
- [ ] `secrets cat <name>` / `secrets get <name>` — explicit fetch to stdout (with a guard/warning for redirection to disk).
- [ ] Shell completions; `--json` output mode.
- [ ] Man page / `--help` polish.

## Phase 4 — SSH agent (🔒 high-value win)
- [ ] `secrets-proto`: SSH agent wire types (`draft-ietf-sshm-ssh-agent` / OpenSSH `PROTOCOL.agent` — **it is an Internet-Draft, not RFC 9987**; review fix). Parse untrusted bytes in an isolated component (Secretive's separate-parser pattern; fuzz target).
- [ ] Daemon vends an SSH-agent socket; handle `SSH_AGENTC_REQUEST_IDENTITIES (11)` and `SSH_AGENTC_SIGN_REQUEST (13)`; fail all others. 🔒
- [ ] `ecdsa-sha2-nistp256` signing keys (P-256): 🍎 SE-backed on macOS, 🌐 YubiKey-backed elsewhere (same custodian abstraction). Serialize OpenSSH pubkey blobs; DER→raw `r||s` signature conversion. 🔒
- [ ] **Caller auth on the SSH socket differs from the control socket (review item C):** callers are Apple/distro-signed `ssh`/`git`, so you **cannot** pin a `SecRequirement` to your own Team ID — use parent-process-chain display + the approval prompt (§5.1) per sign request, not requirement-pinning. 🔒
- [ ] `secrets ssh` subcommands: `new`, `list`, `export-pub`, `rm`; print `SSH_AUTH_SOCK` / `IdentityAgent` setup instructions.
- [ ] **git SSH commit signing (nearly free):** document `gpg.format=ssh` + `user.signingKey` (public key) + `gpg.ssh.allowedSignersFile`; verify `git commit -S` and `git push` work through the agent.
- [ ] Tests: `ssh-add -l` lists keys; real `ssh`/`git push` against a test host; `ssh-keygen -Y sign` commit-signing round-trip.

## Phase 5 — TUI (🌐 cross-platform; the primary Linux GUI surface)
- [ ] `secrets-tui` with `ratatui` + `crossterm`: list/table of secrets (`Table`+`TableState`), detail pane, search/filter (`tui-input`), add/edit modal (`tui-textarea`), optional foldered namespaces (`tui-tree-widget`).
- [ ] CRUD over the daemon socket; approval prompts surface inline (Touch ID on macOS; YubiKey-touch/passphrase on Linux); never render secret values unless explicitly revealed.
- [ ] SSH-key and grant/policy management screens.
- [ ] `secrets tui` entry point.

## Phase 6 — AppKit GUI in Rust (🍎 macOS-only — `objc2-app-kit`, all-Rust — RESEARCH §10.1)
*Linux has no native GUI in v1 — the CLI (Phase 3) and TUI (Phase 5) are the Linux surfaces. A future Linux GUI (e.g. GTK/`egui`) would be a separate crate over the same daemon IPC; out of scope now.*
- [ ] `secrets-gui` AppKit app via `objc2`/`objc2-app-kit`; thin client over the daemon IPC (same protocol as CLI/TUI — no business logic in the view layer). Build a small reusable AppKit helper layer (window/delegate/Auto-Layout boilerplate).
- [ ] `NSApplicationDelegate` / window + view delegates via `objc2`'s `define_class!`; target/action wiring.
- [ ] CRUD views: secrets list/detail/edit (`NSTableView`/`NSOutlineView`), namespaces, search.
- [ ] Grant/policy management; audit-log viewer ("which app accessed what, when").
- [ ] SSH-key management; setup/onboarding (install agent via `SMAppService`, env-var instructions).
- [ ] Touch ID prompts with app+secret context (`LAContext` via `objc2`, no Swift); `NSStatusItem` menu-bar / background presence.
- [ ] 🍎 **Liquid Glass:** `NSGlassEffectView` / `NSGlassEffectContainerView` (macOS 26+) for accent surfaces; rely on automatic chrome adoption for toolbar/sidebar. **Runtime-guard the macOS version and fall back to `NSVisualEffectView` on < 26** (no compiler availability checks in Rust — crashes otherwise). 🔒
- [ ] Pin `objc2-app-kit` to a macOS-26-SDK-tracking version; `cargo-deny`/private-symbol audit before any MAS submission (RESEARCH §1, §10.1).

## Phase 7 — Packaging & distribution
- [ ] 🍎 macOS: Developer-ID code signing + **Hardened Runtime** for all binaries/bundles.
- [ ] 🍎 macOS: Notarize with `notarytool`; staple.
- [ ] 🍎 macOS: `.app` bundle layout: GUI host + embedded agent (registered via `SMAppService`) + shared `keychain-access-groups` entitlement.
- [ ] 🍎 macOS: Homebrew Cask (and/or direct DMG) for CLI + daemon + GUI.
- [ ] 🐧 Linux: CLI + daemon + TUI as a static-ish binary tarball; systemd user-unit install; package for distros (`.deb`/`.rpm`/AUR or Homebrew-on-Linux). No notarization/signing equivalent.
- [ ] Reproducible/attested builds; show build SHA in About (Secretive trust pattern).
- [ ] ⏳ *If MAS pursued:* separate sandboxed GUI-only build with App-Store certs + provisioning profile + private-symbol audit (RESEARCH §1–2). Decide per Phase 0.
- [ ] Security review pass (`/security-review`) on the whole caller-auth + crypto surface before first release.

## Phase 8 ⏳ — iCloud sync (designed-for now, built later)
- [ ] Separate **per-device SE signing keys (non-synced)** from a **syncable secrets-wrapping key** (RESEARCH §9 tension).
- [ ] 🍎 CloudKit private DB sync of client-side-encrypted blobs (`objc2-cloudkit` or Swift module); 3-way conflict resolution via `serverRecordChanged` + change tokens.
- [ ] Distribute the wrapping key via iCloud Keychain (`kSecAttrSynchronizable`, genuine E2E) so device 2 acquires it automatically.
- [ ] Local-only fallback when no Apple ID / iCloud Keychain disabled; optional user-held recovery key.

## Phase 9 ⏳ — GPG / OpenPGP signing (optional)
- [ ] Decide route: custom `gpg.program` (smallest CLI surface — sign `-bsau` + verify, per RESEARCH §6) vs custom `scdaemon` / virtual smartcard.
- [ ] 🍎 P-256 ECDSA OpenPGP key backed by SE; emit valid OpenPGP signature packets; `[GNUPG:] SIG_CREATED` / `GOODSIG`/`VALIDSIG` status output.
- [ ] git config + `git commit -S` (GPG mode) verification; document interop caveats (P-256 OpenPGP is uncommon).

## Phase 10 ⏳ — "Magic file" research spike (only if shims insufficient)
- [ ] Prototype an **FSKit** module (macOS 15+, MAS-distributable) mounting a dedicated `~/Secrets/` dir where reads are Touch-ID-gated and content is materialized on approval.
- [ ] Evaluate FSKit maturity/limitations; compare with fuse-t. Decide whether to ship or stay with explicit shims (`secrets run`, git smudge/clean filter — RESEARCH §7).
- [ ] git clean/smudge filter for `config.json`-style files as the pragmatic interim (`secrets` smudges real values on checkout, cleans on commit).

---

### Critical path
Phase 1 → 2 → 3 give a working, secure CLI secrets manager. Phase 4 (SSH agent) is the next highest-value increment. 5/6 are surfaces over the same daemon. 7 ships it. 8/9/10 are deferred per the agreed scope.

### Cross-cutting invariants (apply to every phase)
- 🌐 **Compiles and tests on both macOS and Linux** — macOS-only APIs `cfg`-gated; unavailable backends fail cleanly at runtime, never panic/break the build (RESEARCH §4.2, §10.2).
- 🔒 Caller verification on **every** privileged request, never trust the PID — code-signature (macOS) or `SO_PEERCRED`+exe (Linux, best-effort).
- The **approval mode** (`never`/`cached`/`always`) is honored on every access; `always` always re-prompts (RESEARCH §5.1).
- Secret values: encrypted at rest, `zeroize`d in memory, never logged, never written to disk in plaintext by our own tools.
- Confidentiality story is honest: "hardware-backed custodian (Secure Enclave / YubiKey) + presence-gated," not "hidden in a private folder"; on Linux protection = custodian + approval (no OS store).
- `unsafe`/FFI confined to `secrets-platform`; minimal, audited dependency tree.
