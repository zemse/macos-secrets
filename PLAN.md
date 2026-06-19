# `secrets` — Implementation Plan

Step-by-step, checkboxed. Built bottom-up: encrypted store → daemon + caller auth → CLI → SSH agent → TUI → GUI → packaging → (later) sync/GPG/FSKit. Rationale and citations live in [RESEARCH.md](./RESEARCH.md); this file is the build backlog.

Legend: 🔒 security-critical (needs review + tests) · 🍎 macOS-only, `#[cfg(target_os="macos")]` (Apple/ObjC FFI, no Swift) · 🐧 Linux-only, `#[cfg(target_os="linux")]` · 🌐 cross-platform · 🧪 testable infra / test cases · ⏳ deferred / later phase.

**Cross-platform invariant:** the workspace MUST compile and test on **both Linux and macOS**. macOS-only APIs (Keychain, Secure Enclave, code-signing, LAContext) are `cfg`-gated and unavailable backends fail at runtime with a clear error — never a panic or compile break (RESEARCH §4.2, §10.2).

**Test-as-you-go invariant:** every phase ends with green, CI-runnable tests for the behaviour it added — no phase is "done" until its 🧪 block passes on both OS runners. The trait seams exist largely so this is possible *without hardware*; see the testing section below.

---

## Testing strategy & infrastructure (cross-cutting)

The point of the `SecretStore` / `KeyCustodian` / `ApprovalProvider` seams is that **every phase is testable without a Secure Enclave, YubiKey, or Touch ID** — CI injects test doubles where real hardware/OS gates would otherwise block it.

**`secrets-testkit` crate** (dev-dependency, added in Phase 1) — shared fakes used by every downstream crate:
- `InMemoryStore` — a `SecretStore` over a `HashMap` (no disk).
- `TestCustodian` — software AEAD wrap with a fixed/seeded key (stands in for SE/YubiKey).
- `ScriptedApprovalProvider` — returns a programmed approve/deny sequence **and counts calls** (makes `never`/`cached`/`always` directly assertable).
- `FakeCallerVerifier` — returns a chosen verdict/identity (stands in for code-signing / `SO_PEERCRED`).
- `socket_harness` — boots `secretsd` on a temp Unix socket and hands back a connected client.
- shared fixtures + AEAD known-answer-test (KAT) vectors + sample old-format store files for migration.

**Determinism seams** (in `secrets-core`, dependency-injected): a `Clock` trait (drives `ApprovalMode::Cached` expiry) and an `Rng` handle (nonces, DEKs) so crypto and cache-timing are reproducible — tests advance a fake clock and seed the RNG instead of sleeping or hitting entropy.

**Tooling** (add as the phase that first needs it lands): `proptest` (property tests), `cargo-fuzz`/libFuzzer (every untrusted-byte parser, with committed corpora), `insta` (snapshot: CLI output, TUI buffers, audit-log format), `assert_cmd` + `predicates` (CLI behaviour/exit codes), `ratatui::TestBackend` (headless TUI render), `cargo-llvm-cov` (coverage; target ≥ 80 % on `secrets-core`).

**Hardware/OS-gated tests** (real SE, YubiKey, Touch ID, code-signing, notarization): tagged `#[ignore]` + behind a `hardware-tests` feature; excluded from the default CI matrix, run locally or on a self-hosted macOS runner with a token attached. **CI must log what it does *not* cover** — no silent gaps (RESEARCH ethos: no silent caps).

**CI gates** (extend the Phase 0 workflow as phases add surface): fmt · clippy `-D warnings` · build+test on macOS **and** Linux · Linux cross-check from macOS · `cargo-deny` · fuzz smoke-run on committed corpora · coverage report.

---

## Build status (live)

Working, tested, committed (~44 tests; macOS native + Linux cross-check; clippy `-D warnings` + fmt clean):
- **Phase 0** ✅ scaffold.
- **Phase 1** ✅ core (AES-256-GCM, `FileStore`, `PassphraseCustodian`, `Vault`, per-secret DEK + recovery/escrow); threat model in [SECURITY.md](./SECURITY.md) · ⏳ macOS Keychain store + SE/YubiKey custodians runtime-verify.
- **Phase 1/2 macOS FFI** ✅ compiles against Apple frameworks (`SecureEnclaveCustodian`, `KeychainStore`, `CodeSignVerifier`, `BiometricApproval`) — runtime behind `#[ignore]` hardware tests.
- **Phase 2** ✅ authorization + approval-mode engine (`never/cached/always`), framed IPC, Unix-socket daemon, caller-auth (macOS code-signing / Linux `SO_PEERCRED`).
- **Phase 3** ✅ runnable `secrets` CLI (`status/get/set/list/delete/run`) + `secretsd` main.
- **Phase 4** ✅ SSH agent wire protocol + no-panic fuzz sweep · ⏳ SE/YubiKey signing + agent socket + interop.
- **Phase 5** ✅ ratatui TUI with headless render tests.
- **Phase 6** ✅ pure `GuiViewModel` + Liquid-Glass guard (tested) + AppKit shell (compiles) · ⏳ full window/delegate UI.
- **Phase 7** ✅ packaging artifacts (Info.plist/entitlements/agent-plist `plutil`-clean, release.sh sign→notarize→package, binary Homebrew formula, release.yml CI, SHIPPING.md runbook) · ⏳ actual signing/notarization (needs a PrivacyTech Developer ID cert — see SHIPPING.md).
- **Phase 8** ✅ sync engine core (key-separation, LWW merge, conflict, convergence over FakeCloud) · ⏳ CloudKit/iCloud-Keychain FFI.
- **Phase 9** ✅ GPG `gpg.program` arg parsing + status-fd formatting · ⏳ OpenPGP packet emission + SE signing + `gpg` interop.
- **Phase 10** ✅ git smudge/clean filter (pure transforms + CLI subcommands) · ⏳ FSKit magic-mount spike.

Every phase has its CI-verifiable core done. The ⏳ items all need real hardware (SE/YubiKey/Touch ID), a GUI session, an Apple Developer account, or external services (CloudKit/gpg/FSKit) — each carries a compile-checked impl and/or `#[ignore]` hardware test to run on a real device.

---

## Phase 0 — Decisions & scaffolding ✅
- [x] Confirm the four open decisions (RESEARCH §11) — **all four recommendations adopted**: direct-download/Homebrew only for v1 (no MAS build); explicit shims + defer FSKit; custom `LAContext` prompt early; SSH-signing first, GPG later/optional.
- [x] Apple Developer **Team ID**: **`F6243N2BNU`** (PRIVACYTECH SOFTWARE) — used for the macOS code-signing `SecRequirement` and signing/notarization. (Personal team `Q85C5Q4JLB` available as fallback.)
- [x] Bundle identifiers: `in.privacytech.secrets` (GUI/host), `in.privacytech.secrets.daemon` (agent), `in.privacytech.secrets.parser` (untrusted-input parser), shared `keychain-access-groups = $(AppIdentifierPrefix)in.privacytech.secrets`.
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
- [x] `SecretStore` trait (storage axis): `put`/`get`/`list`/`delete` of opaque encrypted records + a `StoreCapabilities` descriptor (max size, supports-large-files, syncable, platforms). 🔒
- [x] `KeyCustodian` trait (protection axis): `wrap(dek)` / `unwrap(blob)` without releasing key material + `CustodianCapabilities` (hardware-bound, per-access-presence, needs-device-present, platforms). 🔒
- [x] `ApprovalProvider` trait (presence axis — RESEARCH §5.1): `require_approval(reason)`. (Provider impls built in Phase 2.) 🔒
- [x] `Clock` + `Rng` determinism seams in `secrets-core` (`SystemClock`/`OsRng` in prod; `FakeClock`/`SeededRng` in testkit). 🧪
- [x] `Vault` engine: per-secret DEK, multi-recipient wrap, envelope encrypt/decrypt (ties store + custodians). 🔒
- [ ] Backend registry: expose only backends/custodians/providers available on the **running OS** (RESEARCH §4.2); selecting an unavailable one → clean runtime error, never panic. Capability/combo validation; per-machine default (macOS: sandbox-file × SE; Linux: sandbox-file × {YubiKey \| passphrase}). Surface capabilities to CLI/TUI/GUI for per-secret / per-namespace selection. *(deferred to Phase 3 wiring)*

**Storage backends:**
- [x] 🌐 **Sandbox-file store** (`FileStore`): JSON-on-disk (`serde`), atomic write-temp-then-rename, version header + migration hook. (Encrypted-SQLite variant deferred — JSON blob is sufficient and simpler.) AEAD via `crypto::seal/open` (AES-256-GCM, RustCrypto; per-secret nonce; `Zeroizing` buffers). 🔒
- [ ] 🍎 **Keychain store** (KB-scale, ACL'd, iCloud-syncable): `kSecClassGenericPassword` + `kSecUseDataProtectionKeychain` + `SecAccessControl`; size guard; `synchronizable` option. *macOS-only; not registered on Linux.* 🔒

**Key custodians:**
- [ ] 🍎 **Secure-Enclave custodian** (macOS default): P-256 key (`security-framework`) + `SecAccessControl`, ECIES DEK wrap/unwrap, SE key stored as opaque blob (Secretive pattern). 🔒
- [ ] 🌐 **YubiKey custodian:** PIV ECC key wrap/sign via `pcsc`/`yubikey`; token-absent / touch / PIN handling. 🔒
- [x] 🌐 **Passphrase (software) custodian** (`PassphraseCustodian`): Argon2id-derived KEK wrapping the DEK; the portable baseline + recovery/escrow path. 🔒
- [ ] ⏳ AWS KMS custodian (🌐, `aws-sdk-kms`) and TPM 2.0 (🐧, `tss-esapi`) — deferred to TASKS.md; abstraction must not preclude them.

**DEK lifecycle & recovery:**
- [x] Per-secret DEK: generated, wrapped for every custodian, held in `Zeroizing`. (Per-secret wrapping makes per-secret unlock *cryptographic* — review item A.) 🔒
- [x] **Recovery:** passphrase custodian independently wraps each DEK as escrow (multi-recipient `WrappedDek`); recover by rebuilding a `Vault` with only the passphrase custodian. (`secrets recover` CLI command → Phase 3.) 🔒

🧪 **Testable infra & tests** — ✅ **15 tests green on macOS; whole workspace cross-compiles for Linux:**
- [x] **`secrets-testkit`** built: `InMemoryStore`, `TestCustodian`, `ScriptedApprovalProvider`, `SeededRng`, `FakeClock`, `in_memory_vault`. (`FakeCallerVerifier` → Phase 2, when the `CallerVerifier` trait exists.)
- [x] Unit round-trip (`roundtrip.rs`): in-memory + file backends; empty/large (1 MB) values; duplicate-overwrite; list/delete; missing-delete errors; persistence across reopen.
- [x] Property (`property.rs`, `proptest`): `open(seal(x)) == x` for arbitrary bytes/sizes; nonce uniqueness over 2000 seals under `OsRng`.
- [x] Negative/tamper (`tamper.rs`): tag bit-flip, ciphertext-body flip, wrong key, truncated/empty → typed error, no panic.
- [x] KAT (`crypto_kat.rs`): McGrew–Viega GCM Test Case 14 pins AES-256-GCM.
- [x] Recovery (`recovery.rs`): escrow recovery after losing primary; wrong passphrase fails.
- [x] Migration (`migration.rs`): v0 → current upgrade keeps data; future version refused.
- [x] Determinism: `SeededRng` drives reproducible nonces/DEKs in tests; `FakeClock` ready for Phase 2 cache tests.
- [x] zeroize: `Zeroizing` on DEK/plaintext hot paths (`crypto::open`, `Vault`, `PassphraseCustodian`).
- [ ] Threat-model doc (`SECURITY.md`): confidentiality rests on custodian + presence, not location; per-backend guarantees + the weaker Linux story. *(deferred to Phase 7 security pass)*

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
- [ ] **`CallerVerifier` trait** wrapping the platform check, so authorization is testable with a `FakeCallerVerifier` (the real code-signing/`SO_PEERCRED` impls stay in `secrets-platform`). 🧪
🧪 **Testable infra & tests:**
- [ ] `socket_harness` (in testkit): boot `secretsd` on a temp socket; client round-trips every `Request`/`Response`; malformed frame → clean error, connection dropped.
- [ ] Approval modes via `ScriptedApprovalProvider` call-count: `never` → 0 prompts; `always` → exactly N prompts for N reads; `cached(d)` → 1 prompt, reused, then re-prompts after the fake `Clock` passes `d`.
- [ ] Authorization (`FakeCallerVerifier`): default-deny unknown caller; allow after `grant`; deny after `revoke`; veto hook blocks + is logged.
- [ ] Audit log: each access appends a correct entry — `insta` snapshot of the log format; redaction (no secret value in the log).
- [ ] IPC framing **fuzz target** (`cargo-fuzz`) + committed corpus.
- [ ] 🔒 Hardware/OS-gated (`#[ignore]`, `hardware-tests`): real macOS `audit_token`→`SecCode`→`SecRequirement` allow/deny against a signed helper binary; PID-reuse race resistance; real Linux `SO_PEERCRED`+`/proc/exe` against a spawned helper.
- [ ] Lifecycle behind a trait so register/unregister is unit-testable without touching real launchd/systemd.

## Phase 3 — CLI client
- [ ] `secrets` CLI (`clap`): `set`, `get`, `list`, `delete`, `rm`, `grant`/`revoke`, `policy`, `status`, `recover`, `init`.
- [ ] Connects to daemon socket; renders Touch ID prompts triggered by the daemon; clear errors when daemon not running / not authorized.
- [ ] `secrets run -- <cmd>` — inject named secrets as env vars into a child process (direnv / `op run` model; the primary "use a secret" UX — RESEARCH §7).
- [ ] `secrets cat <name>` / `secrets get <name>` — explicit fetch to stdout (with a guard/warning for redirection to disk).
- [ ] Shell completions; `--json` output mode.
- [ ] Man page / `--help` polish.

🧪 **Testable infra & tests** (`assert_cmd` + `predicates` + `insta`, against a `socket_harness` daemon):
- [ ] Each subcommand: exit code + stdout/stderr; `insta` snapshots of `--help`, `status`, and `--json` shapes (catch accidental UX/format drift).
- [ ] `secrets run -- env`: the spawned child **sees** the injected var; the parent process env does **not** retain it afterwards; secret never hits argv.
- [ ] `secrets cat` redirect-to-disk guard fires when stdout is a regular file.
- [ ] Daemon-not-running / not-authorized → clear message + nonzero exit (no panic, no stack trace).
- [ ] Completions generate for each shell without error.

## Phase 4 — SSH agent (🔒 high-value win)
- [ ] `secrets-proto`: SSH agent wire types (`draft-ietf-sshm-ssh-agent` / OpenSSH `PROTOCOL.agent` — **it is an Internet-Draft, not RFC 9987**; review fix). Parse untrusted bytes in an isolated component (Secretive's separate-parser pattern; fuzz target).
- [ ] Daemon vends an SSH-agent socket; handle `SSH_AGENTC_REQUEST_IDENTITIES (11)` and `SSH_AGENTC_SIGN_REQUEST (13)`; fail all others. 🔒
- [ ] `ecdsa-sha2-nistp256` signing keys (P-256): 🍎 SE-backed on macOS, 🌐 YubiKey-backed elsewhere (same custodian abstraction). Serialize OpenSSH pubkey blobs; DER→raw `r||s` signature conversion. 🔒
- [ ] **Caller auth on the SSH socket differs from the control socket (review item C):** callers are Apple/distro-signed `ssh`/`git`, so you **cannot** pin a `SecRequirement` to your own Team ID — use parent-process-chain display + the approval prompt (§5.1) per sign request, not requirement-pinning. 🔒
- [ ] `secrets ssh` subcommands: `new`, `list`, `export-pub`, `rm`; print `SSH_AUTH_SOCK` / `IdentityAgent` setup instructions.
- [ ] **git SSH commit signing (nearly free):** document `gpg.format=ssh` + `user.signingKey` (public key) + `gpg.ssh.allowedSignersFile`; verify `git commit -S` and `git push` work through the agent.

🧪 **Testable infra & tests** (CI-capable using a software P-256 `TestCustodian`; SE/YubiKey signing is `#[ignore]` hardware):
- [ ] Wire parser unit tests: `REQUEST_IDENTITIES`/`SIGN_REQUEST` framing round-trips; every other/malformed message → reject without panic.
- [ ] **Fuzz target** for the SSH wire parser + committed corpus (highest-value fuzz surface — untrusted network-adjacent bytes).
- [ ] Signing format: DER→raw `r||s` conversion KAT; OpenSSH pubkey-blob serialization matches `ssh-keygen` output for the same key.
- [ ] Interop e2e (real OpenSSH tools, software key): boot agent on a temp socket → `ssh-add -l` lists the key; `ssh-keygen -Y sign` then `-Y verify` round-trip; `git commit -S` + `git verify-commit` against an `allowed_signers` file.
- [ ] Caller-display: parent-process-chain resolution unit-tested with a fake process tree.
- [ ] 🔒 Hardware-gated: SE-backed (macOS) and YubiKey-backed sign requests; real `git push` against a throwaway remote.

## Phase 5 — TUI (🌐 cross-platform; the primary Linux GUI surface)
- [ ] `secrets-tui` with `ratatui` + `crossterm`: list/table of secrets (`Table`+`TableState`), detail pane, search/filter (`tui-input`), add/edit modal (`tui-textarea`), optional foldered namespaces (`tui-tree-widget`).
- [ ] CRUD over the daemon socket; approval prompts surface inline (Touch ID on macOS; YubiKey-touch/passphrase on Linux); never render secret values unless explicitly revealed.
- [ ] SSH-key and grant/policy management screens.
- [ ] `secrets tui` entry point.

🧪 **Testable infra & tests** (`ratatui::TestBackend` — headless, both OSes):
- [ ] Render each screen to a buffer; `insta` snapshot the layout (list, detail, add/edit modal, namespaces).
- [ ] Simulate key sequences → assert state-machine transitions (search filters rows, modal open/close, selection moves).
- [ ] 🔒 **Security assertion:** scan the rendered buffer cells — a secret value never appears unless its `revealed` flag is set.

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
- [ ] **Separate a pure-Rust `GuiViewModel`** (all state/logic, no `objc2`) from the AppKit view layer — so the logic is unit-testable headlessly. 🧪

🧪 **Testable infra & tests:**
- [ ] `GuiViewModel` unit + `insta` snapshot tests (list/filter/selection/edit state) — run on **both** OSes, no AppKit needed.
- [ ] Liquid-Glass version-guard: feed a mocked OS version to the guard fn → asserts it picks `NSGlassEffectView` on ≥26 and `NSVisualEffectView` below (the crash-guard path).
- [ ] 🔒 Hardware/OS-gated (`#[ignore]`, macOS): smoke test that `NSApplication` launches and the main window + `NSStatusItem` exist; full UI automation (XCUITest-style) is out of scope.

## Phase 7 — Packaging & distribution
- [ ] 🍎 macOS: Developer-ID code signing + **Hardened Runtime** for all binaries/bundles.
- [ ] 🍎 macOS: Notarize with `notarytool`; staple.
- [ ] 🍎 macOS: `.app` bundle layout: GUI host + embedded agent (registered via `SMAppService`) + shared `keychain-access-groups` entitlement.
- [ ] 🍎 macOS: Homebrew Cask (and/or direct DMG) for CLI + daemon + GUI.
- [ ] 🐧 Linux: CLI + daemon + TUI as a static-ish binary tarball; systemd user-unit install; package for distros (`.deb`/`.rpm`/AUR or Homebrew-on-Linux). No notarization/signing equivalent.
- [ ] Reproducible/attested builds; show build SHA in About (Secretive trust pattern).
- [ ] ⏳ *If MAS pursued:* separate sandboxed GUI-only build with App-Store certs + provisioning profile + private-symbol audit (RESEARCH §1–2). Decide per Phase 0.
- [ ] Security review pass (`/security-review`) on the whole caller-auth + crypto surface before first release.

🧪 **Testable infra & tests** (CI release-gate jobs):
- [ ] `cargo package --list` per publishable crate asserts only whitelisted files ship (no secrets/fixtures leak) — per the packaging-whitelist rule.
- [ ] 🍎 macOS artifact smoke (macOS runner): `codesign --verify --strict`, `spctl --assess --type exec`, `stapler validate` on the built `.app`/binaries; bundle layout assertions; install → agent registers via `SMAppService` → `secrets status` succeeds.
- [ ] 🐧 Linux artifact smoke (container): install tarball, systemd user-unit loads, `secrets status` succeeds.
- [ ] Build-SHA shown in About/`--version` matches the committed SHA; (best-effort) two builds produce identical hashes.

## Phase 8 ⏳ — iCloud sync (designed-for now, built later)
- [ ] Separate **per-device SE signing keys (non-synced)** from a **syncable secrets-wrapping key** (RESEARCH §9 tension).
- [ ] 🍎 CloudKit private DB sync of client-side-encrypted blobs (`objc2-cloudkit` or Swift module); 3-way conflict resolution via `serverRecordChanged` + change tokens.
- [ ] Distribute the wrapping key via iCloud Keychain (`kSecAttrSynchronizable`, genuine E2E) so device 2 acquires it automatically.
- [ ] Local-only fallback when no Apple ID / iCloud Keychain disabled; optional user-held recovery key.

🧪 **Testable infra & tests:**
- [ ] **`FakeCloudBackend`** (trait seam over CloudKit) so sync/merge logic is testable with no Apple ID: simulate two devices editing the same record → assert 3-way merge / `serverRecordChanged` handling; LWW where intended.
- [ ] Key-separation invariant: the SE signing key is **never** placed in the sync set; only the wrapping key is.
- [ ] Offline→online reconciliation; conflicting concurrent edits converge deterministically.
- [ ] 🔒 Hardware/account-gated (`#[ignore]`): real CloudKit + iCloud-Keychain round-trip across two logged-in devices.

## Phase 9 ⏳ — GPG / OpenPGP signing (optional)
- [ ] Decide route: custom `gpg.program` (smallest CLI surface — sign `-bsau` + verify, per RESEARCH §6) vs custom `scdaemon` / virtual smartcard.
- [ ] 🍎 P-256 ECDSA OpenPGP key backed by SE; emit valid OpenPGP signature packets; `[GNUPG:] SIG_CREATED` / `GOODSIG`/`VALIDSIG` status output.
- [ ] git config + `git commit -S` (GPG mode) verification; document interop caveats (P-256 OpenPGP is uncommon).

🧪 **Testable infra & tests** (real `gpg` in CI; software P-256 key for the non-hardware path):
- [ ] Our emitted OpenPGP signature packet **verifies under real `gpg --verify`**; status-fd `SIG_CREATED`/`GOODSIG`/`VALIDSIG` output parsed correctly.
- [ ] `git commit -S` (GPG mode) → `git verify-commit` round-trip with a software key.
- [ ] 🔒 Hardware-gated: SE-backed OpenPGP signing.

## Phase 10 ⏳ — "Magic file" research spike (only if shims insufficient)
- [ ] Prototype an **FSKit** module (macOS 15+, MAS-distributable) mounting a dedicated `~/Secrets/` dir where reads are Touch-ID-gated and content is materialized on approval.
- [ ] Evaluate FSKit maturity/limitations; compare with fuse-t. Decide whether to ship or stay with explicit shims (`secrets run`, git smudge/clean filter — RESEARCH §7).
- [ ] git clean/smudge filter for `config.json`-style files as the pragmatic interim (`secrets` smudges real values on checkout, cleans on commit).

🧪 **Testable infra & tests:**
- [ ] git smudge/clean filter e2e in a temp repo: commit a templated file → checkout **smudges** real values in the worktree → `git show`/commit **cleans** them back to the template (no plaintext ever committed). Fully CI-capable.
- [ ] FSKit prototype: limited integration (mounted in a macOS CI VM if feasible) — read a gated file → approval → materialized content; otherwise manual, with the ship/skip decision documented.

---

### Critical path
Phase 1 → 2 → 3 give a working, secure CLI secrets manager. Phase 4 (SSH agent) is the next highest-value increment. 5/6 are surfaces over the same daemon. 7 ships it. 8/9/10 are deferred per the agreed scope.

### Cross-cutting invariants (apply to every phase)
- 🧪 **No phase is done until its tests are green in CI on both OSes.** Hardware-only paths get a `#[ignore]` test *and* a test-double path that CI exercises; CI logs what it can't cover. New untrusted-byte parser ⇒ a fuzz target.
- 🌐 **Compiles and tests on both macOS and Linux** — macOS-only APIs `cfg`-gated; unavailable backends fail cleanly at runtime, never panic/break the build (RESEARCH §4.2, §10.2).
- 🔒 Caller verification on **every** privileged request, never trust the PID — code-signature (macOS) or `SO_PEERCRED`+exe (Linux, best-effort).
- The **approval mode** (`never`/`cached`/`always`) is honored on every access; `always` always re-prompts (RESEARCH §5.1).
- Secret values: encrypted at rest, `zeroize`d in memory, never logged, never written to disk in plaintext by our own tools.
- Confidentiality story is honest: "hardware-backed custodian (Secure Enclave / YubiKey) + presence-gated," not "hidden in a private folder"; on Linux protection = custodian + approval (no OS store).
- `unsafe`/FFI confined to `secrets-platform`; minimal, audited dependency tree.
