# TASKS

Backlog beyond [PLAN.md](./PLAN.md). Work that is in the build sequence is checked off in PLAN.md; this file holds **deferred / later-scope** items so they aren't lost.

## Shipping / distribution (see SHIPPING.md)
- [x] **Release pipeline** — `packaging/macos/release.sh` (build → Developer-ID sign → notarize → universal2 package → sha256), binary Homebrew formula (`packaging/homebrew/secrets.rb`, was build-from-source which would ship *unsigned* → rejected), tag-triggered `.github/workflows/release.yml`, `SHIPPING.md` runbook. Channels: GitHub Release (source of truth) + Homebrew tap.
- [ ] **BLOCKER: PrivacyTech Developer ID cert** — only a *personal-team* (`Q85C5Q4JLB`) Developer ID and a *PrivacyTech Apple-Development* cert exist; neither can ship (the caller requirement pins `OU=F6243N2BNU`). Create a **Developer ID Application** cert under the PrivacyTech (`F6243N2BNU`) account — needs an **Organization** membership + Admin/Account-Holder. Then `xcrun notarytool store-credentials`. (SHIPPING.md §1–2.) If PrivacyTech is an Individual account, Developer ID is unavailable — decide: upgrade vs ship under personal team (re-pin `TEAM_ID`).
- [ ] **Create the tap repo** — `zemse/homebrew-tap` with `Formula/secrets.rb`; first publish bumps version/url/sha256.
- [x] **Secrets.app bundle (openable GUI)** — `packaging/macos/make-app.sh` assembles + signs `~/Applications/Secrets.app` (a bare `secrets-gui` isn't launchable from Finder/Launchpad/Spotlight); `install.sh` builds it by default (`NO_APP=1` to skip). Auto-spawn now also trusts the standard `Secrets.app` GUI path so reveals work when opened from Applications. Hardware-verified (bundle satisfies its Designated Requirement). **Remaining:** notarize + *staple* the `.app` and ship it in a DMG (the CLI tarball can't be stapled; a .app can) + embed the `secretsd` LaunchAgent via SMAppService. Ties into the SE/iCloud provisioned-`.app` track below.
- [ ] **Add release CI secrets** — `DEVELOPER_ID_CERT_P12`/`_PW`, `NOTARY_KEY_P8`/`_ID`, `NOTARY_ISSUER_ID`, `SIGN_ID` (once the cert exists) so tag pushes auto-release; until then run `release.sh` locally.

## Daemon trust hardening (security)
- [x] **Mutual authentication** — CLI + GUI verify the *daemon's* code signature on connect (`default_caller_verifier().verify(client.as_fd())`) before sending anything; refuse on mismatch. Defeats socket-squatting / `set`-exfiltration. Debug-only escape `SECRETS_INSECURE_SKIP_DAEMON_VERIFY` for tests (compiled-effective only in debug). Hardware-verified (impostor with wrong identifier refused).
- [x] **Tightened code requirement** — `CodeSignVerifier::first_party()` now pins `OU=F6243N2BNU` **and** `identifier "in.privacytech.secrets"`; install.sh signs with `-i in.privacytech.secrets`. Verified: a same-team binary with a different identifier is rejected.
- [x] **Auto-spawn** — CLI lazily starts the sibling `secretsd` (co-located, never `$PATH`) on connection failure, detached, trusting its own path + the gui sibling; polls for the socket. macOS works passphrase-free; Linux needs `SECRETS_PASSPHRASE` (detached daemon can't prompt).
- [ ] **Auto-spawn in the GUI** — GUI verifies the daemon but doesn't auto-spawn yet (CLI does); add for first-launch UX.
- [ ] **Auto-start LaunchAgent** — `install.sh --install-agent` for a login-time supervised daemon (alternative to lazy auto-spawn).

## Storage v2 / boot model (in progress)
- [x] Per-file storage (`PerFileStore` encrypted, `PlaintextStore` plaintext) replacing the single JSON blob — O(1) get, cheap list.
- [x] Platform-split daemon boot: macOS plaintext store + no passphrase; Linux encrypted store + passphrase (env or TTY prompt).
- [x] **Encryption at rest on macOS** via `KeychainKekCustodian` (DEK wrapped under a login-keychain KEK; no provisioning profile needed). Now the macOS default; `SECRETS_PLAINTEXT=1` opts out, `SECRETS_SE=1` selects the SE custodian. Hardware-verified (set/get + Touch ID).
- [ ] **No-echo passphrase prompt** on Linux — `read_passphrase()` currently echoes; switch to rpassword/termios (needs a new dep — ask first).
- [ ] **Secure Enclave as macOS primary (hardware-bound)** — code is ready (`SECRETS_SE=1`) but SE key *persistence* needs `keychain-access-groups` + a provisioning profile (bare CLI → errSecMissingEntitlement/-34018/SIGKILL). Requires shipping `secretsd` as a provisioned `.app`: create App ID `in.privacytech.secrets` + Keychain Sharing + profile on the PrivacyTech portal, embed `embedded.provisionprofile`, sign with the entitlement. Upgrade over the KEK custodian (non-exportable keys).
- [ ] Migration from the legacy single `store.json` to per-file (one-time import on first boot).
- [ ] Lock down the data dir on macOS beyond `0700` if a stronger guarantee is needed (the plaintext model is readable by same-user processes — RESEARCH §3 caveat).

## Secret selection / profiles / allow modes (done)
- [x] **Allow modes settable** — `secrets set --allow ask|never|<dur>` + `secrets allow <name> <spec>`; GUI dropdown (1m/5m/30m/1hr/4hr/8hr/custom). `ask`=prompt always, `never`=insecure, `<dur>`=prompt once then reuse (engine cache). Hardware-verified.
- [x] **Explicit `run` selection** — `secrets run -s <name> -p <profile> -- cmd`; no selection injects nothing.
- [x] **Profiles** — daemon-side `profiles.json`; `secrets profile list|show|set|add|rm|delete`; `run -p` expands them.
- [ ] **GUI profile management** — the GUI has the allow dropdown but not full profile create/edit UI (CLI covers it). Add a profile panel if wanted.

## TUI (full-featured) — done
- [x] **TUI revamp** — replaced the two-box reader with a full manager: Secrets + Profiles screens (Tab), add (`a` name→value→allow), edit value (`e`), delete-with-confirm (`d`), set allow mode (`m`, ask/never/duration/custom), reveal (`r`, Touch ID), clipboard copy (`y`, OSC 52, no dep), live filter (`/`), help overlay (`?`), allow-mode badge per secret (via new `ApprovalOf` request). Pure `state`/`view` (74 tests incl. 13 new key-driven flow tests); IO isolated in an `Action` queue in `run`. Mutual-auth verifies the daemon on connect. **Hardware-verified** end-to-end via a pty (renders list, badge `allow: 5m`, profiles, help; quits clean).
- [x] **proto: `ApprovalOf`/`Approval`/`allow_label`** — read a secret's current allow setting for display (engine `approval_mode_of`, trusted-only; daemon dispatch arm; socket test).
- [x] **Bug fix: `profiles.json` leaked into the secret list** — daemon aux state moved to `<dir>/.state/`; stores skip dotted names + non-files. Also removes the collision between the profiles config and a real secret named `profiles`. Hardware-verified.
- [ ] **TUI profile member add** — currently `a` on Profiles takes a typed secret name; could offer a picker from existing secrets.

## Deferred backends (later)
v1 custodians: Secure Enclave (🍎), YubiKey (🌐), passphrase (🌐) — PLAN Phase 1. These are additional `KeyCustodian` / `SecretStore` impls to add once the abstraction is proven (RESEARCH §4.1, §4.2):
- [ ] **AWS KMS custodian** (🌐) — remote `wrap`/`unwrap` (and sign) via KMS; IAM-gated; requires network. The designated cross-platform/cloud custodian (also fills out the Linux story).
- [ ] **TPM 2.0 custodian** (🐧) — `tss-esapi`; hardware custodian for Linux hosts without a YubiKey.
- [ ] **Ledger hardware-wallet custodian** (🌐) — wrap/sign via a Ledger device over its APDU/transport layer.
- [ ] **Linux software stores** (🐧) — Secret Service / libsecret, kernel keyring: weaker than the custodian model, only worth it if a Linux user wants OS integration. Evaluate vs just file-store × passphrase.
- [ ] Other external custodians as demand appears (cloud HSMs, PKCS#11 tokens, etc.).
- [ ] **Linux GUI** — a GTK/`egui` front-end over the daemon IPC (CLI+TUI cover Linux in v1; AppKit GUI is macOS-only).

## Deferred main-plan phases (⏳ in PLAN.md)
- [~] iCloud Keychain sync — PLAN Phase 8 (RESEARCH §9). **Mechanism implemented** (`SECRETS_ICLOUD=1`): `KeychainStore::synced()` records + `KeychainKekCustodian::synced()` KEK, both `kSecAttrSynchronizable` → key-separation handled (the wrapping KEK rides iCloud Keychain so any device decrypts). **Runtime profile-gated**: synchronizable items live in the data-protection keychain → need `keychain-access-groups` entitlement + provisioning profile (bare CLI → errSecMissingEntitlement -34018), same `.app` requirement as the SE custodian. Cross-device propagation also needs a 2nd device + iCloud Keychain on.
- [ ] GPG / OpenPGP signing — PLAN Phase 9 (RESEARCH §6).
- [ ] FSKit "magic file" spike — PLAN Phase 10 (RESEARCH §7).

## Open decisions (RESEARCH §11 — confirm in Phase 0)
- [ ] Distribution: direct-download-only (Secretive model) vs also maintaining a limited MAS GUI build. *Recommend: direct-download-only for v1.*
- [ ] Magic-file scope: explicit shims (`secrets run`, git smudge/clean) for v1, defer FSKit. *Recommend: yes.*
- [ ] Biometric prompt: custom `LAContext` text vs OS auto-prompt. *Recommend: custom early.*
- [ ] GPG: in scope at all vs SSH-signing-only. *Recommend: SSH first; GPG later/optional.*

## Doc fixes from review
- [x] PLAN Phase 2: audit-token retrieval uses raw `libc::getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`, not `nix` (which lacks it) — fixed in PLAN.
- [x] PLAN Phase 4: SSH agent protocol cited as `draft-ietf-sshm-ssh-agent` / `PROTOCOL.agent`, not RFC 9987 — fixed in PLAN.
- [x] PLAN Phase 4: SSH-socket caller-auth (can't pin Team ID for `ssh`/`git`; use parent-chain + approval) called out — fixed in PLAN.
- [x] RESEARCH §5/§6 prose corrected (`nix` lacks `LOCAL_PEERTOKEN`; SSH agent is a draft, not RFC 9987).
- [ ] Verify CVE IDs (CVE-2026-28910, CVE-2020-0984) before they appear in a published threat-model doc.
