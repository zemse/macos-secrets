# TASKS

Backlog beyond [PLAN.md](./PLAN.md). Work that is in the build sequence is checked off in PLAN.md; this file holds **deferred / later-scope** items so they aren't lost.

## Deferred backends (later)
v1 custodians: Secure Enclave (🍎), YubiKey (🌐), passphrase (🌐) — PLAN Phase 1. These are additional `KeyCustodian` / `SecretStore` impls to add once the abstraction is proven (RESEARCH §4.1, §4.2):
- [ ] **AWS KMS custodian** (🌐) — remote `wrap`/`unwrap` (and sign) via KMS; IAM-gated; requires network. The designated cross-platform/cloud custodian (also fills out the Linux story).
- [ ] **TPM 2.0 custodian** (🐧) — `tss-esapi`; hardware custodian for Linux hosts without a YubiKey.
- [ ] **Ledger hardware-wallet custodian** (🌐) — wrap/sign via a Ledger device over its APDU/transport layer.
- [ ] **Linux software stores** (🐧) — Secret Service / libsecret, kernel keyring: weaker than the custodian model, only worth it if a Linux user wants OS integration. Evaluate vs just file-store × passphrase.
- [ ] Other external custodians as demand appears (cloud HSMs, PKCS#11 tokens, etc.).
- [ ] **Linux GUI** — a GTK/`egui` front-end over the daemon IPC (CLI+TUI cover Linux in v1; AppKit GUI is macOS-only).

## Deferred main-plan phases (⏳ in PLAN.md)
- [ ] iCloud sync — PLAN Phase 8 (RESEARCH §9). Note key-separation: per-device SE keys stay local; a syncable wrapping key rides iCloud Keychain.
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
