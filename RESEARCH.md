# `secrets` — Research

A macOS-native secrets manager: a daemon that holds secrets in an encrypted store and vends them to *authorized* processes on request, instead of secrets living in plaintext `.env` / config files that any process can scrape. Surfaces: CLI, TUI, SwiftUI GUI. Acts as an SSH agent (and, later, a GPG signer). iCloud sync designed-for but not in v1.

This document records what the research found, the load-bearing constraints, and the decisions that flow from them. Sources are linked inline.

---

## 0. Executive summary — the five findings that shape everything

1. **The "sandbox container is private, so secrets are safe there" premise is materially weaker than it sounds.** On macOS 12+ the OS *does* block other processes (even non-sandboxed Terminal, even root) from reading another app's `~/Library/Containers/<id>/Data`, but this is a **TCC consent gate, not encryption** — Full Disk Access overrides it, it has been CVE-bypassed with no privileges, and the files are only volume-key-encrypted (live whenever the Mac is unlocked). **Real confidentiality against a malicious same-user process comes only from encrypting with Secure-Enclave-held keys gated by a biometric ACL — not from the container location.** The honest product claim is "encrypted with hardware-backed keys in the Secure Enclave, biometric-gated," not "stored in a folder other apps can't read." [§3]

2. **A secrets *broker* (a daemon other apps/CLIs connect to) cannot live on the Mac App Store.** The MAS sandbox forbids: shipping a Terminal-invokable CLI, registering a global Mach service, placing a discoverable socket outside the container, and installing a privileged daemon. Rust-on-MAS is itself fine — but the broker model is not. **The realistic shape is the 1Password model: ship the daemon + CLI + agents via Developer-ID, notarized, hardened-runtime, *direct download*; optionally a limited GUI on MAS later.** This needs your explicit sign-off because it conflicts with the stated MAS goal. [§1, §2, §4]

3. **Caller authentication is the heart of the security model.** A malicious script's whole advantage is that it runs as your user — so it can *also* just call our daemon. We defeat that by verifying the **audit token** of the connecting process (never the PID — PID reuse is a real exploit), turning it into a `SecCode`, and checking it against a code-signing requirement (Team ID + identifier), then layering an explicit per-use Touch ID grant. This is fully doable from Rust. [§5]

4. **SSH-agent integration is the high-value, low-risk win; GPG is hard.** A Secure-Enclave-backed `ecdsa-sha2-nistp256` agent transparently powers `git push`/`ssh` *and*, via `gpg.format=ssh`, git commit signing — for almost no extra code. GPG-over-Secure-Enclave is possible but constrained (SE is P-256-only; OpenPGP P-256 is uncommon) and should be a later, optional phase. [§6]

5. **The "cat config.json triggers Touch ID and returns the secret" magic-file idea is mostly not achievable transparently, and not on MAS.** Endpoint Security can gate a file open but cannot substitute content; macFUSE needs a kext; dyld interposition is blocked by SIP. The one clean path is **FSKit** (userspace filesystem, macOS 15+, *MAS-distributable*) or fuse-t — but FSKit is young. **Recommendation: build explicit, robust shims first (`secrets run -- <cmd>` env injection, `secrets cat`, a git smudge/clean filter, direnv integration); treat the FSKit "magic mount" as a later research spike.** [§7]

---

## 1. Can a Rust app ship on the Mac App Store?

**Yes — Rust is not the blocker.** Rust's stdlib and default (system) allocator use no private APIs or disallowed syscalls. Real example: **ViewSkater**, a Rust app shipped on MAS ([write-up](https://ggando.com/blog/appstore/)). Templates: [kattrali/rust-mac-app-examples](https://github.com/kattrali/rust-mac-app-examples).

**Hard MAS requirements (none Rust-specific):**
- App Sandbox entitlement `com.apple.security.app-sandbox` — **mandatory**, on *every* bundled executable.
- Hardened Runtime (`codesign --options runtime`).
- "3rd Party Mac Developer Application" + "3rd Party Mac Developer Installer" certs (not Developer ID).
- Embedded Mac App Store provisioning profile.
- No private/SPI symbols — **static binary analysis rejects them.** The one real Rust hazard: a GUI crate pulling in a private symbol (e.g. `winit` 0.30 referenced `_CGSSetWindowBackgroundBlurRadius` and was rejected until patched). **Audit the dependency tree for private symbols before submitting.**
- MAS uses human App Review, not notarization.

Sources: [Apple App Sandbox](https://developer.apple.com/documentation/security/app-sandbox), [Configuring the macOS App Sandbox](https://developer.apple.com/documentation/xcode/configuring-the-macos-app-sandbox), [ViewSkater](https://ggando.com/blog/appstore/), [cacao App-Store notes](https://github.com/ryanmcgrath/cacao).

### CLI on MAS — the disqualifier
- **MAS distributes `.app` bundles only — you cannot ship a standalone CLI as a MAS product.**
- A CLI embedded inside a sandboxed app must itself be sandboxed; once it carries `com.apple.security.inherit`, **it can only be sublaunched by the parent app — it cannot be run from Terminal.** ([Twocanoes](https://twocanoes.com/adding-a-command-line-tool-helper-to-a-mac-app-store-app/), [Apple: embedding a helper tool](https://developer.apple.com/documentation/xcode/embedding-a-helper-tool-in-a-sandboxed-app)).
- This is exactly why **1Password ships its GUI on MAS but its `op` CLI as a separate direct download** ([1Password CLI](https://1password.com/downloads/command-line)).

### What the MAS sandbox forbids that a secrets broker needs
No silent access to `~/.ssh`/`~/.aws`/dotfiles; limited cross-process IPC; no user-invokable CLI; **no privileged daemon / credential-broker service that arbitrary processes call**. → A broker is forced onto Developer-ID direct distribution. Sources: [byby.dev distribution](https://byby.dev/distributing-macos-apps), [mjtsai](https://mjtsai.com/blog/2022/08/26/sandboxing-a-command-line-tool-with-paths-as-arguments/).

---

## 2. Distribution decision (NEEDS SIGN-OFF)

| | Mac App Store | Developer-ID direct download |
|---|---|---|
| Sandbox | Required | Optional (Secretive ships **unsandboxed** + hardened runtime) |
| Terminal CLI | Impossible | Fine |
| Global daemon / agent socket | Impossible | Fine (via `SMAppService`) |
| Inspect/verify caller code signature | Blocked | Fine |
| Gatekeeper | Human review | `notarytool` notarization |

**Recommendation:** primary distribution is **Developer-ID, notarized, hardened-runtime, direct download (+ Homebrew Cask)** — exactly what Secretive and the 1Password CLI do. A *limited* SwiftUI GUI could be listed on MAS later, but the daemon/CLI/agents cannot. Decide explicitly whether MAS presence is worth maintaining a crippled second build, or whether direct-download-only (like Secretive) is acceptable for v1.

---

## 3. Is the sandbox container a real confidentiality boundary? (No.)

- Containers live at `~/Library/Containers/<bundle-id>/Data`; on macOS 14+ the container is associated with the app via its **code signature**, not just bundle ID ([lapcatsoftware](https://lapcatsoftware.com/articles/2023/6/1.html)).
- macOS 12+ **does** block other processes — including non-sandboxed Terminal and root — from reading another app's container (TCC "would like to access data from other apps" prompt). The original "a shell script can just `cat` the file because Unix perms allow the owner" assumption is **outdated**. ([mysk CVE write-up](https://mysk.blog/2026/05/19/cve-2026-28910/)).
- **But it is a consent gate, not crypto, and it leaks:**
  - **Full Disk Access overrides it entirely** — and malware routinely obtains FDA via social engineering / Automation. ([SentinelOne TCC bypass](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/), [MITRE T1548.006](https://attack.mitre.org/techniques/T1548/006/)).
  - It has been **bypassed by design quirks** (CVE-2026-28910: a drag-and-drop `com.apple.macl` grant, no privileges needed).
  - Files are encrypted only by the **FileVault volume key, which is live the entire time the Mac is unlocked** — macOS Data Protection classes for general app files behave like FileVault (key discarded only at *logout*, not lock). ([Apple Data Protection classes](https://support.apple.com/guide/security/data-protection-classes-secb010e978a/web)).

**Strongest at-rest protection against a same-user attacker**, weakest→strongest:
1. Plain files in container — *inadequate for secrets.*
2. Keychain item, default accessibility.
3. + `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
4. + `SecAccessControl` ACL (`.userPresence` / `.biometryCurrentSet`) — every read forces fresh Touch ID/passcode.
5. **Secret wrapped by a non-exportable Secure-Enclave key + biometric ACL** — key material never leaves the chip; a fully-compromised user account still cannot exfiltrate it, only trigger a prompt the user must physically satisfy.

Sources: [Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave), [WhenUnlockedThisDeviceOnly](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly), [biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset).

---

## 4. Storage at rest — design

The user's directive is a **custom encrypted store inside the app container** (not the OS keychain as primary store). Reconcile with §3 as follows:

- **Store**: encrypted file/DB in the container (e.g. an encrypted SQLite via app-level AEAD, or a structured encrypted blob). Each secret encrypted with a **Data Encryption Key (DEK)**.
- **AEAD**: **AES-256-GCM** (Apple-silicon hardware accelerated) is a fine default given we control nonces; use **XChaCha20-Poly1305** or **AES-GCM-SIV** if nonce uniqueness can't be guaranteed. Crates: `ring` or RustCrypto `aes-gcm`/`chacha20poly1305`/`aes-gcm-siv`, `zeroize` for key buffers.
- **Key wrapping**: the DEK is wrapped by a **Secure-Enclave P-256 key via ECIES** (`SecKeyCreateEncryptedData`, algorithm `ECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). SE key created with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + a `SecAccessControl` ACL (`.userPresence` or `.biometryCurrentSet`). The wrapped DEK + ciphertext live in the container; plaintext DEK is zeroized after use.
- **Doable in Rust**: `security-framework` ≥3.7 wraps SE key-gen + ECIES encrypt/decrypt (`SecKey`, `Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM`); dedicated [`secure-enclave-rs`](https://github.com/carlvoller/secure-enclave-rs) exists too. **Only a *custom* biometric prompt (LAContext text/reuse-duration) needs a thin Swift/ObjC FFI shim**; if the OS auto-prompt on key use is acceptable, stay pure-Rust.
- **Recovery (must-have)**: SE keys are non-exportable and device-bound — wipe = data loss. Add a passphrase-derived KEK (Argon2id) that *also* wraps the DEK, stored as escrow, so the store is recoverable on a new device.

Sources: [Protecting keys with the Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave), [security-framework Algorithm](https://docs.rs/security-framework/latest/security_framework/key/enum.Algorithm.html), [ECIES internals](https://darthnull.org/secure-enclave-ecies/).

### 4.1 Pluggable backends: two orthogonal axes (storage × custodian)

The supported backends are **not one list** — they fall on two different axes, and conflating them produces a wrong design:

- **Storage backends** hold the secret *bytes* — "where do the ciphertext records live, and how big can they be."
- **Key custodians** hold *non-exportable key material* and wrap/unwrap (or sign) without ever releasing the key — "what protects the DEK / signs."

A protected secret = **one storage backend × one custodian**. E.g. `{sandbox file} × {SE}` = large blob wrapped by an SE key; `{keychain} × {SE}` = small item with an SE-backed ACL; `{sandbox file} × {YubiKey}` = blob wrapped by a PIV key on the token.

Two common misconceptions this corrects:

1. **The keychain is NOT "OS-gated but unencrypted."** Keychain items are genuinely encrypted at rest: the data-protection keychain wraps items with class keys that on T2/Apple-silicon Macs are protected by the Secure Enclave; the legacy file keychain is encrypted under a login-password-derived key. So vs a plain sandbox file the keychain *adds* (for free): real at-rest encryption, built-in `SecAccessControl` ACLs (per-access biometric), and optional **iCloud-Keychain E2E sync** (§9). Its cost is a practical **KB-scale size limit** (designed for passwords/tokens, not files). [§3]
2. **The Secure Enclave does NOT store secrets — it protects keys.** There is no general user-data storage in the SE. "SE backend" therefore means *SE-as-custodian*: an SE P-256 key wraps the DEK (ECIES) or signs; the secret bytes live in a storage backend. SE capacity is irrelevant to secret size because secrets never enter it — only keys do.

**YubiKey** sits on the *custodian* axis beside the SE: a PIV ECC (or OpenPGP) key wraps/signs. On macOS a connected smartcard's keys surface through **CryptoTokenKit** as ordinary `SecKey`s — so a YubiKey custodian largely **reuses the same `security-framework` SecKey path as the SE** (this is exactly Secretive's `SmartCardSecretKit`). **Ledger** and **AWS KMS** are also custodians (hardware/remote signers), deferred to later (TASKS.md).

**Capability matrix** (drives which combos are offered + the per-secret UX):

| Backend | Axis | Max size | At-rest crypto | Per-access biometric | Hardware-bound (non-exportable) | Syncable | Needs device present |
|---|---|---|---|---|---|---|---|
| Sandbox file (custom store) | storage | large / files | app AEAD (**pair with a custodian**) | via custodian | no (bytes are portable) | yes (encrypted blob, §9) | no |
| Keychain | storage | KB-scale | yes (SE-protected class keys) | yes (ACL) | item key non-exportable | yes (iCloud Keychain, E2E) | no |
| Secure Enclave | custodian | n/a (keys only) | n/a | yes (ACL) | yes | no (device-bound) | yes |
| YubiKey (PIV/PGP via CTK) | custodian | n/a (keys only) | n/a | touch / PIN | yes | no (token-bound) | yes (token inserted) |
| Ledger / AWS KMS ⏳ | custodian | n/a | n/a | device / IAM | yes | n/a | yes (or network) |

Design consequences:
- **Two Rust traits, not one:** `SecretStore` (storage) and `KeyCustodian` (wrap/unwrap + capability flags). Secretive's single `SecretStore` protocol conflates these because it only ever does SE/smartcard *signing*; we also store arbitrary secrets, so we need both axes.
- **Resolves the per-secret-key tension** (review item A): a per-secret / per-namespace DEK wrapped by the secret's chosen custodian makes per-secret biometric gating *cryptographic*, not just daemon policy.
- **Default combo on a modern Mac:** sandbox-file storage × SE custodian; **keychain storage** for small secrets that want iCloud-Keychain sync; **YubiKey custodian** as the portable / hardware-isolated alternative.

Sources: [Keychain data protection](https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web), [kSecUseDataProtectionKeychain](https://developer.apple.com/documentation/security/ksecusedataprotectionkeychain), [CryptoTokenKit](https://developer.apple.com/documentation/cryptotokenkit), [Secretive SmartCardSecretKit](https://github.com/maxgoedjen/secretive).

### 4.2 Cross-platform: the crate must compile (and run) on Linux *and* macOS

The core must build for both targets without failing; macOS-only APIs (Keychain, Secure Enclave, code-signing, LAContext) live behind `#[cfg(target_os = "macos")]` and simply **aren't registered** on Linux — selecting an unavailable backend is a clean runtime error, never a panic or a compile break. Each backend declares the platforms it supports; the registry exposes only what the running OS provides.

Linux has no Secure Enclave and no system keychain we'd trust (libsecret/Secret Service and the kernel keyring are software-only, weaker than the custodian model). So **Linux confidentiality comes entirely from the custodian**, not from any OS store:

| Backend | macOS | Linux | Notes |
|---|---|---|---|
| Sandbox-file store (our AEAD format) | ✅ | ✅ | Fully portable — it's our own encrypted file; **pair with a custodian** for real protection. |
| Keychain store | ✅ | ❌ | Apple data-protection keychain only. |
| Secure-Enclave custodian | ✅ | ❌ | SE is Apple-silicon only. |
| YubiKey custodian | ✅ | ✅ | macOS: CryptoTokenKit→`SecKey`; Linux: **PC/SC** (`pcsc`/`yubikey` crate). A `pcsc`-based impl works on *both* → preferred for a single cross-platform code path; CTK is the mac-native alternative. |
| AWS KMS custodian ⏳ | ✅ | ✅ | Pure SDK/network (`aws-sdk-kms`), no OS deps — identical on both. |
| Passphrase (software) custodian | ✅ | ✅ | Argon2id KEK; the portable baseline + recovery/escrow path. |
| TPM 2.0 custodian ⏳ | ❌ | ✅ | `tss-esapi`; deferred (TASKS.md). |

**v1 Linux story:** sandbox-file store × {YubiKey \| passphrase} custodian. KMS/TPM later. This means the YubiKey and passphrase custodians (and the whole storage/DEK/policy core) must be platform-agnostic; only SE/Keychain/code-signing/LAContext are `cfg`-gated to macOS.

---

## 5. Daemon IPC + caller authentication (the core security mechanism)

**Transport:** A **Unix domain socket** owned by a `launchd`/`SMAppService` agent is the pragmatic, pure-Rust choice. (XPC has nicer declarative caller checks but needs an ObjC/Swift listener shim; not worth it for a direct-download Rust daemon.)

**Caller authentication — the secure pattern:**
- **Never trust the PID.** `LOCAL_PEERPID` / `processIdentifier` are racy: an attacker can `posix_spawn(POSIX_SPAWN_SETEXEC)` to replace itself with a signed binary at the same PID after connecting (the real Malwarebytes / "[Say no to the PID](https://wojciechregula.blog/post/learn-xpc-exploitation-part-2-say-no-to-the-pid/)" bug).
- **Use the audit token.** On a Unix socket, `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` returns the peer's `audit_token_t` (embeds PID *generation*, defeating reuse). **`nix` does NOT expose `LOCAL_PEERTOKEN`** (only `PeerCredentials`/`PeerPidfd`) — call it via raw `libc::getsockopt` FFI in `secrets-platform` (§10.2). (On Linux the analogue is `SO_PEERCRED`, which `nix` *does* expose.)
- **Verify the signature.** Wrap the token in `CFData` → `SecCodeCopyGuestWithAttributes(NULL, {kSecGuestAttributeAudit: token}, …)` → `SecCodeCheckValidity` against a `SecRequirement` pinned to **Team ID + identifier**. All available in safe Rust via `security-framework` (`os::macos::code_signing`: `GuestAttributes::set_audit_token`, `SecCode::copy_guest_with_attribues`, `SecRequirement`, `check_validity`).
- **Signature check alone is insufficient** (CVE-2020-0984): also **reject** callers carrying `get-task-allow`, `cs.disable-library-validation`, or `cs.allow-dyld-environment-variables` (dylib-injection vectors), and require Hardened Runtime.
- **Authorization beyond identity:** for unknown third-party callers, layer an **explicit per-use Touch ID grant** naming the verified app, plus a persistent allowlist keyed by code requirement — the Secretive / 1Password model. Identity answers "who is this"; the prompt/allowlist answers "may it read *this* secret".

Sources: [Apple DTS (Quinn) XPC validation](https://developer.apple.com/forums/thread/681053), [reference impl SimpleXPCApp](https://github.com/securing/SimpleXPCApp), [audit tokens explained](https://knight.sc/reverse%20engineering/2020/03/20/audit-tokens-explained.html), [secure XPC pt3 / CVE-2020-0984](https://theevilbit.github.io/posts/secure_coding_xpc_part3/), [LOCAL_PEERTOKEN in XNU un.h](https://github.com/apple/darwin-xnu/blob/master/bsd/sys/un.h), [security-framework code_signing](https://docs.rs/security-framework/latest/security_framework/os/macos/code_signing/), [nix sockopt](https://github.com/nix-rust/nix/blob/master/src/sys/socket/sockopt.rs), [SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice).

**MAS note:** A sandboxed app can only vend a Mach service in its `<TeamID>.<group>` namespace and can't publish a discoverable global socket — reconfirming §2 that the broker must be direct-download.

### 5.1 Approval modes — the "requires approval: always" → Touch ID flow

A per-secret (or per-policy) **approval mode** governs whether using a secret demands a fresh user-presence check, on top of caller identity (§5):

- **`never`** — caller-identity check only (signed, allowlisted callers proceed silently).
- **`cached(duration)`** — one approval, then a reuse window (the "remember for N minutes" option); re-prompt after it lapses.
- **`always`** — **every** access by any caller triggers a fresh presence prompt naming the verified caller *and* the secret. This is the high-assurance mode for a script reading a secret.

The presence check is abstracted as an **`ApprovalProvider`** so it's cross-platform (§4.2):
- **macOS → biometric (`LAContext`).** Reference shape from the `../gm` project (`gm-macos`): `LAContext` + `LAPolicy::DeviceOwnerAuthentication` + `evaluatePolicy_localizedReason_reply` with a `block2::StackBlock` callback, bridged to a **blocking** call via a `dispatch2::DispatchSemaphore` (`objc2-local-authentication`, family-2). Adopt the mechanism; **improve on gm by** putting the verified caller + secret name into the `localizedReason` (gm only states the action, not *who* is asking) and by gating on §5 caller verification first. gm's `Guard` (authenticate-before-access, single-use, panics if bypassed) is a good internal-invariant pattern to keep.
- **Linux → no biometric.** Satisfy presence via (a) **YubiKey touch-to-sign** — the token's own touch policy *is* the hardware presence proof, the natural fit for `always`; or (b) a **passphrase/PIN or TTY/GUI confirmation** for software/KMS custodians. Caller identity on Linux is weaker (see below), so the approval prompt carries more of the assurance.

The mode lives in the policy engine (§5 authorization layer); `always` simply forces the `ApprovalProvider` on each request regardless of the cache.

---

## 6. SSH and GPG / git signing

### SSH agent — strongly realistic (do this first)
- The agent protocol (the Internet-Draft [`draft-ietf-sshm-ssh-agent`](https://datatracker.ietf.org/doc/draft-ietf-sshm-ssh-agent/) — **not** an RFC — / OpenSSH [PROTOCOL.agent](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.agent)) is tiny: bind a Unix socket, answer `SSH_AGENTC_REQUEST_IDENTITIES (11)` with public keys and `SSH_AGENTC_SIGN_REQUEST (13)` by signing — the private key never leaves the SE. Clients use it transparently via `SSH_AUTH_SOCK` / `IdentityAgent`. `git push` and `ssh` need no extra config.
- **Key type constraint:** SE is **P-256 only** → SSH type `ecdsa-sha2-nistp256`. No RSA, no ed25519. (Secretive lives with exactly this.)

### git commit signing via SSH — nearly free
- `gpg.format=ssh` + `user.signingKey` (a *public* key, with the private half in our agent) + `gpg.ssh.program` (default `ssh-keygen`). git runs `ssh-keygen -Y sign -n git -f <key>`; the `-f` key may be a public key whose private half is in the agent. So the **same agent signs commits.** Verification via `gpg.ssh.allowedSignersFile`.

Sources: [git-config](https://git-scm.com/docs/git-config), [ssh-keygen -Y sign](https://man.openbsd.org/ssh-keygen), [SSHSIG](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig).

### GPG — hard, defer
- git invokes `gpg.program` as `--status-fd=2 -bsau <key>` (payload on stdin, armored detached sig on stdout, success = `[GNUPG:] SIG_CREATED` on fd 2); verify is `--status-fd=1 --verify <sig> -`. git only needs **sign + verify**, not key listing — a small CLI surface. ([git gpg-interface.c](https://github.com/git/git/blob/master/gpg-interface.c)).
- The hard part is producing valid **OpenPGP** signature packets, and that **SE is P-256-only** while OpenPGP keys are usually RSA/ed25519. A P-256 ECDSA OpenPGP key is spec-valid ([RFC 6637](https://www.rfc-editor.org/rfc/rfc6637)) but uncommon.
- Two routes if pursued: (a) be the `gpg.program` (smallest code), or (b) emulate an OpenPGP smartcard via a **custom `scdaemon`** (`scdaemon-program`) reusing gpg-agent ([Rust precedent: scd-rs](https://github.com/quickvm/scd-rs)). A custom pinentry only unlocks an existing on-disk key — it does **not** move signing into the SE, so it doesn't solve our problem.
- Prior art: [KeetaNetwork/agent](https://github.com/KeetaNetwork/agent) (SE-backed GPG+SSH), [Secretive issue #63](https://github.com/maxgoedjen/secretive/issues/63) (investigated GPG, deferred — blockers were lifecycle, not crypto), [SecureEnclaveToken](https://github.com/mwielgoszewski/SecureEnclaveToken) (CryptoTokenKit virtual smartcard).

**Plan:** Phase: SSH agent → (free) SSH commit signing → (optional, later) GPG via `gpg.program` or scdaemon.

---

## 7. The "magic file" idea — `cat config.json` → Touch ID → real content

Feasibility per mechanism:

| Mechanism | Intercept read | Block for Touch ID | Substitute content | Modern macOS / SIP | MAS |
|---|---|---|---|---|---|
| **macFUSE** | ✅ | ✅ (read callback blocks) | ✅ | needs **kext** (SIP friction, Apple deprecating) | ❌ |
| **fuse-t** | ✅ | ✅ | ✅ | kextless (NFS/SMB; FSKit on macOS 26) | ❌ |
| **FSKit** (macOS 15+) | ✅ | ✅ | ✅ | userspace System Extension, no kext | ✅ **MAS-distributable** |
| **Endpoint Security** | ✅ (`AUTH_OPEN`) | ✅ (can delay verdict) | ❌ **allow/deny only** | needs Apple-approved `endpoint-security.client` entitlement | ❌ |
| **FIFO / symlink trick** | partial | partial | partial | fragile — breaks on `stat`/`mmap`/seek/re-read | n/a |
| **dyld interposition** | per-process only | — | — | **blocked by SIP / library validation** | ❌ |

Sources: [FSKit (Apple, "compatible with Mac App Store distribution")](https://developer.apple.com/documentation/fskit), [fuse-t](https://www.fuse-t.org/), [macFUSE](https://github.com/macfuse/macfuse), Endpoint Security `es_event_type_auth_open` (allow/deny, no content rewrite).

**Bottom line:** A truly transparent "any process reading `config.json` gets gated, materialized content" requires a filesystem layer. ES can *block* but not *substitute*. The clean, MAS-compatible path is **FSKit** — but it's young (macOS 15+, evolving, third-party maturity unproven). 

**Recommendation — build explicit shims first; FSKit is a later spike:**
- `secrets run -- <cmd>` — inject secrets as env vars into a child process (direnv/1Password `op run` model). *Primary, robust, no FS magic.*
- `secrets cat <name>` / `secrets get <name>` — explicit fetch.
- **git clean/smudge filter** — `config.json` stored as a reference/template in the repo; smudged with real secrets on checkout, cleaned on commit. Solves the "secret in repo" problem directly.
- direnv `.envrc` integration.
- *Later spike:* an FSKit "magic mount" of a dedicated `~/Secrets/` directory where reads are Touch-ID-gated — only if the explicit shims prove insufficient and FSKit matures.

---

## 8. Inspiration: Secretive and SeKey

### Secretive ([maxgoedjen/secretive](https://github.com/maxgoedjen/secretive), Swift, MIT) — the reference architecture
> Correction to a common assumption: Secretive is **not** on the Mac App Store. It ships **direct download + Homebrew, notarized, hardened runtime, NOT sandboxed** (its entitlements contain no `app-sandbox` key). This corroborates §2.

- **Three-process split:** `Secretive.app` (SwiftUI management GUI) ⟂ `SecretAgent.app` (headless background agent that owns the socket, store, signing, notifications; launched via **`SMAppService.loginItem`**, *not* hand-authored launchd plists) ⟂ a separate **XPC service that parses untrusted SSH wire bytes** in a lower-privilege process.
- **Capability-layered SwiftPM packages:** `SecretKit` (protocols) / `SecureEnclaveSecretKit` / `SmartCardSecretKit` (YubiKey fallback) / `SecretAgentKit` (agent+socket) / `SSHProtocolKit` (wire) / `Common`. A `SecretStore` protocol with pluggable backends — exactly the abstraction we want for "SSH + GPG over a custom store."
- **SE keys via CryptoKit**, stored as an opaque `dataRepresentation` blob inside a `kSecClassGenericPassword` item (not a live `SecKey`, not key material); ACL flags `.userPresence` / `.biometryCurrentSet`; `WhenUnlockedThisDeviceOnly`; `kSecUseDataProtectionKeychain`.
- **Caller provenance** (`SigningRequestTracer`): reads peer PID off the socket, walks the parent-process chain, and for each records name/path/icon **and a code-signature validity check** (`SecCodeCheckValidity`), surfaced in the Touch ID prompt ("X was accessed by Y"). This is the single most valuable idea to copy — and SeKey's biggest omission.
- **`SigningWitness` protocol:** a pluggable pre-sign **veto** hook (`speakNowOrForeverHoldYourPeace`, may throw to block) + post-sign **observer** — gives per-request policy + audit log for free.
- Handles only `REQUEST_IDENTITIES` + `SIGN_REQUEST`; everything else fails. Shared `keychain-access-groups` entitlement so GUI and agent (different bundle IDs) share keychain items. Zero third-party runtime deps; reproducible, attested builds; build SHA shown in About.

### SeKey ([sekey/sekey](https://github.com/sekey/sekey), Rust, MIT) — minimal Rust reference, now stale
- Single Rust binary, modes via `clap`; `--daemon` binds `~/.sekey/ssh-agent.ssh`; user **hand-authors a launchd plist** (avoid this).
- SE via **raw `core-foundation` FFI** (no `security-framework` crate): `kSecAttrTokenIDSecureEnclave`, `kSecAttrKeyTypeEC`, `TouchIDAny | PrivateKeyUsage`, `WhenUnlockedThisDeviceOnly`; signs with `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`.
- Implements only `identities()` + `sign_request()`; key lookup by SHA-1 of the pubkey blob.
- **Weaknesses to avoid:** *no caller verification at all* (signs for anyone on the socket); static, context-free Touch ID prompt; stale/vulnerable deps (`rust-crypto`, `core-foundation 0.4`); sloppy error handling (double `SecItemAdd`, `while err == errSecDuplicateItem` loops). Unmaintained since 2022. Good as a *minimal* SE-from-Rust example; bad as a production model.

### Patterns to adopt / pitfalls to avoid
**Adopt:** the GUI⟂daemon⟂untrusted-parser process split; capability-layered crates with a `SecretStore` trait; **audit-token caller verification + code-signature check + "which app is asking" UI**; a witness/veto + audit hook; Touch ID prompts that name app *and* secret; store SE keys as opaque blobs via the maintained `security-framework` crate; shared `keychain-access-groups`; `SMAppService` (not hand-authored plists); minimal, audited dependency tree.
**Avoid:** hand-authored launchd plists; no/weak caller verification; stale crypto crates; raw-FFI error sloppiness; assuming MAS — validate the distribution model first; and warn users that SE keys are **non-exportable, non-migratable** (new Mac = new keys) — which is why the **custom encrypted store** (recoverable, syncable) is a deliberately separate, portable path from SE-backed signing keys.

---

## 9. iCloud sync (designed-for, not in v1)

| Option | Apple sees plaintext? | Conflict handling | Size | Sandbox/MAS | Rust |
|---|---|---|---|---|---|
| CloudKit private DB | No *if you client-side-encrypt* (else Apple-held keys w/o ADP) | real 3-way (`serverRecordChanged`, change tokens) | 1 MB/record, `CKAsset` exempt | yes | ObjC/Swift only (FFI via `objc2-cloudkit`) |
| `NSUbiquitousKeyValueStore` | Apple-held | last-writer-wins | 1 MB total | yes | objc2 FFI |
| iCloud Keychain (`kSecAttrSynchronizable`) | **No — genuine E2E** | per-item LWW | KB-scale | yes | **C API via `security-framework`** |

**Recommended future architecture:** sync the **already-client-side-encrypted blobs via CloudKit private DB** (Apple never sees plaintext; real merge support), and distribute the **wrapping key via iCloud Keychain** (genuine E2E; device 2 gets it automatically — solves key distribution without QR/passphrase pairing). 

**Tension to design around now:** a syncable key (in iCloud Keychain) is *by definition* not device-bound, which conflicts with SE-wrapping (device-bound, non-exportable). Resolution: keep **per-device SE-backed signing keys local/non-synced**, and use a separate **syncable secrets-wrapping key** for the portable encrypted store. Build the FFI seam for CloudKit and the key-separation now even though sync ships later.

Sources: [iCloud encryption](https://support.apple.com/guide/security/icloud-encryption-sec3cac31735/web), [CloudKit encrypting user data](https://developer.apple.com/documentation/cloudkit/encrypting-user-data), [kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable).

---

## 10. Recommended stack

- **Core, daemon, CLI, agents, TUI: Rust.** Crypto: `ring`/RustCrypto + `zeroize`. SE/keychain/code-signing: `security-framework` (+ `core-foundation`). Socket peer auth: macOS audit token via raw `libc` `LOCAL_PEERTOKEN` (NOT `nix`, §5/§10.2); Linux `SO_PEERCRED` via `nix`. TUI: **`ratatui` + `crossterm`** (proven by atuin/gitui; widgets + `tui-input`/`tui-textarea`/`tui-tree-widget`). Agent lifecycle: `SMAppService`.
- **GUI: native AppKit in Rust via [`objc2-app-kit`](https://lib.rs/crates/objc2-app-kit) (DECIDED — all-Rust, no Swift).** The whole app stays in one language; the GUI calls the Rust core in-process with no FFI boundary. See §10.1.
- **Thin Swift/ObjC FFI shims only where Rust truly can't reach** (kept minimal): CloudKit (no C API) when sync is built; FSKit module if the magic-mount spike proceeds. Custom `LAContext` biometric prompts are reachable from `objc2` too (LocalAuthentication is Objective-C), so no Swift is required for the prompt.
- **Distribution: Developer-ID notarized direct download + Homebrew Cask** (primary); optional limited MAS GUI later (§2).

### 10.1 GUI decision: objc2-app-kit (all-Rust)

Chosen over SwiftUI to keep the entire product in Rust (core + daemon + CLI + TUI + agents + GUI), eliminating the Rust↔Swift boundary and any FFI marshaling — the GUI links the core directly.

**Liquid Glass is available** — `NSGlassEffectView` and `NSGlassEffectContainerView` (macOS 26+) are already bound in the current `objc2-app-kit` ([docs.rs](https://docs.rs/objc2-app-kit/latest/objc2_app_kit/struct.NSGlassEffectContainerView.html)), and standard AppKit chrome (toolbar/sidebar/sheets) adopts glass automatically when built against the macOS 26 SDK. `objc2` is the modern, maintained binding (supersedes `cocoa`/`objc`); precedent for AppKit-in-Rust on the App Store is ViewSkater. `NSStatusItem` covers the menu-bar/background presence.

**Accepted trade-offs vs SwiftUI** (and how we mitigate):
- *Imperative AppKit is verbose* — delegates via `objc2`'s `define_class!`, target/action wiring, Auto Layout by hand. Mitigation: keep the GUI a thin client over the daemon IPC (no business logic in the view layer), build a small reusable AppKit helper layer; consider [`cacao`](https://github.com/ryanmcgrath/cacao) for ergonomics only if its macOS 26 coverage proves sufficient (it's beta-quality — prefer raw `objc2-app-kit` for new APIs).
- *Only the AppKit subset of glass* — no SwiftUI-only `glassEffectID` morphing / `GlassEffectContainer` union / `.buttonStyle(.glass)`. Acceptable for a CRUD app; `NSGlassEffectView` + auto chrome covers the look.
- *No compiler availability-checking* — `NSGlassEffectView` is macOS 26+. Must runtime-guard (version check) and fall back to `NSVisualEffectView` on older OSes, or it crashes. This is a hard requirement, not optional.
- *Binding/SDK freshness* — pin `objc2-app-kit` to a version tracking the macOS 26 SDK; audit the dependency tree for private symbols before any MAS submission (the winit `_CGSSetWindowBackgroundBlurRadius` rejection lesson, §1).

### 10.2 Cross-platform compilation architecture (Linux + macOS)

The workspace builds for both targets; platform-specific code is `cfg`-quarantined so neither target pulls the other's deps:

- **`secrets-core`** — 100% platform-agnostic: `SecretStore`/`KeyCustodian`/`ApprovalProvider` traits, AEAD (`ring`/RustCrypto), DEK lifecycle, policy + approval-mode engine, audit log. Builds anywhere; no `cfg`.
- **`secrets-platform`** — the only crate with `cfg`-split modules and `unsafe`/FFI:
  - `#[cfg(target_os = "macos")]` → SE custodian, Keychain store, code-signing caller-auth (`security-framework` + `core-foundation` + `libc`), LAContext approval (`objc2-*`).
  - `#[cfg(target_os = "linux")]` → PC/SC YubiKey custodian (`pcsc`/`yubikey`), passphrase approval/TTY-confirm, (later TPM `tss-esapi`).
  - **Cross-platform custodians** (no `cfg`): YubiKey-via-`pcsc` (if chosen as the single path), AWS-KMS (`aws-sdk-kms`), passphrase (`argon2`).
- **macOS-only deps must be `[target.'cfg(target_os = "macos")'.dependencies]`** in Cargo.toml so a Linux build never compiles `security-framework`/`objc2-*`.

**Caller authentication degrades on Linux** (§5 is macOS-strong): there is no notarization / Team-ID / `SecCode` equivalent. The Linux path is **`SO_PEERCRED`** (peer uid/gid/pid — `nix` *does* expose `PeerCredentials`) + reading `/proc/<pid>/exe` + an optional binary-hash allowlist. This is best-effort identity (no code-signing chain), so on Linux the **approval prompt (§5.1) carries more of the trust** than caller identity does. Document the weaker Linux guarantee explicitly. (Note the asymmetry: macOS needs raw `libc` for `LOCAL_PEERTOKEN` because `nix` lacks it; Linux gets `SO_PEERCRED` from `nix` directly.)

---

## 11. Open decisions — RESOLVED in Phase 0 (2026-06)
All four adopted as recommended:
1. **Distribution (§2):** ✅ **direct-download + Homebrew only for v1** (no MAS build). Revisit a limited MAS GUI later.
2. **Magic file (§7):** ✅ **explicit shims** (`secrets run`, git smudge/clean filter); **defer FSKit** to a later spike.
3. **Biometric prompt:** ✅ **custom `LAContext` prompt early** (names the verified caller + secret), reachable from `objc2` without Swift.
4. **GPG:** ✅ **SSH-signing first**; GPG is an explicitly-optional later phase (PLAN Phase 9).

**Also resolved:** GUI stack — **objc2-app-kit, all-Rust** (§10.1). Distribution Team ID — **`F6243N2BNU`** (PRIVACYTECH SOFTWARE). Crate naming — `secrets-*` packages, binary `secrets` from package `secrets-bin` (`secrets`/`secrets-cli` taken on crates.io).
