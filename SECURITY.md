# Security model

This documents what `secrets` actually protects against, and — just as
importantly — what it does **not**. The honest one-line claim is: *secrets are
encrypted with a key held by a hardware custodian (Secure Enclave / YubiKey) and
released only after a user-presence check* — **not** "hidden in a folder other
apps can't read" (RESEARCH §3).

## The three axes

A protected secret is the product of three independent choices (RESEARCH §4.1, §5.1):

1. **Storage** (`SecretStore`) — where the ciphertext lives. The store never sees
   plaintext or unwrapped keys.
2. **Custodian** (`KeyCustodian`) — holds the non-exportable key that wraps each
   secret's Data Encryption Key (DEK). Per-secret DEKs make per-secret unlock
   *cryptographic*, not merely policy.
3. **Approval** (`ApprovalProvider`) + **mode** (`never` / `cached(d)` / `always`)
   — the user-presence check enforced on every read.

Plus **caller authentication**: every privileged request is attributed to a
verified peer (never the PID) before authorization and approval run.

## Per-backend guarantees

| Backend | Protection | Notes |
|---|---|---|
| Secure Enclave custodian (macOS) | Key never leaves the chip; each unwrap forces user presence (Touch ID / passcode) via the `SecAccessControl` ACL. | Strongest. A fully-compromised user account can only *trigger a prompt*, not exfiltrate the key. Device-bound, non-migratable. |
| YubiKey custodian | Key bound to the token; touch-to-sign is the presence proof. | Portable across machines; requires the token present. |
| Keychain store (macOS) | Item encrypted at rest (class keys SE-protected on Apple silicon) + `SecAccessControl`. | KB-scale; a second layer under the DEK encryption. |
| Sandbox-file store | App-level AES-256-GCM only. | **As safe as its custodian** — the file itself is not a confidentiality boundary. |
| Passphrase custodian | Argon2id-derived KEK. | Software; the recovery/escrow path. See ceiling below. |

## Known limits (no silent gaps)

- **The recovery escrow lowers the ceiling.** When a passphrase escrow wraps the
  same DEK, anyone who copies that blob can brute-force it offline, bypassing the
  Secure Enclave entirely. Effective strength = `max(SE/biometric, passphrase
  strength)`. Argon2id cost params are therefore security-critical (review item B).
- **A long-lived daemon holds unwrapped material briefly.** `cached(d)` trades
  prompts for a window during which a DEK may be re-used; `always` avoids this.
  Plaintext/keys use `Zeroizing` and are scrubbed promptly.
- **Linux caller-auth is weaker than macOS.** There is no code-signing chain:
  identity is `SO_PEERCRED` + `/proc/<pid>/exe` (best-effort). The approval prompt
  carries more of the trust there (RESEARCH §10.2). The current Linux approval
  provider is a **placeholder** that auto-approves — real Linux presence
  (YubiKey touch / polkit) is still to land; do not rely on it for production.
- **The macOS hardware paths are not yet runtime-verified.** SE / Keychain /
  code-signing / LAContext compile against the real frameworks but their behaviour
  is covered only by `#[ignore]` hardware tests — run them on a real device.
- **No protection against a compromised daemon binary.** Caller-auth assumes the
  daemon and OS are trustworthy; an attacker who replaces `secretsd` itself is out
  of scope (as for any agent of this kind).

## Reporting

Security issues: soham@zemse.in.
