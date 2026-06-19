# Packaging & distribution (Phase 7)

Primary distribution is **Developer-ID, notarized, hardened-runtime, direct
download + Homebrew** — not the Mac App Store (RESEARCH §2; a broker daemon + CLI
can't live on MAS).

## macOS

- `macos/Info.plist` — `Secrets.app` bundle metadata (`in.privacytech.secrets`, min OS 26).
- `macos/secrets.entitlements` — shared `keychain-access-groups`; **not** sandboxed
  (Developer-ID). Hardened Runtime via `codesign --options runtime`.
- `macos/in.privacytech.secrets.daemon.plist` — the agent launchd plist, bundled at
  `Secrets.app/Contents/Library/LaunchAgents/` and registered via `SMAppService`.
- `macos/notarize.sh` — release sign → notarize → staple. **Needs the paid Apple
  account (Team `F6243N2BNU`)** — the one step CI can't run.

Bundle layout:

```
Secrets.app/Contents/
  MacOS/secrets-gui            # GUI host
  MacOS/secretsd               # embedded agent
  Library/LaunchAgents/in.privacytech.secrets.daemon.plist
  Info.plist
```

The `op`-style `secrets` CLI ships as a separate direct download / Homebrew (it
cannot be a MAS product — RESEARCH §1).

## Linux

- `linux/secretsd.service` — systemd **user** unit. Install to
  `~/.config/systemd/user/`, then `systemctl --user enable --now secretsd`.
- Ship `secrets` + `secretsd` as a tarball (and/or `.deb`/`.rpm`/AUR). No
  notarization equivalent; confidentiality rests on the custodian + approval.

## Homebrew

`homebrew/secrets.rb` builds the CLI + daemon from source (update `url`/`sha256`
per release; cut releases with the `/release` skill).

## Publishing crates

Crates are `publish = false` today. Before any crates.io publish, **whitelist**
shipped files (`include = [...]`) per crate and verify with
`cargo package --list` — never blacklist (global packaging rule). Names are
reserved-by-availability: `secrets-*` are free; the CLI package is `secrets-bin`
because `secrets`/`secrets-cli` are taken (binary is still `secrets`).
