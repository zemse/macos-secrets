# Shipping `secrets`

Distribution model: **GitHub Release** (notarized tarball, source of truth) +
**Homebrew tap** (formula points at the release artifact). Direct-download /
Developer ID — not the Mac App Store (RESEARCH §2).

The daemon's caller requirement pins the **PrivacyTech** team
(`OU = F6243N2BNU`). Everything we ship must be signed under that team or the
shipped clients fail their own trust check at the socket.

---

## One-time setup (manual — only the account holder can do these)

### 1. Developer ID Application cert under PrivacyTech (F6243N2BNU)

The machine currently only has a *personal-team* Developer ID cert
(`Q85C5Q4JLB`) and a PrivacyTech *Apple Development* cert (local-runtime only).
Neither can ship. Create the missing one:

1. Sign in to <https://developer.apple.com/account> as the **PrivacyTech**
   (`F6243N2BNU`) team, role **Account Holder or Admin**.
2. Certificates → **+** → **Developer ID Application** → follow the CSR flow
   (Keychain Access → Certificate Assistant → Request a Certificate from a CA).
3. Download + double-click to install into the login keychain.
4. Verify:
   ```sh
   security find-identity -v -p codesigning | grep F6243N2BNU
   # expect: "Developer ID Application: PRIVACYTECH … (F6243N2BNU)"
   ```

> If PrivacyTech is an *Individual* (not Organization) account, "Developer ID
> Application" may be unavailable — Developer ID requires an **Organization**
> membership. If so, either upgrade the account or fall back to shipping under
> the personal team (re-pin `TEAM_ID` in `crates/secrets-platform/src/macos.rs`).

### 2. notarytool credentials

Store an App Store Connect API key (or app-specific password) as a keychain
profile so `release.sh` can notarize non-interactively:

```sh
xcrun notarytool store-credentials secrets-notary \
  --key AuthKey_XXXX.p8 --key-id <KEY_ID> --issuer <ISSUER_UUID>
# or: --apple-id soham@zemse.in --team-id F6243N2BNU --password <app-specific-pw>
```

### 3. Homebrew tap repo

Create `github.com/zemse/homebrew-tap` once; copy `packaging/homebrew/secrets.rb`
to `Formula/secrets.rb` there. Users then `brew install zemse/tap/secrets`.

---

## Per-release

```sh
# 1. tag
git tag v0.1.0 && git push --tags

# 2. build → sign → notarize → package (set the PrivacyTech Developer ID identity)
SIGN_ID="Developer ID Application: PRIVACYTECH SOFTWARE (OPC) PRIVATE LIMITED (F6243N2BNU)" \
KEYCHAIN_PROFILE=secrets-notary \
UNIVERSAL=1 \
  ./packaging/macos/release.sh
# → dist/secrets-0.1.0-universal-apple-darwin.tar.gz  (+ .sha256)
#   (drop UNIVERSAL=1 for a host-arch-only build; needs both rustup targets for universal)

# 3. publish the GitHub Release
gh release create v0.1.0 dist/*.tar.gz dist/*.sha256 --generate-notes

# 4. update the tap formula (version + url + sha256 from step 2), commit + push
#    in the zemse/homebrew-tap repo.
```

Then a user installs with:

```sh
brew install zemse/tap/secrets
secrets set db/url --allow 5m < value   # CLI auto-spawns the signed daemon
secrets get db/url                       # Touch ID
```

---

## Notes / gotchas

- **Stapling**: a notarization ticket cannot be stapled to a bare Mach-O (only
  `.app`/`.dmg`/`.pkg`). For CLI binaries this is fine — `brew`/`curl` downloads
  carry no quarantine xattr, so Gatekeeper isn't gated on a stapled ticket;
  notarization still passes an online assessment. The future GUI **Secrets.app**
  (DMG) *should* be stapled.
- **Don't `cargo install` / build from source** for distribution — unsigned
  binaries are rejected by the daemon (OU pin). Always ship via `release.sh`.
- **SE / iCloud modes** (`SECRETS_SE=1`, `SECRETS_ICLOUD=1`) need
  `keychain-access-groups` + a provisioning profile → ship as a provisioned
  `.app`, not a bare CLI (TASKS.md). The default keychain-KEK custodian ships as
  a plain signed CLI with no entitlements.
- **CI release** (`.github/workflows/release.yml`) can automate steps 2–3 on tag
  push once the Developer ID cert (base64) + notarytool key are added as repo
  secrets; until then run `release.sh` locally.
