#!/usr/bin/env bash
# Developer-ID sign + notarize + staple the secrets binaries and Secrets.app
# (RESEARCH §2, PLAN Phase 7). Requires a paid Apple Developer account
# (Team F6243N2BNU) — this is the step that cannot run in CI.
#
# Env:
#   SIGN_ID    "Developer ID Application: PRIVACYTECH SOFTWARE (F6243N2BNU)"
#   KEYCHAIN_PROFILE  notarytool keychain profile name (see `notarytool store-credentials`)
set -euo pipefail

: "${SIGN_ID:?set SIGN_ID to your Developer ID Application identity}"
: "${KEYCHAIN_PROFILE:?set KEYCHAIN_PROFILE for notarytool}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENTITLEMENTS="$ROOT/packaging/macos/secrets.entitlements"
TARGET="$ROOT/target/release"

echo "==> building release binaries"
cargo build --release --bin secrets --bin secretsd --bin secrets-gui

echo "==> codesign (Hardened Runtime) each binary"
for bin in secrets secretsd secrets-gui; do
    codesign --force --timestamp --options runtime \
        --entitlements "$ENTITLEMENTS" \
        --sign "$SIGN_ID" "$TARGET/$bin"
done

echo "==> verify signatures"
for bin in secrets secretsd secrets-gui; do
    codesign --verify --strict --verbose=2 "$TARGET/$bin"
done

echo "==> notarize (zip → submit → wait → staple the .app once assembled)"
ZIP="$TARGET/secrets-notarize.zip"
ditto -c -k --keepParent "$TARGET/secrets" "$ZIP"
xcrun notarytool submit "$ZIP" --keychain-profile "$KEYCHAIN_PROFILE" --wait
# For the .app bundle: xcrun stapler staple "$TARGET/Secrets.app"

echo "==> done. (Assemble Secrets.app with the embedded agent + Info.plist, then staple.)"
