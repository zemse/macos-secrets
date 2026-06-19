#!/usr/bin/env bash
# Build → Developer-ID sign → notarize → package the `secrets` binaries for
# distribution (GitHub Release tarball + Homebrew tap). RESEARCH §2, PLAN Phase 7.
#
# This is the SHIPPING script (supersedes the old notarize.sh). It needs:
#   - a "Developer ID Application" cert under the PrivacyTech team F6243N2BNU
#     (the trust requirement pins OU=F6243N2BNU — an Apple Development cert or a
#     personal-team Developer ID will sign but won't satisfy the daemon's own
#     caller requirement, so the shipped clients would be rejected). See SHIPPING.md.
#   - notarytool credentials stored as a keychain profile (`store-credentials`).
#
# Env:
#   VERSION           release version, e.g. 0.1.0 (default: `git describe`)
#   SIGN_ID           "Developer ID Application: … (F6243N2BNU)" identity or hash
#   KEYCHAIN_PROFILE  notarytool keychain profile name
#   UNIVERSAL=1       build a universal2 (arm64+x86_64) binary via lipo (needs both
#                     rustup targets); default builds for the host arch only.
#
# Output: dist/secrets-<version>-<arch>-apple-darwin.tar.gz  (+ .sha256)
set -euo pipefail

cd "$(dirname "$0")/../.."   # repo root

VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo 0.0.0)}"
VERSION="${VERSION#v}"
: "${SIGN_ID:?set SIGN_ID to a 'Developer ID Application' identity under team F6243N2BNU}"
: "${KEYCHAIN_PROFILE:?set KEYCHAIN_PROFILE (xcrun notarytool store-credentials)}"
BINS=(secrets secretsd secrets-gui)

# Refuse to ship under the wrong team — the daemon would reject its own clients.
team=$(security find-certificate -c "$SIGN_ID" -p 2>/dev/null \
  | openssl x509 -noout -subject 2>/dev/null | grep -o 'OU=[A-Z0-9]*' | head -1 | cut -d= -f2 || true)
if [ -n "$team" ] && [ "$team" != "F6243N2BNU" ]; then
  echo "error: SIGN_ID team is '$team', expected F6243N2BNU (PrivacyTech)." >&2
  echo "       The caller requirement pins OU=F6243N2BNU; shipped clients would be rejected." >&2
  echo "       Get a Developer ID Application cert under the PrivacyTech account (see SHIPPING.md)." >&2
  exit 1
fi

STAGE="$(pwd)/dist/stage"
rm -rf "$STAGE" && mkdir -p "$STAGE"

build_arch() {  # $1 = rust target triple
  echo "==> building release ($1)"
  rustup target list --installed | grep -qx "$1" \
    || { echo "missing target $1 — run: rustup target add $1" >&2; exit 1; }
  cargo build --release --target "$1" --bin secrets --bin secretsd --bin secrets-gui
}

if [ "${UNIVERSAL:-0}" = "1" ]; then
  ARCH="universal"
  build_arch aarch64-apple-darwin
  build_arch x86_64-apple-darwin
  for b in "${BINS[@]}"; do
    lipo -create -output "$STAGE/$b" \
      "target/aarch64-apple-darwin/release/$b" \
      "target/x86_64-apple-darwin/release/$b"
  done
else
  HOST=$(uname -m); [ "$HOST" = "arm64" ] && ARCH=aarch64 || ARCH=x86_64
  build_arch "${ARCH}-apple-darwin"
  for b in "${BINS[@]}"; do cp "target/${ARCH}-apple-darwin/release/$b" "$STAGE/$b"; done
fi

echo "==> codesign (Hardened Runtime, identifier in.privacytech.secrets)"
for b in "${BINS[@]}"; do
  # No --entitlements: the default keychain-KEK custodian uses legacy
  # generic-password APIs (no entitlement needed). SE/iCloud modes need a .app.
  codesign --force --identifier in.privacytech.secrets --options runtime \
    --timestamp --sign "$SIGN_ID" "$STAGE/$b"
  codesign --verify --strict --verbose=2 "$STAGE/$b"
done

echo "==> notarize"
# Notarize a zip of the binaries. NOTE: a ticket cannot be *stapled* to a bare
# Mach-O (only .app/.dmg/.pkg). For CLI tools this is fine — Homebrew/curl
# downloads don't carry the quarantine xattr, so Gatekeeper isn't gated on a
# stapled ticket; notarization still lets it pass an online assessment.
NZIP="$STAGE/notarize.zip"
ditto -c -k --keepParent "$STAGE" "$NZIP"  # zips the dir; harmless extra entry
( cd "$STAGE" && ditto -c -k "${BINS[@]}" "$NZIP" )  # flat zip of just the bins
xcrun notarytool submit "$NZIP" --keychain-profile "$KEYCHAIN_PROFILE" --wait
rm -f "$NZIP"

echo "==> package"
mkdir -p dist
TAR="dist/secrets-${VERSION}-${ARCH}-apple-darwin.tar.gz"
tar -czf "$TAR" -C "$STAGE" "${BINS[@]}"
shasum -a 256 "$TAR" | tee "${TAR}.sha256"
rm -rf "$STAGE"

cat <<EOF

Built: $TAR
SHA256 above goes into the Homebrew formula (packaging/homebrew/secrets.rb).

Next:
  gh release create v${VERSION} "$TAR" "${TAR}.sha256" --generate-notes
  # then bump url+sha256+version in the tap formula and push the tap.
EOF
