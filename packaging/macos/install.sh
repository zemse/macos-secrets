#!/usr/bin/env bash
# Build, install, and code-sign the `secrets` binaries into a PATH directory.
#
# Signing happens AFTER the binary is copied into place (the signature is
# path-independent, but signing the final file guarantees it isn't modified
# afterwards — any later edit invalidates the signature). We sign WITHOUT
# entitlements: the default keychain-KEK custodian uses the legacy
# generic-password APIs, which need no `keychain-access-groups` entitlement (that
# one requires a provisioning profile and SIGKILLs a bare CLI). The SE / iCloud
# modes that *do* need entitlements require shipping as a provisioned .app.
#
# Usage:
#   ./packaging/macos/install.sh
#   PREFIX=/usr/local/bin SIGN_ID="Developer ID Application: …" ./packaging/macos/install.sh
set -euo pipefail

cd "$(dirname "$0")/../.."   # repo root

PREFIX="${PREFIX:-$HOME/.local/bin}"
# PrivacyTech team identity (OU F6243N2BNU). Override SIGN_ID for distribution
# (a Developer ID Application cert). `security find-identity -v -p codesigning`.
SIGN_ID="${SIGN_ID:-400F8033ABDC5B299EF7AA93479867784153333B}"
BINS=(secrets secretsd secrets-gui)

echo "==> building release"
cargo build --release

echo "==> installing to $PREFIX and signing"
mkdir -p "$PREFIX"
for b in "${BINS[@]}"; do
	install -m 0755 "target/release/$b" "$PREFIX/$b"
	# `-i in.privacytech.secrets`: all binaries share the designated identifier the
	# caller requirement pins (see CodeSignVerifier::first_party).
	codesign --force --identifier in.privacytech.secrets --options runtime \
		--timestamp --sign "$SIGN_ID" "$PREFIX/$b"
	codesign --verify --strict "$PREFIX/$b"
	team=$(codesign -dv "$PREFIX/$b" 2>&1 | sed -n 's/^TeamIdentifier=//p')
	echo "    $PREFIX/$b  (TeamIdentifier=${team:-none})"
done

# Also assemble the openable Secrets.app (unless NO_APP=1). A bare secrets-gui
# isn't launchable from Finder/Launchpad — the .app bundle is.
if [ "${NO_APP:-0}" != "1" ]; then
	echo "==> building Secrets.app"
	GUI_BIN="$PREFIX/secrets-gui" SIGN_ID="$SIGN_ID" ./packaging/macos/make-app.sh
fi

cat <<EOF

Installed: ${BINS[*]}

The daemon vends secrets only to *trusted* callers (matched by their on-disk
path). Start secretsd with the installed client paths trusted:

  export SECRETS_TRUST_CODE_ID="$PREFIX/secrets,$PREFIX/secrets-gui"
  secretsd &

Then: secrets set db/url --allow 5m < value ; secrets get db/url
The GUI is now in ~/Applications — open it with: open -a Secrets
EOF
