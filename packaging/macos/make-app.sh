#!/usr/bin/env bash
# Assemble, sign, and install `Secrets.app` so the GUI is launchable from Finder,
# Launchpad, Spotlight, and `open -a Secrets` — a bare Mach-O (`secrets-gui`) is
# not, which is why the GUI "doesn't show up in Applications".
#
# A .app is just a directory tree with an Info.plist + the executable under
# Contents/MacOS. We point the bundle's executable at the *installed* `secrets-gui`
# (default ~/.local/bin/secrets-gui) so the bundle and the trusted CLI client are
# the same signed binary the daemon already trusts.
#
# Usage:
#   ./packaging/macos/make-app.sh                 # → ~/Applications/Secrets.app
#   APPS=/Applications ./packaging/macos/make-app.sh
#   GUI_BIN=/path/to/secrets-gui SIGN_ID=… ./packaging/macos/make-app.sh
set -euo pipefail

cd "$(dirname "$0")/../.."   # repo root

PREFIX="${PREFIX:-$HOME/.local/bin}"
GUI_BIN="${GUI_BIN:-$PREFIX/secrets-gui}"
APPS="${APPS:-$HOME/Applications}"          # ~/Applications needs no admin rights
SIGN_ID="${SIGN_ID:-400F8033ABDC5B299EF7AA93479867784153333B}"
APP="$APPS/Secrets.app"

[ -x "$GUI_BIN" ] || {
  echo "error: no secrets-gui at $GUI_BIN — run ./packaging/macos/install.sh first" >&2
  echo "       (or set GUI_BIN=./target/release/secrets-gui after a release build)" >&2
  exit 1
}

echo "==> assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp packaging/macos/Info.plist "$APP/Contents/Info.plist"
# The launchable executable must match CFBundleExecutable (secrets-gui).
cp "$GUI_BIN" "$APP/Contents/MacOS/secrets-gui"
printf 'APPL????' > "$APP/Contents/PkgInfo"

echo "==> signing the bundle"
# Sign the nested executable first, then the bundle, with the designated
# identifier the daemon's caller requirement pins.
codesign --force --identifier in.privacytech.secrets --options runtime --timestamp \
  --sign "$SIGN_ID" "$APP/Contents/MacOS/secrets-gui"
codesign --force --identifier in.privacytech.secrets --options runtime --timestamp \
  --sign "$SIGN_ID" "$APP"
codesign --verify --strict --verbose=2 "$APP"

# Refresh Launch Services so it appears in Spotlight/Launchpad immediately.
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
  -f "$APP" 2>/dev/null || true

cat <<EOF

Installed: $APP

Open it from Finder/Launchpad/Spotlight, or:
  open -a Secrets
  open "$APP"

Note: the GUI talks to the same auto-started \`secretsd\` as the CLI. If you
launched the daemon via the CLI, it already trusts $PREFIX/secrets-gui — the
bundle runs that same signed binary, so reveals work. If \`secretsd\` isn't
running yet, start it once via the CLI (e.g. \`secrets list\`) or the daemon
auto-spawns on first CLI use.
EOF
