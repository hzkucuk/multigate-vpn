#!/bin/bash
# Builds the universal macOS app and DMG: signed with Developer ID and,
# when App Store Connect API credentials are given, notarized and stapled.
#
#   APPLE_SIGNING_IDENTITY="Developer ID Application: …" \
#   NOTARIZE_ENV=~/path/to/notarize.env \
#   scripts/release-macos.sh
#
# NOTARIZE_ENV is optional. It is a file that sets APPLE_API_KEY,
# APPLE_API_ISSUER and APPLE_API_KEY_PATH. Without it the build is signed
# but not notarized (fine for local testing, not for distribution).
#
# The auto-update archive (MultiGate VPN.app.tar.gz + .sig) is signed with
# the updater key. UPDATER_KEY defaults to ~/.tauri/multigate-updater.key;
# its password is read from "$UPDATER_KEY.password".
set -euo pipefail

: "${APPLE_SIGNING_IDENTITY:?set APPLE_SIGNING_IDENTITY to your Developer ID Application identity}"
cd "$(dirname "$0")/.."

if [ -n "${NOTARIZE_ENV:-}" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$NOTARIZE_ENV"
  set +a
  bundles=app,dmg
else
  unset APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_PATH
  bundles=app
fi

UPDATER_KEY=${UPDATER_KEY:-$HOME/.tauri/multigate-updater.key}
[ -r "$UPDATER_KEY" ] && [ -r "$UPDATER_KEY.password" ] \
  || { echo "updater key not found: $UPDATER_KEY (+ .password)" >&2; exit 1; }
TAURI_SIGNING_PRIVATE_KEY=$(cat "$UPDATER_KEY")
TAURI_SIGNING_PRIVATE_KEY_PASSWORD=$(cat "$UPDATER_KEY.password")
export TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD

rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null

# The root helper is bundled as a resource and is not signed by the bundler.
# Notarization requires every executable to have the hardened runtime and a
# secure timestamp, so build it universal and sign it first. build.rs embeds
# the SHA-256 of this signed file into the app.
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release -p multigate-helper --target "$t"
done
lipo -create -output target/release/multigate-helper \
  target/aarch64-apple-darwin/release/multigate-helper \
  target/x86_64-apple-darwin/release/multigate-helper
codesign --force --options runtime --timestamp \
  --identifier com.hzkucuk.multigatevpn.helper \
  -s "$APPLE_SIGNING_IDENTITY" target/release/multigate-helper

(cd src-tauri && cargo tauri build --target universal-apple-darwin --bundles "$bundles")

out=target/universal-apple-darwin/release/bundle
app="$out/macos/MultiGate VPN.app"
helper_sum=$(/sbin/sha256 -q target/release/multigate-helper)
[ "$(/sbin/sha256 -q "$app/Contents/Resources/multigate-helper")" = "$helper_sum" ] \
  || { echo "bundled helper differs from the signed one" >&2; exit 1; }
codesign --verify --deep --strict "$app"

if [ -n "${NOTARIZE_ENV:-}" ]; then
  dmg=$(ls "$out"/dmg/*.dmg)
  xcrun notarytool submit "$dmg" --key "$APPLE_API_KEY_PATH" \
    --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER" --wait
  xcrun stapler staple "$dmg"
  spctl -a -t open --context context:primary-signature "$dmg"
  echo "$dmg"
fi
ls "$out"/macos/*.app.tar.gz "$out"/macos/*.app.tar.gz.sig
echo "$app"
