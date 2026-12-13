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
else
  unset APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_PATH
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
#
# REUSE_HELPER=<path> bundles an already signed helper instead (the one from
# the previous release's app). Use it when helper/ has not changed since
# that release: a re-signed helper has different bytes, and every user
# would be asked for an administrator password to "update" it.
if [ -n "${REUSE_HELPER:-}" ]; then
  [ "$(lipo -archs "$REUSE_HELPER")" = "x86_64 arm64" ] \
    || { echo "REUSE_HELPER is not a universal binary" >&2; exit 1; }
  codesign --verify --strict "$REUSE_HELPER"
  want=$(sed -n 's/^version = "\(.*\)"$/\1/p' helper/Cargo.toml | head -1)
  [ "$("$REUSE_HELPER" version)" = "$want" ] \
    || { echo "REUSE_HELPER is not helper $want" >&2; exit 1; }
  mkdir -p target/release
  cp "$REUSE_HELPER" target/release/multigate-helper
else
  for t in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --release -p multigate-helper --target "$t"
  done
  lipo -create -output target/release/multigate-helper \
    target/aarch64-apple-darwin/release/multigate-helper \
    target/x86_64-apple-darwin/release/multigate-helper
  codesign --force --options runtime --timestamp \
    --identifier com.hzkucuk.multigatevpn.helper \
    -s "$APPLE_SIGNING_IDENTITY" target/release/multigate-helper
fi

(cd src-tauri && cargo tauri build --target universal-apple-darwin --bundles app)

out=target/universal-apple-darwin/release/bundle
app="$out/macos/MultiGate VPN.app"
helper_sum=$(/sbin/sha256 -q target/release/multigate-helper)
[ "$(/sbin/sha256 -q "$app/Contents/MacOS/multigate-helper")" = "$helper_sum" ] \
  || { echo "bundled helper differs from the signed one" >&2; exit 1; }
codesign --verify --deep --strict "$app"
# The root service accepts only a hardened, undebuggable app: check that the
# release is one, and that no local test build of the helper slipped in.
# (Output is captured first: with pipefail, grep -q closing the pipe early
# would make codesign fail with SIGPIPE.)
sig=$(codesign -dv "$app" 2>&1)
[[ "$sig" == *"flags="*"(runtime)"* ]] \
  || { echo "app is not signed with the hardened runtime" >&2; exit 1; }
ents=$(codesign -d --entitlements - --xml "$app" 2>/dev/null || true)
[[ "$ents" != *"<key>"* ]] \
  || { echo "app has entitlements; the helper service would refuse it" >&2; exit 1; }
! grep -q mgdevtest "$app/Contents/MacOS/multigate-helper" \
  || { echo "bundled helper is a devtest build" >&2; exit 1; }

# The DMG is made here with hdiutil, not by the bundler: its Finder script
# can hang and leave a half-built image mounted, from which the app could be
# started by mistake.
if [ -n "${NOTARIZE_ENV:-}" ]; then
  version=$(sed -n 's/^version = "\(.*\)"$/\1/p' src-tauri/Cargo.toml | head -1)
  dmg="$out/dmg/MultiGate-VPN_${version}_macOS_universal.dmg"
  stage=$(mktemp -d)
  mnt=$(mktemp -d)
  trap 'hdiutil detach -quiet "$mnt" 2>/dev/null || true; rm -rf "$stage" "$mnt"' EXIT
  ditto "$app" "$stage/MultiGate VPN.app"
  ln -s /Applications "$stage/Applications"
  # The mounted disk shows the app icon.
  cp src-tauri/icons/icon.icns "$stage/.VolumeIcon.icns"
  mkdir -p "$out/dmg"
  rm -f "$dmg" "$dmg.rw.dmg"
  hdiutil create -volname "MultiGate VPN" -srcfolder "$stage" -format UDRW "$dmg.rw.dmg" >/dev/null
  # The volume shows .VolumeIcon.icns only with the custom-icon flag on its
  # root, which -srcfolder does not carry over: set it on the mounted image.
  hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$mnt" "$dmg.rw.dmg"
  SetFile -a C "$mnt"
  hdiutil detach -quiet "$mnt"
  hdiutil convert -quiet "$dmg.rw.dmg" -format UDZO -o "$dmg"
  rm -f "$dmg.rw.dmg"
  codesign --force --timestamp -s "$APPLE_SIGNING_IDENTITY" "$dmg"
  xcrun notarytool submit "$dmg" --key "$APPLE_API_KEY_PATH" \
    --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER" --wait
  xcrun stapler staple "$dmg"
  spctl -a -t open --context context:primary-signature "$dmg"
  echo "$dmg"
fi
ls "$out"/macos/*.app.tar.gz "$out"/macos/*.app.tar.gz.sig
echo "$app"
