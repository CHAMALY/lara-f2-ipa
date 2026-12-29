#!/bin/bash
# Builds an unsigned (pseudo-signed) lara.ipa.
#
# Hardened for CI:
#   * no mandatory xcpretty / xcbeautify (missing formatter used to abort the
#     build via `set -o pipefail`)
#   * always writes build/xcodebuild.log so failed runs are diagnosable
#   * xcodebuild's exit status is the one that decides success, not the formatter
#   * pseudo-signs every Mach-O inside the bundle, not just the main executable
#
# Env overrides:
#   CONFIGURATION=Release   build configuration (default: Debug)
#   ARCHS=arm64e            target arch (default: arm64e)
set -euo pipefail

cd "$(dirname "$0")/.."

APP_NAME=lara
CONFIGURATION="${CONFIGURATION:-Debug}"
ARCHS="${ARCHS:-arm64e}"
LOG="$PWD/build/xcodebuild.log"

rm -rf build/
mkdir -p build

echo "[*] $APP_NAME $CONFIGURATION ($ARCHS)"

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "ERROR: xcodebuild not found — this script needs macOS with Xcode." >&2
  exit 1
fi

# Pretty output if a formatter happens to exist, raw output otherwise.
# The formatter is never allowed to affect the build result.
FORMATTER=()
if command -v xcbeautify >/dev/null 2>&1; then
  FORMATTER=(xcbeautify --disable-logging)
elif command -v xcpretty >/dev/null 2>&1; then
  FORMATTER=(xcpretty --no-color)
fi

echo "[*] xcodebuild $(xcodebuild -version | tr '\n' ' ')"
echo "[*] formatter: ${FORMATTER[*]:-none (raw log)}"
echo

set +e
xcodebuild \
  -project "$APP_NAME.xcodeproj" \
  -scheme "$APP_NAME" \
  -configuration "$CONFIGURATION" \
  -sdk iphoneos \
  -arch "$ARCHS" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="Config/lara.entitlements" \
  archive \
  -archivePath "$PWD/build/$APP_NAME.xcarchive" \
  > >(tee "$LOG" | { if [ ${#FORMATTER[@]} -gt 0 ]; then "${FORMATTER[@]}"; else cat; fi; }) 2>&1
BUILD_STATUS=$?
wait
set -e

if [ "$BUILD_STATUS" -ne 0 ]; then
  echo
  echo "ERROR: xcodebuild failed (exit $BUILD_STATUS). Last 80 log lines:" >&2
  tail -n 80 "$LOG" >&2 || true
  exit "$BUILD_STATUS"
fi

APP_PATH="$PWD/build/$APP_NAME.xcarchive/Products/Applications/$APP_NAME.app"
if [ ! -d "$APP_PATH" ]; then
  echo "ERROR: missing app bundle at $APP_PATH" >&2
  exit 1
fi

rm -rf build/Payload
mkdir -p build/Payload
cp -R "$APP_PATH" build/Payload/

plutil -replace UIFileSharingEnabled -bool YES build/Payload/$APP_NAME.app/Info.plist

SIGNER=""
if command -v ldid >/dev/null 2>&1; then
  SIGNER=ldid
elif command -v codesign >/dev/null 2>&1; then
  SIGNER=codesign
else
  echo "ERROR: neither ldid nor codesign available; cannot pseudo-sign" >&2
  exit 1
fi
echo "[*] pseudo-signer: $SIGNER"

# sign_one <file> [entitlements]
# ldid is what jailbreak tooling expects; ad-hoc codesign is the fallback when
# Homebrew no longer ships ldid (same ad-hoc identity, entitlements embedded).
sign_one() {
  local f="$1" ent="${2:-}"
  if [ "$SIGNER" = ldid ]; then
    if [ -n "$ent" ]; then ldid -S"$ent" "$f"; else ldid -S"$f"; fi
  else
    if [ -n "$ent" ]; then
      codesign --force --sign - --timestamp=none --entitlements "$ent" "$f"
    else
      codesign --force --sign - --timestamp=none "$f"
    fi
  fi
}

# Pseudo-sign the main executable with the jailbreak entitlements...
sign_one "build/Payload/$APP_NAME.app/$APP_NAME" "Config/lara.entitlements"

# ...and every other Mach-O in the bundle (embedded tweaks / frameworks / dylibs).
# Anything left unsigned refuses to load on a jailed/TrollStore install.
signed=0
failed=0
while IFS= read -r -d '' f; do
  if file "$f" | grep -q "Mach-O"; then
    if sign_one "$f" >/dev/null 2>&1; then
      signed=$((signed + 1))
    else
      echo "WARN: could not sign $f" >&2
      failed=$((failed + 1))
    fi
  fi
done < <(find "build/Payload/$APP_NAME.app" -type f -print0)
echo "[*] pseudo-signed $signed Mach-O file(s)"
[ "$failed" -eq 0 ] || echo "WARN: $failed Mach-O file(s) could not be signed" >&2

(cd build && /usr/bin/zip -qry "$APP_NAME.ipa" Payload)

if [ ! -s "build/$APP_NAME.ipa" ]; then
  echo "ERROR: ipa was not produced" >&2
  exit 1
fi

echo
echo "build successful"
echo "ipa:    build/$APP_NAME.ipa"
echo "size:   $(du -h "build/$APP_NAME.ipa" | cut -f1)"
if command -v shasum >/dev/null 2>&1; then
  echo "sha256: $(shasum -a 256 "build/$APP_NAME.ipa" | cut -d' ' -f1)"
fi
exit 0
