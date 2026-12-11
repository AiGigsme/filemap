#!/bin/zsh
# Build FileMap.app + FileMap.dmg for distribution outside the Mac App Store.
#
# Honest limits: without a paid Apple Developer ID this produces an
# *ad-hoc signed* app. It runs fine, but Gatekeeper shows an
# "unidentified developer" warning on first launch on other Macs — that is
# the #1 first-use rejection for indie macOS apps, and only notarization
# (needs Developer ID + Apple account) removes it. See README "Publishing".
#
# Usage:
#   ./scripts/package-macos.sh                      # ad-hoc signed build
#   CODESIGN_IDENTITY="Developer ID Application: …" ./scripts/package-macos.sh
#   NOTARIZE=1 APPLE_ID=… TEAM_ID=… APP_PASSWORD=… ./scripts/package-macos.sh
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
echo "==> cargo build --release (FileMap $VERSION)"
cargo build --release

APP="dist/FileMap.app"
STAGE="dist/stage"
rm -rf dist
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$STAGE"
cp target/release/filemap "$APP/Contents/MacOS/FileMap"
chmod +x "$APP/Contents/MacOS/FileMap"
if [[ -f assets/AppIcon.icns ]]; then
    cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
else
    echo "NOTE: assets/AppIcon.icns missing (run scripts/make-icon.py + iconutil) — generic icon will be used"
fi

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>FileMap</string>
    <key>CFBundleDisplayName</key><string>FileMap</string>
    <key>CFBundleIdentifier</key><string>local.filemap.app</string>
    <key>CFBundleVersion</key><string>$VERSION</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleExecutable</key><string>FileMap</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
EOF
plutil -lint "$APP/Contents/Info.plist"

IDENTITY="${CODESIGN_IDENTITY:--}"
if [[ "$IDENTITY" == "-" ]]; then
    # Auto-detect a sole Developer ID identity in the login keychain.
    DETECTED="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\([^"]*Developer ID Application[^"]*\)".*/\1/p' | head -1)"
    if [[ -n "$DETECTED" ]]; then
        IDENTITY="$DETECTED"
        echo "==> auto-detected Developer ID identity: $IDENTITY"
    fi
fi
if [[ "$IDENTITY" == "-" ]]; then
    echo "==> ad-hoc signing (NOT notarized — Gatekeeper will warn on other Macs)"
    codesign --force --deep --sign - "$APP"
else
    echo "==> signing with: $IDENTITY"
    codesign --force --deep --options runtime --timestamp --sign "$IDENTITY" "$APP"
fi
codesign --verify --deep --strict "$APP" && echo "signature OK"

echo "==> building DMG"
cp -R "$APP" "$STAGE/"
hdiutil create -volname "FileMap" -srcfolder "$STAGE" -ov -format UDZO "dist/FileMap.dmg" >/dev/null
rm -rf "$STAGE"

if [[ "${NOTARIZE:-0}" == "1" ]]; then
    echo "==> submitting DMG for notarization (this can take minutes)"
    if [[ -n "${NOTARY_PROFILE:-}" ]]; then
        # Preferred: credentials stored in the login keychain by
        # `xcrun notarytool store-credentials "$NOTARY_PROFILE" ...` —
        # no password in env vars, shell history, or CI logs.
        xcrun notarytool submit "dist/FileMap.dmg" --keychain-profile "$NOTARY_PROFILE" --wait
    else
        : "${APPLE_ID:?set APPLE_ID (or NOTARY_PROFILE)} ${TEAM_ID:?set TEAM_ID} ${APP_PASSWORD:?set APP_PASSWORD (app-specific password)}"
        xcrun notarytool submit "dist/FileMap.dmg" --apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$APP_PASSWORD" --wait
    fi
    xcrun stapler staple "dist/FileMap.dmg"
    xcrun stapler validate "dist/FileMap.dmg"
    echo "notarized + stapled: Gatekeeper should accept silently"
else
    echo "NOTE: not notarized. To publish without the Gatekeeper warning:"
    echo "  1) Enroll in Apple Developer Program (99 USD/yr) and install a 'Developer ID Application' cert"
    echo "  2) NOTARIZE=1 NOTARY_PROFILE=filemap-notary $0   (after: xcrun notarytool store-credentials filemap-notary …)"
fi

ls -lh dist/
echo "Done: dist/FileMap.app + dist/FileMap.dmg"
