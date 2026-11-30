#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IOS_DIR="$ROOT_DIR/ios"
BUILD_DIR="$IOS_DIR/build"
STAGE_DIR="$BUILD_DIR/stage"
APP_DIR="$STAGE_DIR/Payload/OhMyHikyaku.app"
XCFRAMEWORK="$IOS_DIR/HikyakuMobile.xcframework"
OUT_IPA="${OUT_IPA:-$BUILD_DIR/OhMyHikyaku.ipa}"
BUNDLE_ID="${BUNDLE_ID:-com.example.ohmyhikyaku}"

GO_BIN="${GO_BIN:-$(command -v /opt/homebrew/bin/go || command -v go)}"
GOMOBILE_BIN="${GOMOBILE_BIN:-$(command -v "$HOME/go/bin/gomobile" || command -v gomobile)}"

if [ -z "$GO_BIN" ]; then
  echo "error: go not found" >&2
  exit 1
fi
if [ -z "$GOMOBILE_BIN" ]; then
  echo "error: gomobile not found; install with: $GO_BIN install github.com/sagernet/gomobile/cmd/{gomobile,gobind}@v0.1.13" >&2
  exit 1
fi

echo "==> Building HikyakuMobile.xcframework (ios/arm64, with_low_memory)..."
(
  cd "$ROOT_DIR"
  PATH="$(dirname "$GO_BIN"):$(dirname "$GOMOBILE_BIN"):$PATH" \
    "$GOMOBILE_BIN" bind -v \
    -target ios/arm64 \
    -iosversion 15.0 \
    -tags with_low_memory \
    -trimpath \
    -ldflags '-s -w' \
    -o "$XCFRAMEWORK" \
    ./mobile
)

echo "==> Compiling OhMyHikyaku (arm64-apple-ios15.0)..."
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
rm -rf "$STAGE_DIR" "$OUT_IPA"
mkdir -p "$APP_DIR"

xcrun --sdk iphoneos swiftc \
  -O \
  -target arm64-apple-ios15.0 \
  -sdk "$SDK" \
  -F "$XCFRAMEWORK/ios-arm64" \
  -framework HikyakuMobile \
  -framework SwiftUI \
  -framework Foundation \
  -framework UIKit \
  -framework AVFoundation \
  -framework Security \
  -lresolv \
  -o "$APP_DIR/OhMyHikyaku" \
  "$IOS_DIR/Sources/OhMyHikyakuApp.swift" \
  "$IOS_DIR/Sources/ContentView.swift" \
  "$IOS_DIR/Sources/KeepAliveAudio.swift"

cp "$IOS_DIR/Info.plist" "$APP_DIR/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID" "$APP_DIR/Info.plist"
echo -n "APPL????" > "$APP_DIR/PkgInfo"

if [ -d "$IOS_DIR/Assets.xcassets" ]; then
  echo "==> Compiling Assets.xcassets (AppIcon)..."
  xcrun actool "$IOS_DIR/Assets.xcassets" \
    --compile "$APP_DIR" \
    --platform iphoneos \
    --minimum-deployment-target 15.0 \
    --app-icon AppIcon \
    --output-partial-info-plist "$BUILD_DIR/assetcatalog_info.plist" \
    --target-device iphone \
    --target-device ipad >/dev/null
fi

plutil -lint "$APP_DIR/Info.plist" >/dev/null

echo "==> Packing $OUT_IPA..."
(cd "$STAGE_DIR" && zip -qry "$OUT_IPA" Payload)
rm -rf "$STAGE_DIR" "$BUILD_DIR/assetcatalog_info.plist"

ls -lh "$OUT_IPA"
shasum -a 256 "$OUT_IPA"
