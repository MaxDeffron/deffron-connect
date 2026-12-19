#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
APP_VERSION="1.2.0"
APP_NAME="Deffron Connect"
BUNDLE_ID="com.myvpn.client.deffron"
ASSETS="$SCRIPT_DIR/build/macos/DeffronConnect"
ICON_FILE="DeffronConnect.icns"
EXEC_NAME=myvpn

ARCH_INPUT="${ARCH:-$(uname -m)}"
case "$ARCH_INPUT" in
  arm64|aarch64)
    GOARCH_VAL="arm64"
    ;;
  x86_64|amd64)
    GOARCH_VAL="amd64"
    ;;
  *)
    printf 'Unsupported architecture: %s\n' "$ARCH_INPUT" >&2
    exit 1
    ;;
esac

DIST_DIR="${OUTPUT_DIR:-$SCRIPT_DIR/dist}"
mkdir -p "$DIST_DIR"
if [ -e "$DIST_DIR/$APP_NAME.app" ]; then
  DIST_DIR=$(mktemp -d "$DIST_DIR/rebuild-XXXXXXXX")
fi
APP_DIR="$DIST_DIR/$APP_NAME.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RES_DIR="$CONTENTS_DIR/Resources"
RES_BIN_DIR="$RES_DIR/bin"

printf '==> [1/5] Preparing frontend (%s v%s)...\n' "$APP_NAME" "$APP_VERSION"
(
  cd "$SCRIPT_DIR/frontend"
  if [ "${PREBUILT_UI:-0}" = 1 ]; then
    test -s dist/index.html
  else
    if [ ! -d "node_modules" ]; then npm ci; fi
    npm run build
  fi
)

printf '==> [2/5] Running Go unit tests...\n'
(
  cd "$SCRIPT_DIR"
  go test ./internal/configgen ./internal/parser ./internal/rulescatalog ./internal/diag
)

printf '==> [3/5] Preparing macOS app bundle layout...\n'
mkdir -p "$MACOS_DIR" "$RES_DIR" "$RES_BIN_DIR"

printf '==> [4/5] Building myvpn-daemon and GUI binary (%s)...\n' "$GOARCH_VAL"
(
  cd "$SCRIPT_DIR"
  CGO_ENABLED=0 GOOS=darwin GOARCH="$GOARCH_VAL" \
    go build -trimpath -ldflags="-s -w" -o "$RES_BIN_DIR/myvpn-daemon" ./cmd/myvpn-daemon

  CGO_ENABLED=1 GOOS=darwin GOARCH="$GOARCH_VAL" \
    go build -tags "desktop,production" -trimpath -ldflags="-s -w -X main.appVersion=$APP_VERSION" -o "$MACOS_DIR/$EXEC_NAME" .
)

printf '==> [5/5] Copying macOS assets, sing-box and writing Info.plist...\n'
if [ ! -f "$ASSETS/$ICON_FILE" ]; then
  printf 'Missing icon asset: %s\n' "$ASSETS/$ICON_FILE" >&2
  exit 1
fi

cp "$ASSETS/$ICON_FILE" "$RES_DIR/$ICON_FILE"
for tpl in MenuBarTemplate.png MenuBarTemplate@2x.png MenuBarTemplate@3x.png; do
  if [ -f "$ASSETS/$tpl" ]; then
    cp "$ASSETS/$tpl" "$RES_DIR/$tpl"
  fi
done

if [ -f "$SCRIPT_DIR/bin/sing-box" ]; then
  cp "$SCRIPT_DIR/bin/sing-box" "$RES_BIN_DIR/sing-box"
  chmod +x "$RES_BIN_DIR/sing-box"
  if [ -f "$SCRIPT_DIR/bin/LICENSE" ]; then cp "$SCRIPT_DIR/bin/LICENSE" "$RES_DIR/sing-box-LICENSE.txt"; fi
else
  printf 'WARNING: %s/bin/sing-box not found! Place darwin-%s sing-box into %s/bin/sing-box and re-run ./build-mac.sh (or re-run codesign --force --deep --sign - "%s" after copying).\n' \
    "$SCRIPT_DIR" "$GOARCH_VAL" "$SCRIPT_DIR" "$APP_DIR" >&2
fi

chmod +x "$MACOS_DIR/$EXEC_NAME" "$RES_BIN_DIR/myvpn-daemon"

cat > "$CONTENTS_DIR/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>ru</string>
  <key>CFBundleDisplayName</key>
  <string>$APP_NAME</string>
  <key>CFBundleExecutable</key>
  <string>$EXEC_NAME</string>
  <key>CFBundleLocalizations</key>
  <array><string>ru</string><string>en</string></array>
  <key>CFBundleIconFile</key>
  <string>$ICON_FILE</string>
  <key>CFBundleIdentifier</key>
  <string>$BUNDLE_ID</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>$APP_NAME</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$APP_VERSION</string>
  <key>CFBundleVersion</key>
  <string>$APP_VERSION</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

if command -v codesign >/dev/null 2>&1; then
  printf '==> Ad-hoc signing %s...\n' "$APP_DIR"
  codesign --force --deep --sign - "$APP_DIR"
  codesign --verify --deep --strict "$APP_DIR"
fi

printf 'Done: %s\n' "$APP_DIR"
