#!/bin/bash
set -euo pipefail

ICON_PNG="${1:-build/appicon.png}"
APP_BUNDLE="${2:-build/bin/NetFix.app}"

if [[ ! -f "$ICON_PNG" ]] || [[ ! -d "$APP_BUNDLE" ]]; then
  echo "Usage: $0 <icon.png> <NetFix.app>" >&2
  exit 1
fi

TMPDIR_ICON=$(mktemp -d)
trap 'rm -rf "$TMPDIR_ICON"' EXIT
ICONSET="$TMPDIR_ICON/iconfile.iconset"
mkdir -p "$ICONSET"

sips -z 16 16     "$ICON_PNG" --out "$ICONSET/icon_16x16.png" >/dev/null
sips -z 32 32     "$ICON_PNG" --out "$ICONSET/icon_16x16@2x.png" >/dev/null
sips -z 32 32     "$ICON_PNG" --out "$ICONSET/icon_32x32.png" >/dev/null
sips -z 64 64     "$ICON_PNG" --out "$ICONSET/icon_32x32@2x.png" >/dev/null
sips -z 128 128   "$ICON_PNG" --out "$ICONSET/icon_128x128.png" >/dev/null
sips -z 256 256   "$ICON_PNG" --out "$ICONSET/icon_128x128@2x.png" >/dev/null
sips -z 256 256   "$ICON_PNG" --out "$ICONSET/icon_256x256.png" >/dev/null
sips -z 512 512   "$ICON_PNG" --out "$ICONSET/icon_256x256@2x.png" >/dev/null
sips -z 512 512   "$ICON_PNG" --out "$ICONSET/icon_512x512.png" >/dev/null
sips -z 1024 1024 "$ICON_PNG" --out "$ICONSET/icon_512x512@2x.png" >/dev/null

iconutil -c icns "$ICONSET" -o "$APP_BUNDLE/Contents/Resources/iconfile.icns"
codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null
touch "$APP_BUNDLE"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_BUNDLE" >/dev/null 2>&1 || true
echo "Applied standard Apple 10-size iconfile.icns to $APP_BUNDLE"
