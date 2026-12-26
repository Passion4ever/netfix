#!/bin/bash
set -euo pipefail

APP_BUNDLE="${1:-build/bin/NetFix.app}"
OUT_DMG="${2:-build/bin/NetFix-macOS.dmg}"
VOL_NAME="${3:-NetFix}"

if [[ ! -d "$APP_BUNDLE" ]]; then
  echo "App bundle not found: $APP_BUNDLE" >&2
  exit 1
fi

STAGING=$(mktemp -d)
trap 'rm -rf "$STAGING"' EXIT

cp -R "$APP_BUNDLE" "$STAGING/"
ln -s /Applications "$STAGING/Applications"

rm -f "$OUT_DMG"
hdiutil create \
  -volname "$VOL_NAME" \
  -srcfolder "$STAGING" \
  -ov \
  -format UDZO \
  "$OUT_DMG" >/dev/null

echo "Created DMG: $OUT_DMG ($(du -h "$OUT_DMG" | awk '{print $1}'))"
