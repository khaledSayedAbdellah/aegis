#!/bin/sh
# Adds NSPinnedDomains to the built Info.plist, from the same assets/pins.json
# the app reads: iOS reads these pins from the plist only.
set -eu
plist="$TARGET_BUILD_DIR/$INFOPLIST_PATH"
pins="$SRCROOT/../assets/pins.json"
/usr/bin/plutil -remove NSAppTransportSecurity "$plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c 'Add :NSAppTransportSecurity:NSPinnedDomains dict' "$plist"
for host in example.org www.example.org; do
  key=$(/usr/bin/plutil -extract "$(echo "$host" | sed 's/\./\\./g').publicKey" raw -o - "$pins")
  domain=":NSAppTransportSecurity:NSPinnedDomains:$host"
  /usr/libexec/PlistBuddy \
    -c "Add $domain:NSPinnedLeafIdentities array" \
    -c "Add $domain:NSPinnedLeafIdentities:0:SPKI-SHA256-BASE64 string $key" "$plist"
done
