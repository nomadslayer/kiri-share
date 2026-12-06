#!/bin/sh
# Points Kiri on this computer at @SERVER@ and signs it in.
set -eu
SERVER="@SERVER@"
main() {
  if ! command -v kiri >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
      brew install libracoder/kiri/kiri
    else
      echo "Kiri isn't installed. Get it from https://runkiri.com/releases/ and run this again." >&2
      exit 1
    fi
  fi
  file="$HOME/.kiri/share.json"
  mkdir -p "$HOME/.kiri"
  if ! { [ -s "$file" ] && grep -q "\"server\"[[:space:]]*:[[:space:]]*\"$SERVER\"" "$file"; }; then
    # Settings for another server: kept, and replaced.
    if [ -s "$file" ]; then cp -p "$file" "$file.bak"; fi
    (umask 077; printf '{\n  "server": "%s"\n}\n' "$SERVER" > "$file")
  fi
  kiri share login
  echo
  echo "Connected. With your app running on port 3000:  kiri 3000 myapp"
}
main
