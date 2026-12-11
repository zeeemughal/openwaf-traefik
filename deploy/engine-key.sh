#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Engine key without the backend (or before its first `openwaf apply`): create the key file Traefik reads (plugin
# option engineKeyFile) and write the key's SHA-1 into the engine's openwaf-before.conf (the rule with id:4108006).
# The engine refuses every request without the key. With the backend, `openwaf apply` / `openwaf key` do this.
#
# Usage: deploy/engine-key.sh KEY_DIR [RULES_DIR]
#   KEY_DIR    directory of the key file, e.g. <Traefik's dynamic configuration dir>/openwaf (created if missing).
#              An existing valid key in KEY_DIR/engine-key is kept. The name has no .yml/.yaml/.toml extension, so
#              Traefik's file provider skips it.
#   RULES_DIR  the engine's rules dir (e.g. deploy/data/rules) holding openwaf-before.conf copied from engine/rules:
#              its line with id:4108006 is replaced (the file keeps its owner and mode). Without it, only the key
#              file is created.
# The key is never printed. Requirements: sh, head, base64, tr, sha1sum (or shasum), awk.
set -eu

dir=${1:?usage: engine-key.sh KEY_DIR [RULES_DIR]}
rules=${2:-}
key_file="$dir/engine-key"

umask 077
mkdir -p "$dir"
chmod 755 "$dir" # Traefik must be able to list it (its file provider reads subdirectories too)
if [ ! -s "$key_file" ]; then
  tmp=$(mktemp "$dir/.engine-key-XXXXXX")
  { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; echo; } > "$tmp"
  mv "$tmp" "$key_file"
  echo "engine key created in $key_file"
else
  echo "engine key kept: $key_file"
fi
key=$(tr -d ' \r\n' < "$key_file")
if ! printf '%s' "$key" | grep -Eq '^[A-Za-z0-9_-]{32,128}$'; then
  echo "$key_file does not hold a valid key (32-128 characters A-Z a-z 0-9 _ -): fix or remove it" >&2
  exit 1
fi

[ -n "$rules" ] || exit 0
conf="$rules/openwaf-before.conf"
if ! grep -q '"id:4108006,' "$conf" 2>/dev/null; then
  echo "$conf has no rule with id:4108006 - copy engine/rules/openwaf-before.conf there first" >&2
  exit 1
fi
if command -v sha1sum >/dev/null 2>&1; then
  digest=$(printf '%s' "$key" | sha1sum | cut -c1-40)
else
  digest=$(printf '%s' "$key" | shasum -a 1 | cut -c1-40)
fi
line="SecRule REQUEST_HEADERS:X-OpenWAF-Key \"@rx ^(?:$digest)\$\" \"id:4108006,phase:1,t:none,t:sha1,t:hexEncode,pass,nolog,setvar:tx.openwaf_auth=1\""
tmp=$(mktemp "${TMPDIR:-/tmp}/openwaf-before.XXXXXX")
awk -v line="$line" 'index($0, "\"id:4108006,") { print line; next } { print }' "$conf" > "$tmp"
cat "$tmp" > "$conf" # same file: owner and mode stay (the engine's watcher reloads it)
rm -f "$tmp"
echo "engine key digest written to $conf"
