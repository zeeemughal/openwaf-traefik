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
#              its line with id:4108006 is replaced atomically (the file keeps its owner and mode). Without it, only
#              the key file is created.
# Run as root (sudo) on a server: the key directory and file then belong to KEY_OWNER (default 999:999, the
# backend's uid/gid - it reads, writes and rotates the key) with modes 755 / 600; Traefik, running as root, reads the
# file. As another user nothing is chowned (fine for a backend-less engine or a test setup).
# The key is never printed. Requirements: sh, head, base64, tr, sed, sha1sum (or shasum), awk.
set -eu

dir=${1:?usage: engine-key.sh KEY_DIR [RULES_DIR]}
rules=${2:-}
key_file="$dir/engine-key"
owner=${KEY_OWNER:-999:999}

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
# the same as the plugin and the backend: surrounding whitespace is ignored, nothing else
key=$(tr -d '\r' < "$key_file" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | sed -e '/^$/d')
if [ "$(printf '%s\n' "$key" | wc -l | tr -d ' ')" != 1 ] || ! printf '%s' "$key" | grep -Eqx '[A-Za-z0-9_-]{32,128}'; then
  echo "$key_file does not hold a valid key (32-128 characters A-Z a-z 0-9 _ -): fix or remove it" >&2
  exit 1
fi
if [ "$(id -u)" = 0 ]; then
  chown "$owner" "$dir" "$key_file"
  chmod 755 "$dir"
  chmod 600 "$key_file"
  echo "key directory and file owned by $owner (the backend), modes 755 / 600"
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
tmp=$(mktemp "$rules/.openwaf-before.conf.XXXXXX")
cp -p "$conf" "$tmp" # owner (as root) and mode of the original
awk -v line="$line" 'index($0, "\"id:4108006,") { print line; next } { print }' "$conf" > "$tmp"
mv "$tmp" "$conf" # atomic: the engine's watcher never sees a half-written file
echo "engine key digest written to $conf"
