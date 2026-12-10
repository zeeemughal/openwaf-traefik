#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build the tree of the Traefik plugin catalog repo (github.com/zeeemughal/traefik-openwaf) from plugin/.
#
# Usage: tools/sync-plugin-repo.sh OUT_DIR [CATALOG_CLONE]
#   OUT_DIR        written from scratch (must not exist or be empty)
#   CATALOG_CLONE  optional clone of traefik-openwaf: its README.md, LICENSE, .gitignore, .github/ and the `go`
#                  version in go.mod are kept (they are maintained there); without it, LICENSE comes from this repo
#
# The catalog needs the module at the repo root and a package named like the repo: module
# github.com/zeeemughal/openwaf-traefik/plugin becomes github.com/zeeemughal/traefik-openwaf, package plugin becomes
# package traefik_openwaf. Nothing is pushed: compare OUT_DIR with the clone (`diff -r -x .git`), or copy it into a
# checkout of traefik-openwaf and commit there.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
src=$here/plugin
out=${1:?usage: $0 OUT_DIR [CATALOG_CLONE]}
catalog=${2:-}
OLD_MODULE=github.com/zeeemughal/openwaf-traefik/plugin
NEW_MODULE=github.com/zeeemughal/traefik-openwaf
NEW_PACKAGE=traefik_openwaf

if [ -e "$out" ] && [ -n "$(ls -A "$out")" ]; then
  echo "$out is not empty" >&2
  exit 2
fi
mkdir -p "$out"

# files maintained in the catalog repo itself
if [ -n "$catalog" ]; then
  for keep in README.md LICENSE .gitignore .github; do
    if [ -e "$catalog/$keep" ]; then cp -R "$catalog/$keep" "$out/"; fi
  done
else
  cp "$here/LICENSE" "$out/LICENSE"
fi

# Go sources: module path and package name
for file in "$src"/*.go; do
  sed -e "s#$OLD_MODULE#$NEW_MODULE#g" \
    -e "s#^// Package plugin #// Package $NEW_PACKAGE #" \
    -e "s#^package plugin\$#package $NEW_PACKAGE //nolint:revive,stylecheck // Traefik requires the package name to match the repo name#" \
    "$file" > "$out/$(basename "$file")"
done

# test fixtures (shared with the backend's tests)
if [ -d "$src/testdata" ]; then cp -R "$src/testdata" "$out/"; fi

# manifest: import path
sed -e "s#^import: $OLD_MODULE\$#import: $NEW_MODULE#" "$src/.traefik.yml" > "$out/.traefik.yml"

# go.mod: new module path; the catalog's go version wins (its CI pins it)
go_line=$(grep -E '^go [0-9.]+$' "$src/go.mod")
if [ -n "$catalog" ] && [ -f "$catalog/go.mod" ]; then
  go_line=$(grep -E '^go [0-9.]+$' "$catalog/go.mod" || echo "$go_line")
fi
printf 'module %s\n\n%s\n' "$NEW_MODULE" "$go_line" > "$out/go.mod"

# nothing of the old names may survive
if grep -rn -e "$OLD_MODULE" -e '^package plugin' "$out" --include='*.go' --include='*.yml' --include=go.mod; then
  echo "old module path or package name left in $out" >&2
  exit 1
fi
echo "plugin catalog tree written to $out"
