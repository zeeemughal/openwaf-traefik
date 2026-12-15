#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The release asset: the files an install needs from the repository, for one tag, plus its SHA-256.
#
# Usage: tools/release-bundle.sh [REF] [OUT_DIR]
#   REF      the release tag or commit (default HEAD); the version comes from backend/pyproject.toml at REF
#   OUT_DIR  where the files go (default dist/)
# Writes OUT_DIR/openwaf-traefik-<version>.tar.gz (one folder openwaf-traefik-<version>/: deploy/, engine/, plugin/,
# README.md, CHANGELOG.md, LICENSE, NOTICE) and OUT_DIR/openwaf-traefik-<version>.tar.gz.sha256 (`sha256sum -c`
# format). Built with `git archive` from committed files only (never your working tree, deploy/.env or deploy/data),
# so the same REF always gives the same bytes. Checks that deploy/docker-compose.yml names this version's images.
set -euo pipefail
cd "$(dirname "$0")/.."
ref=${1:-HEAD}
out=${2:-dist}
commit=$(git rev-parse --verify "$ref^{commit}")
version=$(git show "$commit:backend/pyproject.toml" | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1)
[ -n "$version" ] || { echo "no version in backend/pyproject.toml at $ref" >&2; exit 1; }
ui=$(git show "$commit:ui/package.json" | sed -n 's/^  "version": "\(.*\)",$/\1/p' | head -1)
[ "$ui" = "$version" ] || { echo "ui/package.json has $ui, backend $version" >&2; exit 1; }
compose=$(git show "$commit:deploy/docker-compose.yml")
for image in openwaf-backend openwaf-ui; do
  grep -q "ghcr.io/zeeemughal/$image:$version " <<<"$compose" ||
    { echo "deploy/docker-compose.yml does not use $image:$version" >&2; exit 1; }
done
name=openwaf-traefik-$version
mkdir -p "$out"
git archive --format=tar --prefix="$name/" "$commit" deploy engine plugin README.md CHANGELOG.md LICENSE NOTICE |
  gzip -n -9 >"$out/$name.tar.gz"
(cd "$out" && if command -v sha256sum >/dev/null; then sha256sum "$name.tar.gz"; else shasum -a 256 "$name.tar.gz"; fi) \
  >"$out/$name.tar.gz.sha256"
echo "$out/$name.tar.gz ($(git rev-parse --short "$commit"))"
cat "$out/$name.tar.gz.sha256"
