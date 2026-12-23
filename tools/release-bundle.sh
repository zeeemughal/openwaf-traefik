#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The release asset: the files an install with the released images needs from the repository, plus its SHA-256.
#
# Usage: tools/release-bundle.sh [--untagged] REF [OUT_DIR]
#   REF         the release tag v<version> (e.g. v0.1.4); <version> is read from backend/pyproject.toml at REF, and
#               REF must be the commit of tag v<version>
#   --untagged  build any commit (CI, testing): the name gets the short commit, openwaf-traefik-<version>-<sha>, so
#               it can never be mistaken for a release asset
#   OUT_DIR     where the files go, relative to your current directory (default: dist/ in the repository)
# Writes OUT_DIR/<name>.tar.gz (one folder <name>/: deploy/, engine/, plugin/, README.md, CHANGELOG.md, LICENSE,
# NOTICE) and OUT_DIR/<name>.tar.gz.sha256 (`sha256sum -c` format). Not in it: backend/ and ui/ - building the images
# from source (docker-compose.build.yml) needs a clone of the repository.
#
# Reproducible: `git archive` of committed files only (never your working tree, deploy/.env or deploy/data),
# compressed by git's own gzip (zlib, level 9, no name or time in the header) - the same REF gives the same bytes on
# macOS and Linux (checked: git 2.43 Ubuntu, 2.45 Alpine, 2.53 macOS). The external `gzip` is not used: GNU gzip and
# Apple's gzip compress differently. Needs git 2.38 or newer.
set -euo pipefail
untagged=0
args=()
for arg in "$@"; do  # --untagged in any position
  if [ "$arg" = "--untagged" ]; then untagged=1; else args+=("$arg"); fi
done
set -- "${args[@]+"${args[@]}"}"
ref=${1:?usage: $0 [--untagged] REF [OUT_DIR]   (REF: the release tag, e.g. v0.1.4)}
here=$(cd "$(dirname "$0")/.." && pwd)
out=${2:-$here/dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)   # relative to the caller's directory, before the cd below
cd "$here"

git_version=$(git version | sed -n 's/^git version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
read -r major minor <<<"$git_version"
if [ "${major:-0}" -lt 2 ] || { [ "$major" -eq 2 ] && [ "${minor:-0}" -lt 38 ]; }; then
  echo "git 2.38 or newer needed (its own gzip): $(git version)" >&2; exit 1
fi
commit=$(git rev-parse --verify --quiet "$ref^{commit}") || { echo "unknown REF: $ref" >&2; exit 1; }
version=$(git show "$commit:backend/pyproject.toml" | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad version in backend/pyproject.toml at $ref: '$version'" >&2; exit 1; }
ui=$(git show "$commit:ui/package.json" | sed -n 's/^  "version": "\(.*\)",$/\1/p' | head -1)
[ "$ui" = "$version" ] || { echo "ui/package.json has $ui, backend $version" >&2; exit 1; }
compose=$(git show "$commit:deploy/docker-compose.yml")
for image in openwaf-backend openwaf-ui; do
  grep -qF "ghcr.io/zeeemughal/$image:$version " <<<"$compose" ||
    { echo "deploy/docker-compose.yml does not use $image:$version" >&2; exit 1; }
done
grep -qF "## [$version] - " <<<"$(git show "$commit:CHANGELOG.md")" ||
  { echo "CHANGELOG.md has no dated section ## [$version]" >&2; exit 1; }

if [ "$untagged" = 1 ]; then
  name=openwaf-traefik-$version-$(git rev-parse --short=12 "$commit")
else
  tagged=$(git rev-parse --verify --quiet "refs/tags/v$version^{commit}") ||
    { echo "no tag v$version: a release asset is built from its tag (or use --untagged)" >&2; exit 1; }
  [ "$tagged" = "$commit" ] ||
    { echo "$ref is not tag v$version ($(git rev-parse --short "$tagged")): build from the tag (or use --untagged)" >&2; exit 1; }
  name=openwaf-traefik-$version
fi
git -c tar.tar.gz.command="git archive gzip" archive --format=tar.gz -9 --prefix="$name/" \
  -o "$out/$name.tar.gz" "$commit" deploy engine plugin README.md CHANGELOG.md LICENSE NOTICE
(cd "$out" && if command -v sha256sum >/dev/null; then sha256sum "$name.tar.gz"; else shasum -a 256 "$name.tar.gz"; fi) \
  >"$out/$name.tar.gz.sha256"
echo "$out/$name.tar.gz ($(git rev-parse --short "$commit"))"
cat "$out/$name.tar.gz.sha256"
