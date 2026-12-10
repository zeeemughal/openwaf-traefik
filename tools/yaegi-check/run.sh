#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run the plugin in Yaegi (Traefik's interpreter): tools/yaegi-check/run.sh [PLUGIN_DIR]. Needs Go (or run it in the
# golang image, see the Makefile). The yaegi version is the one Traefik ships (tools/yaegi-check/go.mod).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
plugin=${1:-$here/../../plugin}
gopath=$(mktemp -d)
trap 'rm -rf "$gopath"' EXIT
mkdir -p "$gopath/src/github.com/zeeemughal/openwaf-traefik"
cp -R "$plugin" "$gopath/src/github.com/zeeemughal/openwaf-traefik/plugin"
cd "$here"
go run . "$gopath"
