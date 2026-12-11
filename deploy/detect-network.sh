#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Find the subnet(s) of the Docker network Traefik uses and write them to deploy/.env (TRAEFIK_NETWORK,
# REMOTEIP_INT_PROXY). The engine trusts X-Real-Ip only from these addresses: if Traefik's network is not in
# REMOTEIP_INT_PROXY, every visitor is logged as Traefik's own address (and IP / country rules see that address).
#
# Usage: deploy/detect-network.sh [NETWORK]
#   NETWORK defaults to $TRAEFIK_NETWORK, then TRAEFIK_NETWORK from the .env file, then dokploy-network (if it
#   exists), then traefik. ENV_FILE=path writes another file than deploy/.env. Other lines of the file are kept.
# Requirements: docker (read-only: `docker network inspect`, `docker ps`).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
env_file=${ENV_FILE:-$here/.env}

env_value() { # KEY - value of KEY in the env file, without quotes (empty if missing)
  [ -f "$env_file" ] || return 0
  sed -n "s/^$1=//p" "$env_file" | tail -n 1 | tr -d "\"'"
}

network=${1:-${TRAEFIK_NETWORK:-$(env_value TRAEFIK_NETWORK)}}
if [ -z "$network" ]; then
  if docker network inspect dokploy-network >/dev/null 2>&1; then network=dokploy-network; else network=traefik; fi
fi
if ! [[ $network =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
  echo "invalid network name: $network" >&2
  exit 2
fi

if ! raw=$(docker network inspect "$network" --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}'); then
  echo "network $network not found - pass the network Traefik is attached to, e.g. $0 dokploy-network" >&2
  exit 1
fi

subnets=""
for subnet in $raw; do
  if [[ $subnet =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]]; then
    subnets="${subnets:+$subnets }$subnet"
  else
    echo "ignoring unexpected subnet value: $subnet" >&2
  fi
done
if [ -z "$subnets" ]; then
  echo "network $network has no IPAM subnet - set REMOTEIP_INT_PROXY in $env_file by hand" >&2
  exit 1
fi

tmp="$env_file.tmp.$$"
trap 'rm -f "$tmp"' EXIT
{ [ -f "$env_file" ] && cat "$env_file"; true; } | awk -v net="$network" -v proxy="$subnets" '
  /^TRAEFIK_NETWORK=/    { if (!n) print "TRAEFIK_NETWORK=" net; n = 1; next }
  /^REMOTEIP_INT_PROXY=/ { if (!p) print "REMOTEIP_INT_PROXY=\"" proxy "\""; p = 1; next }
  { print }
  END {
    if (!n) print "TRAEFIK_NETWORK=" net
    if (!p) print "REMOTEIP_INT_PROXY=\"" proxy "\""
  }' > "$tmp"
mv "$tmp" "$env_file"
trap - EXIT

echo "network $network: $subnets"
echo "wrote TRAEFIK_NETWORK and REMOTEIP_INT_PROXY to $env_file"
# an engine started from this directory already exists: it must be re-created to pick up the new range. Compared
# with symlinks resolved (compose records the path it was run from, e.g. /tmp/... vs /private/tmp/... on macOS).
engine_exists() {
  local real dir
  real=$(cd "$here" && pwd -P)
  docker ps -a --filter label=com.docker.compose.service=openwaf-engine \
    --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | while IFS= read -r dir; do
    if [ -n "$dir" ] && [ "$(cd "$dir" 2>/dev/null && pwd -P)" = "$real" ]; then
      echo yes
      break
    fi
  done
}
if [ -n "$(engine_exists)" ]; then
  echo "next: docker compose up -d (re-create the engine so it picks up the new range)"
fi
