#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# OpenWAF for Traefik – end-to-end tests: Traefik + OpenWAF plugin + official OWASP ModSecurity-CRS image + backend.
# Usage: tests/e2e/test.sh                 all sections (KEEP=1 leaves the stack running afterwards)
#        SECTIONS="10 30" tests/e2e/test.sh  only these sections (10-plugin, 20-reload, 30-backend,
#                                            40-labels-rate)
# Requirements: docker compose, curl, jq.
set -u
cd "$(dirname "$0")" || exit 1
# shellcheck source-path=SCRIPTDIR
. ./lib.sh

setup() {
  rm -rf run && mkdir -p run/rules run/logs run/status run/dynamic
  cp ../../engine/rules/*.conf run/rules/ && cp dynamic/*.yml run/dynamic/
  chmod -R a+rwX run
  local out
  out=$(dc up -d --build --quiet-pull 2>&1) || { echo "compose up failed:"; echo "$out" | tail -40; dc logs --tail 50; exit 1; }
  local _
  for _ in $(seq 1 60); do # ready = the WAF answers through Traefik (attack blocked)
    [ "$(http_code -H "Host: app.localhost" "$U/?id=1%27%20OR%201=1--")" = 403 ] && return 0
    sleep 2
  done
  echo "stack did not become ready"
  dc logs --tail 50
  exit 1
}
teardown() { [ "${KEEP:-0}" = 1 ] || dc down -v >/dev/null 2>&1; }
trap teardown EXIT

setup
for section in [0-9][0-9]-*.sh; do
  if [ -z "${SECTIONS:-}" ] || [[ " $SECTIONS " == *" ${section%%-*} "* ]]; then
    # shellcheck source=/dev/null
    . "./$section"
  fi
done
echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
