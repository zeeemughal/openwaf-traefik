#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# OpenWAF for Traefik – end-to-end tests: Traefik + OpenWAF plugin + official OWASP ModSecurity-CRS image + backend.
# Usage: tests/e2e/test.sh                 all sections (KEEP=1 leaves the stack running afterwards)
#        SECTIONS="10 30" tests/e2e/test.sh  only these sections (10-plugin, 15-trusted-proxies, 20-reload,
#                                            30-backend, 40-labels-rate, 45-rate-concurrency, 50-engine-auth, 60-pcre-limits,
#                                            70-body-limits, 80-apps, 90-apps-scoping)
# Requirements: docker compose, curl, jq.
set -u
cd "$(dirname "$0")" || exit 1
# shellcheck source-path=SCRIPTDIR
. ./lib.sh

trap stack_down EXIT

stack_up
for section in [0-9][0-9]-*.sh; do
  if [ -z "${SECTIONS:-}" ] || [[ " $SECTIONS " == *" ${section%%-*} "* ]]; then
    # shellcheck source=/dev/null
    . "./$section"
  fi
done
echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
