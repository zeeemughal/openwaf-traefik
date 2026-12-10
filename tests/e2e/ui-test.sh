#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Web UI end-to-end tests: the e2e stack (Traefik + plugin + engine + backend) plus the UI container, driven by
# Playwright (chromium) from ui/e2e. Usage: tests/e2e/ui-test.sh   (KEEP=1 leaves the stack running)
# Requirements: docker compose, curl, Node.js (ui/.nvmrc) with `npm ci` and `npx playwright install chromium` done in ui/.
set -u
cd "$(dirname "$0")" || exit 1
export COMPOSE_FILE=docker-compose.yml:docker-compose.ui.yml
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
UI=http://127.0.0.1:8090

trap stack_down EXIT
stack_up
for _ in $(seq 1 30); do # the UI answers and reaches the backend API through its proxy (401 without a token)
  [ "$(http_code "$UI/api/status")" = 401 ] && break
  sleep 1
done

echo "== UI container and API isolation"
check "UI serves the app" test "$(http_code "$UI/")" = 200
check "API reachable through the UI proxy (token required)" test "$(http_code "$UI/api/status")" = 401
check "API answers with the token" test "$(http_code -H "Authorization: Bearer $TOKEN" "$UI/api/status")" = 200
# the backend's API listens on the UI network only: not reachable from the Traefik network
check "API not reachable from the Traefik network" \
  sh -c '! docker compose exec -T traefik wget -q -T 3 -O /dev/null http://backend:8080/healthz'
check "UI container is read-only" sh -c '! docker compose exec -T ui touch /usr/share/nginx/html/x'
check "UI runs as uid 101" test "$(dc exec -T ui id -u | tr -d '\r')" = 101

echo "== Playwright (chromium)"
(cd ../../ui && OPENWAF_UI_URL=$UI OPENWAF_E2E_TOKEN=$TOKEN OPENWAF_WAF_URL=$U npx playwright test)
result "playwright e2e" $?

echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
