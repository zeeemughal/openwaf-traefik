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
UI=http://127.0.0.1:${OPENWAF_E2E_UI_PORT:-8090}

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
# The backend's API listens on the UI network only. Each negative check has a positive control, so a missing tool,
# a DNS failure or a typo cannot pass as "isolated".
ui_ip=$(docker inspect -f '{{range $n, $c := .NetworkSettings.Networks}}{{if eq $n "openwaf-e2e_ui"}}{{$c.IPAddress}}{{end}}{{end}}' \
  "$(dc ps -q backend)")
from_ui() { dc exec -T ui curl -s -m 3 -o /dev/null -w '%{http_code}' "$1"; }
check "control: the UI container reaches the API by name (200)" test "$(from_ui http://openwaf-api:8080/healthz)" = 200
check "control: the UI container reaches the API at $ui_ip (200)" test "$(from_ui "http://$ui_ip:8080/healthz")" = 200
check "control: wget in Traefik works (the engine answers)" sh -c "docker compose exec -T traefik wget -q -S -T 3 -O /dev/null http://waf:8080/ 2>&1 | grep -q 'HTTP/1'"
check "API not reachable from the Traefik network: backend:8080 refused" \
  sh -c "docker compose exec -T traefik wget -q -T 3 -O /dev/null http://backend:8080/healthz 2>&1 | grep -q 'refused'"
check "API not reachable from the Traefik network: its UI-network address $ui_ip" \
  sh -c "! docker compose exec -T traefik wget -q -T 3 -O /dev/null http://$ui_ip:8080/healthz"
mcp_init() { # TOKEN URL [HOST] - HTTP status of an MCP initialize request
  curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer $1" ${3:+-H "Host: $3"} \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}' "$2"
}
check "control: MCP over HTTP through the UI's /mcp (the tunnel's URL) answers" test "$(mcp_init "$TOKEN" "$UI/mcp")" = 200
check "MCP over HTTP needs the token" test "$(mcp_init wrong-token-0123456789 "$UI/mcp")" = 401
check "MCP not reachable from the Traefik network: backend:8081 refused" \
  sh -c "docker compose exec -T traefik wget -q -T 3 -O /dev/null http://backend:8081/mcp 2>&1 | grep -q 'refused'"
check "MCP not reachable from the Traefik network: its UI-network address $ui_ip" \
  sh -c "! docker compose exec -T traefik wget -q -T 3 -O /dev/null http://$ui_ip:8081/mcp"
check "UI container has a read-only root file system" \
  test "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$(dc ps -q ui)")" = true
check "control: the UI user can write its tmpfs" dc exec -T ui touch /tmp/openwaf-e2e
owned_dir_read_only() { # /var/cache/nginx belongs to uid 101: only the read-only root file system stops the write
  [ "$(dc exec -T ui stat -c %u /var/cache/nginx | tr -d '\r')" = 101 ] && ! dc exec -T ui touch /var/cache/nginx/x
}
check "UI cannot write a directory it owns (/var/cache/nginx, uid 101): read-only" owned_dir_read_only
check "UI runs as uid 101" test "$(dc exec -T ui id -u | tr -d '\r')" = 101

echo "== Playwright (chromium)"
(cd ../../ui && OPENWAF_UI_URL=$UI OPENWAF_E2E_TOKEN=$TOKEN OPENWAF_WAF_URL=$U npx playwright test)
result "playwright e2e" $?

echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
