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
# public mode (deploy/docker-compose.ui-public.yml, via extends): the UI on ui.localhost through Traefik's websecure
# entrypoint (the WAF in front of it, block mode), the e2e default network as "the Traefik network"
export OPENWAF_UI_DOMAIN=ui.localhost TRAEFIK_NETWORK=openwaf-e2e_default
PUBLIC=https://ui.localhost:8443
public_code() { curl -sk -o /dev/null -w '%{http_code}' --resolve ui.localhost:8443:127.0.0.1 "$@"; }

trap stack_down EXIT
stack_up
for _ in $(seq 1 30); do # the UI answers and reaches the backend API through its proxy (401 without a token)
  [ "$(http_code "$UI/api/status")" = 401 ] && [ "$(public_code "$PUBLIC/api/status")" = 401 ] && break
  sleep 1
done

echo "== UI container and API isolation"
check "UI serves the app" test "$(http_code "$UI/")" = 200
check "API reachable through the UI proxy (token required)" test "$(http_code "$UI/api/status")" = 401
check "API answers with the token" test "$(http_code -H "Authorization: Bearer $TOKEN" "$UI/api/status")" = 200
# The backend's API is a Unix socket in a volume only the backend and the UI mount: no TCP port at all. Each negative
# check has a positive control, so a missing tool, a DNS failure or a typo cannot pass as "isolated".
from_ui_socket() { dc exec -T ui curl -s -m 3 -o /dev/null -w '%{http_code}' --unix-socket "$1" "http://backend$2"; }
check "control: the UI container reaches the API on its socket (200)" \
  test "$(from_ui_socket /run/openwaf/api.sock /healthz)" = 200
check "control: wget in Traefik works (the engine answers)" sh -c "docker compose exec -T traefik wget -q -S -T 3 -O /dev/null http://waf:8080/ 2>&1 | grep -q 'HTTP/1'"
check "API not reachable from the Traefik network: backend:8080 refused" \
  sh -c "docker compose exec -T traefik wget -q -T 3 -O /dev/null http://backend:8080/healthz 2>&1 | grep -q 'refused'"
# the trap is armed: on this layout Docker's DNS answers the backend's old names (openwaf-backend, openwaf-api) from
# the Traefik network, so a proxy that connects by name would hand the token to the decoy
decoy_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' openwaf-api)
for name in openwaf-backend openwaf-api; do
  check "control: in the UI container $name resolves to the decoy ($decoy_ip)" \
    sh -c "docker compose exec -T ui getent hosts $name | grep -q '^$decoy_ip '"
done
check "the backend is not on the UI's network (nothing listens there)" \
  test -z "$(docker inspect -f '{{range $n, $c := .NetworkSettings.Networks}}{{if eq $n "openwaf-e2e_ui"}}x{{end}}{{end}}' "$(dc ps -q backend)")"
mcp_init() { # TOKEN URL [HOST] - HTTP status of an MCP initialize request
  curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer $1" ${3:+-H "Host: $3"} \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}' "$2"
}
check "control: MCP over HTTP through the UI's /mcp (the tunnel's URL) answers" test "$(mcp_init "$TOKEN" "$UI/mcp")" = 200
check "MCP over HTTP needs the token" test "$(mcp_init wrong-token-0123456789 "$UI/mcp")" = 401
check "MCP not reachable from the Traefik network: backend:8081 refused" \
  sh -c "docker compose exec -T traefik wget -q -T 3 -O /dev/null http://backend:8081/mcp 2>&1 | grep -q 'refused'"
check "UI container has a read-only root file system" \
  test "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$(dc ps -q ui)")" = true
check "control: the UI user can write its tmpfs" dc exec -T ui touch /tmp/openwaf-e2e
owned_dir_read_only() { # /var/cache/nginx belongs to uid 101: only the read-only root file system stops the write
  [ "$(dc exec -T ui stat -c %u /var/cache/nginx | tr -d '\r')" = 101 ] && ! dc exec -T ui touch /var/cache/nginx/x
}
check "UI cannot write a directory it owns (/var/cache/nginx, uid 101): read-only" owned_dir_read_only
check "UI runs as uid 101" test "$(dc exec -T ui id -u | tr -d '\r')" = 101

echo "== public mode: the UI on ui.localhost through Traefik (deploy/docker-compose.ui-public.yml labels)"
# OPENWAF_UI_DOMAIN changes the generated rules (generator.ui_api_rule): `openwaf apply` after setting it
check "openwaf status: rules not in sync until applied" sh -c "docker compose exec -T backend openwaf status | grep -q 'NOT in sync'"
check "apply (the rules for the dashboard's domain)" dc exec -T backend openwaf apply
check "HTTPS: the app (200)" test "$(public_code "$PUBLIC/")" = 200
check "HTTPS: the API needs the token (401)" test "$(public_code "$PUBLIC/api/status")" = 401
check "HTTPS: the API answers with the token (200)" \
  test "$(public_code -H "Authorization: Bearer $TOKEN" "$PUBLIC/api/status")" = 200
check "HTTPS: HSTS from the Traefik router, the UI's own security headers kept" sh -c \
  "curl -skI --resolve ui.localhost:8443:127.0.0.1 $PUBLIC/ | grep -qi '^strict-transport-security: max-age=31536000' &&
   curl -skI --resolve ui.localhost:8443:127.0.0.1 $PUBLIC/ | grep -qi '^content-security-policy: default-src'"
check "HTTP: a permanent redirect to HTTPS" sh -c \
  "curl -sI --resolve ui.localhost:8000:127.0.0.1 http://ui.localhost:8000/x | grep -qiE '^location: https://ui.localhost/x'"
mcp_public() {
  curl -sk -o /dev/null -w '%{http_code}' -m 5 --resolve ui.localhost:8443:127.0.0.1 -H "Authorization: Bearer $1" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}' "$PUBLIC/mcp"
}
check "MCP stays on the SSH tunnel: /mcp through the domain answers 421" test "$(mcp_public "$TOKEN")" = 421
# what the WAF lets through for the dashboard, and what it still blocks (generator.ui_api_rule)
SQLI='q=1%27%20UNION%20SELECT%20password%20FROM%20users--'
BODY='{"rules":"SecRule ARGS \"@rx (?i)union\\\\s+select\" \"id:10001,phase:2,deny,log\"\n# '"'"' OR 1=1 -- <script>alert(1)</script> ../../etc/passwd"}'
put_rules() { # HOST-URL [AUTH] - status of a PUT of rule text (dry run)
  curl -sk -o /dev/null -w '%{http_code}' --resolve ui.localhost:8443:127.0.0.1 -X PUT -H 'Content-Type: application/json' \
    ${2:+-H "Authorization: Bearer $2"} --data "$BODY" "$1/api/custom-rules?dry_run=true"
}
check "the dashboard's rule text with the token: through the WAF (200)" test "$(put_rules "$PUBLIC" "$TOKEN")" = 200
check "the same with a made-up token: through the WAF, refused by the backend (401)" \
  test "$(put_rules "$PUBLIC" made-up-token-0123456789)" = 401
check "the same without a token: inspected, blocked (403)" test "$(put_rules "$PUBLIC")" = 403
check "the same body to another site: blocked (403)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H 'Host: app.localhost' -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' --data "$BODY" "$U/api/custom-rules")" = 403
check "the dashboard's host, an attack in the query of an API request: blocked (403)" \
  test "$(public_code -H "Authorization: Bearer $TOKEN" "$PUBLIC/api/status?$SQLI")" = 403
check "the dashboard's host, an attack outside /api/: blocked (403)" test "$(public_code "$PUBLIC/?$SQLI")" = 403
check "the dashboard's host, PUT outside /api/: method not allowed by the CRS (403)" \
  test "$(public_code -X PUT "$PUBLIC/index.html")" = 403
# the token is the only gate on the direct path: an app container on the Traefik network reaches the UI container
check "direct from an app container (past Traefik and the WAF): the API needs the token (401)" sh -c \
  "docker compose exec -T neighbour wget -q -S -T 3 -O /dev/null http://ui:8080/api/status 2>&1 | grep -q ' 401'"
check "control: direct from an app container with the token (200)" sh -c \
  "docker compose exec -T neighbour wget -q -S -T 3 -O /dev/null --header 'Authorization: Bearer $TOKEN' http://ui:8080/api/status 2>&1 | grep -q ' 200'"

echo "== Playwright (chromium): local (SSH tunnel)"
(cd ../../ui && OPENWAF_UI_URL=$UI OPENWAF_E2E_TOKEN=$TOKEN OPENWAF_WAF_URL=$U npx playwright test)
result "playwright e2e, local" $?
echo "== Playwright (chromium): public, through Traefik and the WAF (block mode)"
dc exec -T backend openwaf apply >/dev/null 2>&1 # rules back in sync after the first run's changes
started=$(date +%s)
(cd ../../ui && OPENWAF_UI_URL=$PUBLIC OPENWAF_E2E_TOKEN=$TOKEN OPENWAF_WAF_URL=$U npx playwright test)
result "playwright e2e, public" $?
sleep 4 # the collector reads the audit log every 3 s
check "the WAF blocked none of the dashboard's requests during that run" sh -c \
  "docker compose exec -T backend openwaf --json logs --site ui.localhost --action blocked --hours 1 --limit 500 |
     jq -e --argjson t $started '[.[] | select(.ts >= \$t)] | length == 0' >/dev/null"

echo "== the API token never reaches a log (a blocked request carries it into the engine's audit log)"
check "a blocked request with the token (403)" \
  test "$(public_code -H "Authorization: Bearer $TOKEN" "$PUBLIC/api/status?token-leak-check&$SQLI")" = 403
sleep 4 # the collector reads the audit log every 3 s
check "control: that request is in the stored events" sh -c \
  "docker compose exec -T backend openwaf --json logs --site ui.localhost --action all --hours 1 --limit 500 | grep -q token-leak-check"
check "not in the engine's audit log" sh -c "docker compose exec -T waf cat /var/log/modsec/audit.log | { ! grep -qF '$TOKEN'; }"
check "not in the stored events (logs, explain)" sh -c \
  "uid=\$(docker compose exec -T backend openwaf --json logs --site ui.localhost --action all --hours 1 --limit 500 |
     jq -r '[.[] | select(.uri | contains(\"token-leak-check\"))][0].unique_id');
   docker compose exec -T backend openwaf --json explain \$uid | { ! grep -qF '$TOKEN'; }"
check "not in the events database" sh -c "docker compose exec -T backend sh -c 'cat /data/events.db*' | { ! grep -qaF '$TOKEN'; }"
for service in traefik waf ui backend; do
  check "not in the $service container's log" sh -c "docker compose logs $service 2>&1 | { ! grep -qF '$TOKEN'; }"
done
check "the decoys named like the backend on the Traefik network got no request at all" \
  sh -c "! docker compose logs decoy-api 2>&1 | grep -q '\"[A-Z]* /'"
check "control: the decoy logs what it gets" sh -c \
  "docker compose exec -T ui curl -s -m 3 -o /dev/null http://openwaf-api:8080/decoy-control;
   docker compose logs decoy-api 2>&1 | grep -q 'GET /decoy-control'"

echo "== public mode: OPENWAF_UI_ALLOW_IPS (Traefik ipAllowList)"
public_becomes() { # STATUS - wait until the UI answers STATUS through Traefik (Traefik routes a recreated container
  # once its health check passes: up to 30 s)
  local _
  for _ in $(seq 1 60); do [ "$(public_code "$PUBLIC/")" = "$1" ] && return 0; sleep 1; done
  return 1
}
OPENWAF_UI_ALLOW_IPS=192.0.2.1 dc up -d ui >/dev/null 2>&1
check "a client not on the list: refused by Traefik (403)" public_becomes 403
dc up -d ui >/dev/null 2>&1
check "control: OPENWAF_UI_ALLOW_IPS empty again - every client (200)" public_becomes 200

echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
