#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Backend: CLI, apply with rollback, per-site modes, IP block, exclusions, logs, kitchen-sink config, security
# regressions from the reviews, REST API, MCP over stdio, audit trail.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
A=app.localhost
MON=monitor.localhost

count_events() { ow --json logs "$@" | jq length; }
rejected_with() { # TEXT COMMAND... - command fails (exit 1) and its output contains TEXT
  local text=$1 out rc
  shift
  out=$("$@" 2>&1)
  rc=$?
  [ "$rc" = 1 ] && grep -q -- "$text" <<< "$out"
}
custom_rules_from_stdin() { dc exec -T backend openwaf custom-rules set -; }
sites_discovered() { ow sites | grep -q 'monitor.localhost .*monitor'; }
explains() { ow explain "$1" | grep -q 'rule 9'; }
mcp_smoke() { dc exec -T backend python - < mcp_smoke.py; }
audit_has() { ow --json audit | jq -e --arg c "$1" 'select(.command == $c)' >/dev/null; }
api_status() { # PATH [TOKEN] - HTTP status of a REST API call, from another container (the port is not published)
  local auth=()
  [ -n "${2:-}" ] && auth=(--header "Authorization: Bearer $2")
  # busybox wget prints the status as a header line (-S) or, for errors, in its error message
  dc exec -T traefik wget -q -S -O /dev/null ${auth[@]+"${auth[@]}"} "http://backend:8080$1" 2>&1 |
    grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}

echo "== backend: CLI, apply, per-site modes"
backend_config openwaf.yml
check "config valid" ow validate
check "apply -> engine reloaded" ow apply
check "watcher reports reloaded" test "$(watcher_status)" = reloaded
check "sites discovered from the Traefik API" sites_discovered
expect "block site: SQLi blocked"           403 $A "$U/$SQLI_QS"
expect "monitor site: SQLi let through"     200 $MON "$U/$SQLI_QS"
expect "monitor site: normal page"          200 $MON "$U/"

echo "== backend: IP block, exclusions, logs"
ip=$(client_ip)
check "ip block add $ip" ow ip block add "$ip"
expect "blocked IP -> 403"                  403 $A "$U/"
expect "blocked IP -> 403 on monitor site"  403 $MON "$U/"
check "ip block del $ip" ow ip block del "$ip"
expect "unblocked IP -> 200"                200 $A "$U/"
expect "scanner UA blocked before exclusion" 403 $A -A "Nikto/2.5.0" "$U/"
check "exclusion add 913100 for app.localhost" ow exclusion add --rule 913100 --site $A --comment e2e
expect "scanner UA allowed by exclusion"    200 $A -A "Nikto/2.5.0" "$U/"
expect "other attacks still blocked"        403 $A "$U/$SQLI_QS"
check "exclusion del" ow exclusion del 0
expect "scanner UA blocked again"           403 $A -A "Nikto/2.5.0" "$U/"
sleep 1
blocked=$(count_events --site $A --action blocked)
check "blocked events collected into SQLite ($blocked)" test "${blocked:-0}" -gt 0
monitored=$(count_events --site $MON --action monitored)
check "monitored events labelled monitored ($monitored)" test "${monitored:-0}" -gt 0
uid=$(ow --json logs --site $A --action blocked --limit 1 | jq -r '.[0].unique_id')
check "explain $uid" explains "$uid"

echo "== backend: rollback on a rule the engine rejects"
rules_before=$(rules_checksum)
yml_before=$(backend_md5 /data/openwaf.yml)
check "invalid custom rule rejected by httpd -t, previous rules restored" rejected_with restored \
  custom_rules_from_stdin <<< 'SecRule REQUEST_HEADERS:X-T "@streq x" "id:10002,phase:1,deny,nonsense_action"'
check "engine reloaded the restored rules" wait_status reloaded
check "previous rule files restored byte-identical" test "$(rules_checksum)" = "$rules_before"
check "openwaf.yml restored" test "$(backend_md5 /data/openwaf.yml)" = "$yml_before"
expect "sites keep working after rollback"   200 $A "$U/"
expect "attacks still blocked after rollback" 403 $A "$U/$SQLI_QS"

echo "== backend: every feature at once (kitchen sink) through the real httpd -t"
# shellcheck disable=SC2016  # $l is expanded by the shell in the container
dc exec -T backend sh -c 'mkdir -p /data/lists/geo/cc && echo 192.0.2.0/25 > /data/lists/geo/cc/XA.txt &&
  echo 192.0.2.128/25 > /data/lists/geo/cc/XB.txt && for l in tor vpn datacenter crawlers relay; do echo 198.51.100.0/24 > /data/lists/$l.txt; done'
backend_config kitchen-sink.yml
check "kitchen-sink config passes httpd -t and reloads" ow apply
expect "custom rule active"                  403 $A -H "X-Custom: block" "$U/"
expect "per-site paranoia 3: normal page"    200 $A "$U/"
expect "per-site paranoia 3: attack blocked with deny_status 406" 406 $A "$U/$SQLI_QS"
backend_config openwaf.yml
check "back to the e2e config" ow apply
check "canary: openwaf test (attack through Traefik blocked)" ow test

echo "== security regressions (review findings)"
check "A1: directive smuggled after a comment continuation is rejected" rejected_with "not allowed" \
  custom_rules_from_stdin <<< "$(printf '# harmless comment \\   \nSecAuditLog "|/bin/touch /tmp/pwned"')"
check "A1: no command executed in the engine" dc exec -T waf test ! -e /tmp/pwned
backend_config security.yml
check "security config applied (global monitor, app.localhost block, /admin/ only from 192.0.2.0/24)" ow apply
expect "A2: trailing-dot Host is routed by Traefik"              200 $A. "$U/"
expect "A2: trailing-dot Host on a block site: SQLi blocked"     403 $A. "$U/$SQLI_QS"
expect "A2: Host with port + trailing dot: SQLi blocked"         403 $A.:8000 "$U/$SQLI_QS"
expect "A2: trailing-dot Host on an access-rule site: /admin/ denied" 403 $A. "$U/admin/"
expect "access rule: /admin/ denied"                             403 $A "$U/admin/"
expect "access rule: other paths allowed"                        200 $A "$U/public/"
expect "A3: percent-encoded path /%61dmin/ denied"               403 $A --path-as-is "$U/%61dmin/"
expect "A3: double slash //admin/ denied"                        403 $A --path-as-is "$U//admin/"
expect "A3: dot segments /x/../admin/ denied"                    403 $A --path-as-is "$U/x/../admin/"
expect "A3: /admin/../admin/ denied"                             403 $A --path-as-is "$U/admin/../admin/"
expect "A3: upper case /ADMIN/ denied"                           403 $A "$U/ADMIN/"
backend_config openwaf.yml
check "back to the e2e config" ow apply

echo "== backend: REST API, MCP, audit trail"
check "REST API without token -> 401" test "$(api_status /api/status)" = 401
check "REST API with token -> 200" test "$(api_status /api/status "$TOKEN")" = 200
check "MCP over stdio: tools, annotations, calls" mcp_smoke
check "audit trail records changes" audit_has "custom-rules set"
