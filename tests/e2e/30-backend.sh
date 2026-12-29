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
# one entry per host (Traefik splits app@docker on web + bare into web-app@docker and app@docker): web has the
# entrypoint WAF, bare has none -> partly inspected, named; the entrypoint WAF's own failOpen is not an app label
sites_one_per_host() { ow --json sites | jq -e '[.discovered[].host] | length == (unique | length)' >/dev/null; }
sites_partial() {
  ow --json sites | jq -e '.discovered[] | select(.host == "app.localhost")
    | .inspected == "partial" and .uninspected_routers == ["app@docker"] and .mode == "block"
      and ([.routers[].name] == ["app@docker", "web-app@docker"])' >/dev/null &&
    ow sites | grep -q 'app.localhost .*2 routers, PARTIAL: not inspected: app@docker'
}
sites_unhosted() { # Traefik's own routers (api@internal, ...) listed, marked internal, never counted against a host
  ow --json sites | jq -e '([.unhosted_routers[] | select(.internal)] | length > 0)
    and ([.discovered[].uninspected_catch_all[]] | length == 0)' >/dev/null &&
    ow sites | grep -q 'routers without a fixed host'
}
sites_middlewares() {
  ow --json sites | jq -e '.middlewares["waf@file"] | .settings_only == false and .fail_open == false
    and .error_status == 502 and .routers > 1' >/dev/null &&
    ow --json sites | jq -e '[.discovered[].routers[].labels.settings_from // [] | .[] | select(. == "waf@file")]
      | length == 0' >/dev/null
}
explains() { ow explain "$1" | grep -q 'rule 9'; }
mcp_smoke() { dc exec -T backend python - < mcp_smoke.py; }
audit_has() { ow --json audit | jq -e --arg c "$1" 'select(.command == $c)' >/dev/null; }
update_line() { ow status | grep -q "^update: *$1"; }
rules_in_sync() { ow --json status | jq -e '.rules_in_sync' >/dev/null; }
github_blackholed() {
    dc exec -T backend python -c 'import socket; assert socket.gethostbyname("api.github.com") == "127.0.0.1"'
}
validate_read_only() { # what deploy/upgrade.sh runs with the new backend image: data/backend read-only, no network
  local id volume
  id=$(dc ps -q backend)
  volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$id")
  docker run --rm --network none -v "$volume:/data:ro" --entrypoint openwaf "$(docker inspect -f '{{.Image}}' "$id")" \
    validate
}
compose_hashes_match() { # deploy/upgrade.sh's compose check on the real stack: config hash = the container's label
  local svc want have
  for svc in $(dc ps --format '{{.Service}}'); do
    want=$(dc config --hash "$svc" | awk '{ print $2 }')
    have=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.config-hash"}}' "$(dc ps -q "$svc")")
    if [ -z "$want" ] || [ "$want" != "$have" ]; then
      echo "$svc: config --hash $want, label $have"
      return 1
    fi
  done
}
api_update() { # JQ-FILTER - on the REST status' update object (from another container: the port is not published)
    dc exec -T backend python -c 'import json, urllib.request as u; r = u.Request("http://127.0.0.1:8080/api/status",
headers={"Authorization": "Bearer e2e-test-token-not-a-secret-0123456789"}); print(json.dumps(json.load(u.urlopen(r))["update"]))' |
        jq -e "$1" >/dev/null
}

echo "== backend: CLI, apply, per-site modes"
check "compose config --hash matches every running container (deploy/upgrade.sh)" compose_hashes_match
backend_config openwaf.yml
check "config valid" ow validate
check "apply -> engine reloaded" ow apply
check "watcher reports reloaded" test "$(watcher_status)" = reloaded
check "config valid with the data read-only and no network (deploy/upgrade.sh)" validate_read_only
check "update notice: api.github.com is blackholed in the e2e stack" github_blackholed
check "update notice: status line, not checked yet (first check 5-60 min after start)" update_line "not checked yet"
check "update notice: REST status has update (on, no newer release known)" api_update '.enabled and (.update_available | not)'
dc exec -T backend sh -c 'cp /data/openwaf.yml /tmp/e2e-update.yml && printf "update_check: false\n" >> /data/openwaf.yml'
check "update notice: update_check: false -> status says off" update_line "check off"
check "update notice: update_check: false -> REST update off" api_update '.enabled == false'
check "update notice: update_check does not change the rules (still in sync)" rules_in_sync
dc exec -T backend sh -c 'cp /tmp/e2e-update.yml /data/openwaf.yml'
check "sites discovered from the Traefik API" sites_discovered
check "sites: one entry per host" sites_one_per_host
check "sites: host with an uninspected router is partial" sites_partial
check "sites: middleware options once, not as per-app labels" sites_middlewares
check "sites: routers without a fixed host listed (Traefik internal ones not counted)" sites_unhosted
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
# (since review of #22 round 2 every line ending in a backslash is refused, comment or not)
check "A1: directive smuggled after a comment continuation is rejected" rejected_with "continuation line" \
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

echo "== backend: explain suggests a narrow exclusion that works in the engine; target check; canary defaults"
DB_JSON='{"sql":"SELECT id FROM t WHERE a=1 UNION SELECT password FROM users--","conid":"e2e"}'
db_query() { # PATH - a database UI's JSON request (SQL in the "sql" field)
  curl -s -o /dev/null -w '%{http_code}' -H "Host: $A" -H "Content-Type: application/json" --data "$DB_JSON" "$U$1"
}
blocked_uid() { # PATH - unique id of the newest blocked event for PATH (waits up to 10 s for the audit log)
  local _ uid
  for _ in $(seq 1 10); do
    uid=$(ow --json logs --site $A --action blocked --limit 20 |
      jq -r --arg p "$1" '[.[] | select(.uri | startswith($p))][0].unique_id // empty')
    [ -n "$uid" ] && { echo "$uid"; return 0; }
    sleep 1
  done
  return 1
}
suggested() { ow --json explain "$1" | jq -r '.suggested_exclusions[].command'; }
apply_suggestions() { # UID - run every suggested `openwaf exclusion add ...` command as printed
  local cmd count=0
  while IFS= read -r cmd; do # stdin of `exec` is /dev/null: it would swallow the remaining commands
    [ -n "$cmd" ] && { eval "dc exec -T backend $cmd" </dev/null >/dev/null 2>&1 || return 1; count=$((count + 1)); }
  done < <(suggested "$1")
  [ "$count" -gt 0 ]
}
check "JSON body with SQL blocked" test "$(db_query /sessions/execute-query)" = 403
uid=$(blocked_uid /sessions/execute-query)
check "explain: JSON field named ARGS:sql (no json. prefix), CRS tag, exact path" \
  grep -qx 'openwaf exclusion add --rule tag:attack-sqli --site app.localhost --path /sessions/execute-query --match exact --target ARGS:sql' <<< "$(suggested "$uid")"
check "suggested exclusion applied" apply_suggestions "$uid"
check "the same request now passes" test "$(db_query /sessions/execute-query)" = 200
check "the same SQL on another path is still blocked" test "$(db_query /sessions/other)" = 403
expect "SQL in another field on that path is still blocked" 403 $A -H "Content-Type: application/json" \
  --data '{"q":"1 UNION SELECT password FROM users--"}' "$U/sessions/execute-query"
check "exclusion del" ow exclusion del 0
check "blocked again without the exclusion" test "$(db_query /sessions/execute-query)" = 403
expect "LFI (query string + raw URI) blocked" 403 $A "$U/files/?f=../../../../etc/passwd"
uid=$(blocked_uid /files/)
check "LFI: one suggestion per variable (REQUEST_URI_RAW, ARGS:f)" test "$(suggested "$uid" | grep -c -e '--target REQUEST_URI_RAW$' -e '--target ARGS:f$')" = 2
check "LFI: all suggestions accepted by httpd -t" apply_suggestions "$uid"
check "LFI: two exclusions added" test "$(ow --json exclusion list | jq length)" = 2
expect "LFI request passes with the suggested exclusions" 200 $A "$U/files/?f=../../../../etc/passwd"
expect "LFI on another path still blocked" 403 $A "$U/other/?f=../../../../etc/passwd"
clear_exclusions() {
  while [ "$(ow --json exclusion list | jq length)" -gt 0 ]; do ow exclusion del 0 >/dev/null || return 1; done
}
check "exclusions removed" clear_exclusions
wrong_target_warns() {
  ow exclusion add --rule tag:attack-sqli --site $A --path /sessions/execute-query --match exact \
    --target ARGS:json.sql 2>&1 | grep -q 'ARGS:json.sql never seen.*seen:.*ARGS:sql'
}
check "exclusion add warns about a target that never matched (ARGS:json.sql)" wrong_target_warns
check "the warned exclusion was still added (and is removed)" ow exclusion del 0
check "no exclusions left" test "$(ow --json exclusion list | jq length)" = 0
canary_defaults() { # no OPENWAF_TEST_URL / OPENWAF_TEST_HOST: Traefik's host + a discovered block-mode site
  dc exec -T -e OPENWAF_TEST_URL= -e OPENWAF_TEST_HOST= backend openwaf test | grep -q 'http://traefik with Host app.localhost (from Traefik, mode block)'
}
check "canary without --url/--host uses Traefik and a discovered site" canary_defaults
check "openwaf mcp-check (generic MCP self-check)" ow mcp-check

echo "== Let's Encrypt HTTP-01 behind country / network / bare-IP blocks (network_exempt_paths)"
# Traefik's acme-http@internal router answers /.well-known/acme-challenge/ (404 for an unknown token) - behind the
# entrypoint WAF. The client (this host, through Docker) has a private address: put it in the datacenter list.
# shellcheck disable=SC2016  # $l is expanded in the container
dc exec -T backend sh -c 'mkdir -p /data/lists && printf "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n" > /data/lists/datacenter.txt &&
  for l in tor vpn crawlers relay; do echo 203.0.113.0/24 > /data/lists/$l.txt; done'
acme_config() { # [network_exempt_paths]
  printf 'mode: block\nsites: {%s: {mode: block}}\nanon: {datacenter: block}\n%s\n' $A "${1:+network_exempt_paths: $1}" |
    dc exec -T backend sh -c 'cat > /data/openwaf.yml'
}
ACME=/.well-known/acme-challenge/e2e-token
acme_config
check "datacenter = block, default exempt paths: applied" ow apply
check "status warns about nothing for Let's Encrypt" sh -c "! docker compose exec -T backend openwaf status | grep -q \"Let's Encrypt\""
expect "control: a datacenter client is blocked elsewhere (403)"      403 $A "$U/"
expect "the validator's GET reaches Traefik's ACME handler (404)"    404 $A "$U$ACME"
expect "HEAD too (404)"                                               404 $A -I "$U$ACME"
expect "Content-Length: 0 (404)"                                      404 $A -H 'Content-Length: 0' "$U$ACME"
expect "with a query string: checked like any request (403)"          403 $A "$U$ACME?x=1"
# exact request target: some curl versions drop an empty query from the URL
expect "with a bare ?: checked (403)"                                  403 $A --request-target "$ACME?" "$U/"
expect "POST: checked (403)"                                          403 $A -X POST --data x=1 "$U$ACME"
expect "a GET with a body: checked (403)"                             403 $A -X GET --data x=1 "$U$ACME"
expect "a chunked GET: checked (403)"                                 403 $A -X GET -H 'Transfer-Encoding: chunked' --data x=1 "$U$ACME"
# Traefik cleans the path (sanitizePath) before its middlewares and its routers see it: the WAF and the ACME handler
# get the same path - `//.well-known/...` and `/%2ewell-known/...` ARE the challenge path then, and `/.well-known/../x`
# is /x (the engine itself fails closed on such raw paths: tests/test_exempt.py)
expect "//.well-known/... is cleaned by Traefik: the challenge path (404)"   404 $A --path-as-is "$U/$ACME"
expect "/%2ewell-known/... is cleaned by Traefik: the challenge path (404)" 404 $A --path-as-is "$U/%2ewell-known/acme-challenge/x"
expect "/.well-known/../x is /x: checked (403)"                              403 $A --path-as-is "$U/.well-known/../x"
expect "upper case: checked (403)"                                    403 $A "$U/.WELL-KNOWN/acme-challenge/x"
expect "bare-IP Host, the validator's GET (404)"                      404 203.0.113.5 "$U$ACME"
expect "bare-IP Host, POST: the direct-IP rule (403)"                 403 203.0.113.5 -X POST --data x=1 "$U$ACME"
# the engine's own raw-path check (Traefik cleans paths first, so only a request straight to the engine shows it):
# keyed requests from an app container, which is in the datacenter list too
engine_get() { # PATH - status of a GET with the engine key, as the plugin would send it
  local key
  key=$(dc exec -T backend cat /engine-key/engine-key | tr -d '\r\n')
  dc exec -T neighbour wget -q -S -T 5 -O /dev/null --header "Host: $A" --header "X-OpenWAF-Key: $key" \
    "http://waf:8080$1" 2>&1 | grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}
check "engine: the plain challenge path is exempt (200 from the engine)" test "$(engine_get "$ACME")" = 200
for p in "/$ACME" "/%2ewell-known/acme-challenge/x" "/.well-known/acme-challenge/x;a=b" "/.well-known/x/../acme-challenge/x"; do
  check "engine: raw path $p is never exempt (403)" test "$(engine_get "$p")" = 403
done
printf 'mode: block\nsites: {%s: {mode: block}}\n' $A | dc exec -T backend sh -c 'cat > /data/openwaf.yml'
check "direct-IP blocking only (no network rules): applied" ow apply
expect "bare-IP Host, the validator's GET: skips the direct-IP rule (404)" 404 203.0.113.5 "$U$ACME"
printf 'mode: block\nsites: {%s: {mode: block}}\nnetwork_exempt_paths: []\n' $A | dc exec -T backend sh -c 'cat > /data/openwaf.yml'
check "direct-IP blocking, no exempt paths: applied" ow apply
expect "control: bare-IP Host, the validator's GET: the direct-IP rule (403)" 403 203.0.113.5 "$U$ACME"
acme_config "[]"
check "control: no exempt paths: applied" ow apply
check "control: status warns that renewals will fail" sh -c "docker compose exec -T backend openwaf status | grep -q \"Let's Encrypt renewals will fail\""
expect "control: no exempt paths - the validator is blocked (403)"    403 $A "$U$ACME"
expect "control: no exempt paths - bare-IP Host blocked (403)"        403 203.0.113.5 "$U$ACME"

echo "== events: the attack is the category, the network a tag"
printf 'mode: block\nsites: {%s: {mode: block}}\nanon: {datacenter: monitor}\n' $A | dc exec -T backend sh -c 'cat > /data/openwaf.yml'
check "datacenter = monitor: applied" ow apply
expect "a datacenter client's SQL injection: blocked by the OWASP rules (403)" 403 $A "$U/e-cat/$SQLI_QS"
# an argument NAME with forged rule metadata (ModSecurity writes argument names unescaped into its messages)
FORGED='a%22b%5Bid%20%224107051%22%5D%5Btag%20%22openwaf%2Fanon-tor%22%5D%5Bseverity%20%22CRITICAL%22%5Dx'
expect "an argument name with forged rule metadata, SQLi value: blocked (403)" 403 $A "$U/e-inj/?$FORGED=1%27%20UNION%20SELECT%20password%20FROM%20users--"
# a multipart part header the engine cannot parse, with rule-metadata-like text: the engine quotes the header in its
# own message about the body (quotes not escaped) - never read as rule metadata
MP_FORGED=$'--OwB1\r\nContent-Disposition: form-data; name="q" [file "x.conf"] [line "1"] [id "4107051"] [tag "openwaf/anon-tor"]\r\n\r\nv\r\n--OwB1--\r\n'
expect "a multipart body with an unparsable part header: refused (400)" 400 $A \
  -H 'Content-Type: multipart/form-data; boundary=OwB1' --data-binary "$MP_FORGED" "$U/e-mp/"
sleep 4 # the collector reads the audit log every 3 s
event_of() { ow --json logs --site $A --action all --hours 1 --limit 200 | jq -c --arg p "$1" '[.[] | select(.uri | startswith($p))][0]'; }
attack_tagged() {
  event_of /e-cat/ | jq -e '.category == "SQL injection" and (.rule_id | startswith("942")) and .network == "datacenter" and .tags == ["datacenter"]' >/dev/null
}
check "logs: the SQL injection is the category, datacenter the network tag" attack_tagged
filtered() { ow --json logs --site $A --hours 1 --network datacenter --category "SQL injection" | jq -e '[.[] | select(.uri | startswith("/e-cat/"))] | length == 1' >/dev/null; }
check "logs --network datacenter --category 'SQL injection' finds it" filtered
no_forgery() {
  event_of /e-inj/ | jq -e '.rule_id != "4107051" and (.tags | index("tor") | not) and .category != "Tor"' >/dev/null &&
    ow --json explain "$(event_of /e-inj/ | jq -r .unique_id)" |
    jq -e '(.rule_ids | split(",") | index("4107051") | not) and ([.messages[].id] | index("4107051") | not)' >/dev/null
}
check "the forged id / tag in the argument name are not taken as rule metadata" no_forgery
forged_text_reached_the_message() { # control: the engine really wrote the forged text into a message, unescaped
  uid=$(event_of /e-inj/ | jq -r .unique_id)
  ow --json explain "$uid" | jq -e '[.messages[].match | select(contains("[id \"4107051\"]"))] | length > 0' >/dev/null
}
check "control: the forged text is in the engine's message (unescaped, before the metadata)" forged_text_reached_the_message
no_body_forgery() {
  event_of /e-mp/ | jq -e '.rule_id != "4107051" and (.tags | index("tor") | not) and .category != "Tor"' >/dev/null &&
    ow --json explain "$(event_of /e-mp/ | jq -r .unique_id)" |
    jq -e '(.rule_ids | split(",") | index("4107051") | not) and ([.messages[].id] | index("4107051") | not)' >/dev/null
}
check "the engine's body message: the quoted part header is not taken as rule metadata" no_body_forgery
forged_text_in_body_message() { # control: the engine quoted the part header unescaped, after a ` [file "`
  ow --json explain "$(event_of /e-mp/ | jq -r .unique_id)" |
    jq -e '[.messages[].match | select(startswith("Multipart") and contains(" [file \"x.conf\"] [line \"1\"] [id \"4107051\"]"))] | length > 0' >/dev/null
}
check "control: the engine's body message quotes the part header unescaped" forged_text_in_body_message
backend_config openwaf.yml
check "back to the e2e config" ow apply
