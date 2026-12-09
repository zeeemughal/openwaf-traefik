#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# OpenWAF for Traefik – end-to-end tests: Traefik + OpenWAF plugin + official OWASP ModSecurity-CRS image.
# Usage: tests/e2e/test.sh          (KEEP=1 leaves the stack running afterwards)
set -u
cd "$(dirname "$0")"
DC="docker compose"
H="Host: app.localhost"; U=http://127.0.0.1:8000; pass=0; fail=0

setup() {
  rm -rf run && mkdir -p run/rules run/logs run/status run/dynamic
  cp ../../engine/rules/*.conf run/rules/ && cp dynamic/*.yml run/dynamic/
  chmod -R a+rwX run
  out=$($DC up -d --build --quiet-pull 2>&1) || { echo "compose up failed:"; echo "$out" | tail -40; $DC logs --tail 50; exit 1; }
  for _ in $(seq 1 60); do   # ready = WAF answers through Traefik (attack blocked)
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H "$H" "$U/?id=1%27%20OR%201=1--")" = 403 ] && return 0; sleep 2
  done
  echo "stack did not become ready"; $DC logs --tail 50; exit 1
}
teardown() { [ "${KEEP:-0}" = 1 ] || $DC down -v >/dev/null 2>&1; }
trap teardown EXIT

c() { # name expected curl-args...
  n=$1; e=$2; shift 2; got=$(curl -s -o /dev/null -w '%{http_code}' -H "$H" "$@")
  if [ "$got" = "$e" ]; then pass=$((pass+1)); echo "PASS $n ($got)"; else fail=$((fail+1)); echo "FAIL $n: expected $e got $got"; fi; }
ok() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "PASS $1"; else fail=$((fail+1)); echo "FAIL $1"; fi; }
status() { python3 -c "import json; print(json.load(open('run/status/reload.json'))['result'])" 2>/dev/null; }
wait_status() { for _ in $(seq 1 20); do [ "$(status)" = "$1" ] && return 0; sleep 1; done; return 1; }

setup
echo "== blocking"
c "normal page"                 200 "$U/"
c "SQLi in URL"                 403 "$U/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
c "XSS in URL"                  403 "$U/?q=%3Cscript%3Ealert(1)%3C/script%3E"
c "path traversal"              403 "$U/?f=../../../../etc/passwd"
c "SQLi in POST form body"      403 -X POST --data-urlencode "user=admin' OR '1'='1' --" "$U/login"
c "XSS in POST JSON body"       403 -X POST -H 'Content-Type: application/json' --data '{"comment":"<script>alert(document.cookie)</script>"}' "$U/api/comments"
c "normal POST form"            200 -X POST --data "name=John&city=Lahore" "$U/contact"
c "normal POST JSON"            200 -X POST -H 'Content-Type: application/json' --data '{"name":"John","items":[1,2,3]}' "$U/api/order"
c "scanner User-Agent"          403 -A "Nikto/2.5.0" "$U/"
# deterministic, harmless payloads (random bytes occasionally matched a CRS rule -> flaky 403)
yes 'openwaf e2e upload payload 0123456789' | head -c 5000000 > run/5mb.bin
yes 'openwaf e2e upload payload 0123456789' | head -c 12000000 > run/12mb.bin
c "5 MB upload (curl sends Expect)" 200 -X POST -F "file=@run/5mb.bin" "$U/upload"
c "12 MB upload capped"         413 -X POST -F "file=@run/12mb.bin" "$U/upload"
c "bare entrypoint (no WAF)"    200 "http://127.0.0.1:8001/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"

echo "== websocket bypass regression (madebymode#25 / acouvreur#30)"
c "SQLi GET + Upgrade: websocket"   403 -H "Upgrade: websocket" "$U/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
c "SQLi POST + Upgrade: websocket"  403 -H "Upgrade: websocket" -X POST --data-urlencode "user=admin' OR '1'='1' --" "$U/login"
WS=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -m 3)
c "real websocket handshake"        101 "${WS[@]}" "$U/echo"
c "websocket handshake with attack" 403 "${WS[@]}" "$U/echo?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"

echo "== real client IP (spoofed headers ignored, not Traefik's IP)"
curl -s -o /dev/null -H "$H" -H "X-Forwarded-For: 6.6.6.6" -H "X-Real-Ip: 7.7.7.7" "$U/?ipcheck=1%27%20OR%201=1--"; sleep 1
tip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$($DC ps -q traefik)")
ip=$(grep -a ipcheck run/logs/audit.log | tail -1 | python3 -c "import json,sys; print(json.loads(sys.stdin.readline())['transaction']['remote_address'])" 2>/dev/null)
[ -n "$ip" ] && [ "$ip" != "6.6.6.6" ] && [ "$ip" != "7.7.7.7" ] && [ "$ip" != "$tip" ]; ok "WAF saw client IP $ip (Traefik is $tip)" $?

echo "== live rule reload (watcher, official image unchanged)"
wait_status started; ok "watcher started" $?
printf '%s\n' 'SecRule REQUEST_HEADERS:X-Test "@streq block" "id:4199001,phase:1,deny,status:403,log,msg:'"'"'OpenWAF e2e rule'"'"'"' > run/rules/openwaf-before.conf
wait_status reloaded; ok "valid rule -> reloaded" $?
c "new rule active without restart" 403 -H "X-Test: block" "$U/"
echo 'SecRule REQUEST_HEADERS:X-Test "@streq x" "id:4199002,phase:1,deny,nonsense_action"' >> run/rules/openwaf-before.conf
wait_status invalid; ok "broken rule -> reported invalid" $?
c "sites keep working on old rules" 200 "$U/"
c "old rule still active"           403 -H "X-Test: block" "$U/"
sed -i.bak '/nonsense_action/d' run/rules/openwaf-before.conf && rm -f run/rules/openwaf-before.conf.bak
wait_status reloaded; ok "fixed rule -> reloaded" $?

echo "== WAF unavailable"
$DC stop waf >/dev/null 2>&1
c "WAF down, failOpen=false -> 502" 502 "$U/"
sed -i.bak 's/failOpen: false/failOpen: true/' run/dynamic/waf.yml && rm -f run/dynamic/waf.yml.bak; sleep 4
c "WAF down, failOpen=true -> online (hot reload)" 200 "$U/"
sed -i.bak 's/failOpen: true/failOpen: false/' run/dynamic/waf.yml && rm -f run/dynamic/waf.yml.bak
$DC start waf >/dev/null 2>&1
for _ in $(seq 1 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' -H "$H" "$U/?id=1%27%20OR%201=1--")" = 403 ] && break; sleep 2; done
c "WAF back -> attacks blocked again" 403 "$U/?id=1%27%20UNION%20SELECT%20password--"

echo "== backend (CLI, apply with rollback, per-site modes, lists, logs, REST API, MCP)"
M="Host: monitor.localhost"
ow() { $DC exec -T backend openwaf "$@"; }
ch() { # name expected host curl-args...   (own Host header, not $H)
  n=$1; e=$2; h=$3; shift 3; got=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $h" "$@")
  if [ "$got" = "$e" ]; then pass=$((pass+1)); echo "PASS $n ($got)"; else fail=$((fail+1)); echo "FAIL $n: expected $e got $got"; fi; }
rules_md5() { python3 -c "import hashlib,os
h=[]
for r,_,fs in os.walk('run/rules'):
    for f in fs: h.append(os.path.join(r,f)+' '+hashlib.md5(open(os.path.join(r,f),'rb').read()).hexdigest())
print(hashlib.md5(chr(10).join(sorted(h)).encode()).hexdigest())"; }
SQLI="$U/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
$DC exec -T backend sh -c 'cat > /data/openwaf.yml' < openwaf.yml
ow validate >/dev/null; ok "backend: config valid" $?
ow apply >/dev/null; ok "backend: apply -> engine reloaded" $?
[ "$(status)" = reloaded ]; ok "watcher reports reloaded" $?
ow sites | grep -q "monitor.localhost .*monitor"; ok "sites discovered from the Traefik API" $?
ch "block site: SQLi blocked"           403 app.localhost "$SQLI"
ch "monitor site: SQLi let through"     200 monitor.localhost "$SQLI"
ch "monitor site: normal page"          200 monitor.localhost "$U/"
ow ip block add "$ip" >/dev/null; ok "ip block add $ip" $?
c "blocked IP -> 403"                   403 "$U/"
ch "blocked IP -> 403 on monitor site too" 403 monitor.localhost "$U/"
ow ip block del "$ip" >/dev/null; ok "ip block del $ip" $?
c "unblocked IP -> 200"                 200 "$U/"
c "scanner UA blocked before exclusion" 403 -A "Nikto/2.5.0" "$U/"
ow exclusion add --rule 913100 --site app.localhost --comment e2e >/dev/null; ok "exclusion add 913100 for app.localhost" $?
c "scanner UA allowed by exclusion"     200 -A "Nikto/2.5.0" "$U/"
c "other attacks still blocked"         403 "$SQLI"
ow exclusion del 0 >/dev/null; ok "exclusion del" $?
c "scanner UA blocked again"            403 -A "Nikto/2.5.0" "$U/"
sleep 1
n=$(ow --json logs --site app.localhost --action blocked | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")
[ "${n:-0}" -gt 0 ]; ok "blocked events collected into SQLite ($n)" $?
n=$(ow --json logs --site monitor.localhost --action monitored | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")
[ "${n:-0}" -gt 0 ]; ok "monitored events labelled monitored ($n)" $?
uid=$(ow --json logs --site app.localhost --action blocked --limit 1 | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['unique_id'])")
ow explain "$uid" | grep -q "rule 9"; ok "explain $uid" $?
before=$(rules_md5); yml_before=$($DC exec -T backend cat /data/openwaf.yml | python3 -c "import hashlib,sys; print(hashlib.md5(sys.stdin.buffer.read()).hexdigest())")
out=$(printf '%s\n' 'SecRule REQUEST_HEADERS:X-T "@streq x" "id:10002,phase:1,deny,nonsense_action"' | $DC exec -T backend openwaf custom-rules set - 2>&1); rc=$?
[ $rc = 1 ] && echo "$out" | grep -q "nonsense_action" && echo "$out" | grep -q "restored"; ok "invalid custom rule rejected by httpd -t (exit $rc)" $?
wait_status reloaded; ok "engine reloaded the restored rules" $?
[ "$(rules_md5)" = "$before" ]; ok "previous rule files restored byte-identical" $?
[ "$($DC exec -T backend cat /data/openwaf.yml | python3 -c "import hashlib,sys; print(hashlib.md5(sys.stdin.buffer.read()).hexdigest())")" = "$yml_before" ]; ok "openwaf.yml restored" $?
out=$(printf '# harmless comment \\   \nSecAuditLog "|/bin/touch /tmp/pwned"\n' | $DC exec -T backend openwaf custom-rules set - 2>&1); rc=$?
[ $rc = 1 ] && echo "$out" | grep -q "not allowed"; ok "A1: directive smuggled after a comment continuation is rejected" $?
$DC exec -T waf test ! -e /tmp/pwned; ok "A1: no command executed in the engine" $?
c "sites keep working after rollback"   200 "$U/"
c "attacks still blocked after rollback" 403 "$SQLI"
$DC exec -T backend sh -c 'mkdir -p /data/lists/geo/cc && echo 192.0.2.0/25 > /data/lists/geo/cc/XA.txt && echo 192.0.2.128/25 > /data/lists/geo/cc/XB.txt && for l in tor vpn datacenter crawlers relay; do echo 198.51.100.0/24 > /data/lists/$l.txt; done; cat > /data/openwaf.yml' < kitchen-sink.yml
ow apply >/dev/null; ok "kitchen-sink config (every feature) passes httpd -t and reloads" $?
c "custom rule active"                  403 -H "X-Custom: block" "$U/"
c "per-site paranoia 3: normal page 200" 200 "$U/"
c "per-site paranoia 3: attack blocked with deny_status 406" 406 "$SQLI"
$DC exec -T backend sh -c 'cat > /data/openwaf.yml' < openwaf.yml
ow apply >/dev/null; ok "back to the e2e config" $?
ow test >/dev/null; ok "canary: openwaf test (attack through Traefik blocked)" $?
echo "== security regressions (review findings)"
$DC exec -T backend sh -c 'cat > /data/openwaf.yml' < security.yml
ow apply >/dev/null; ok "security config applied (global monitor, app.localhost block, /admin/ only from 192.0.2.0/24)" $?
ch "A2: trailing-dot Host is routed by Traefik"           200 app.localhost. "$U/"
ch "A2: trailing-dot Host on a block site: SQLi blocked"  403 app.localhost. "$SQLI"
ch "A2: Host with port + trailing dot: SQLi blocked"      403 app.localhost.:8000 "$SQLI"
ch "A2: trailing-dot Host on an access-rule site: /admin/ denied" 403 app.localhost. "$U/admin/"
ch "access rule: /admin/ denied"                          403 app.localhost "$U/admin/"
ch "access rule: other paths allowed"                     200 app.localhost "$U/public/"
ch "A3: percent-encoded path /%61dmin/ denied"            403 app.localhost --path-as-is "$U/%61dmin/"
ch "A3: double slash //admin/ denied"                     403 app.localhost --path-as-is "$U//admin/"
ch "A3: dot segments /x/../admin/ denied"                 403 app.localhost --path-as-is "$U/x/../admin/"
ch "A3: /admin/../admin/ denied"                          403 app.localhost --path-as-is "$U/admin/../admin/"
ch "A3: upper case /ADMIN/ denied"                        403 app.localhost "$U/ADMIN/"
$DC exec -T backend sh -c 'cat > /data/openwaf.yml' < openwaf.yml
ow apply >/dev/null; ok "back to the e2e config" $?
api() { $DC exec -T backend python -c "import sys,urllib.request as u
r=u.Request('http://127.0.0.1:8080'+sys.argv[1], headers={'Authorization': 'Bearer '+sys.argv[2]} if sys.argv[2] else {})
try: print(u.urlopen(r).status)
except Exception as e: print(getattr(e, 'code', e))" "$1" "${2:-}"; }
[ "$(api /api/status)" = 401 ]; ok "REST API without token -> 401" $?
[ "$(api /api/status e2e-test-token-not-a-secret)" = 200 ]; ok "REST API with token -> 200" $?
$DC exec -T backend python - < mcp_smoke.py; ok "MCP over stdio: tools, annotations, calls" $?
ow audit | grep -q '"command": "custom-rules set"'; ok "audit trail records changes" $?

echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
