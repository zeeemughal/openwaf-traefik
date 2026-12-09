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
  $DC up -d --quiet-pull >/dev/null 2>&1 || { echo "compose up failed"; $DC logs; exit 1; }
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

echo "== RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
