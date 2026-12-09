#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Plugin + engine: blocking, uploads, websocket bypass regression, real client IP, engine unavailable.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
H=app.localhost

echo "== blocking"
expect "normal page"                 200 $H "$U/"
expect "SQLi in URL"                 403 $H "$U/$SQLI_QS"
expect "XSS in URL"                  403 $H "$U/?q=%3Cscript%3Ealert(1)%3C/script%3E"
expect "path traversal"              403 $H "$U/?f=../../../../etc/passwd"
expect "SQLi in POST form body"      403 $H -X POST --data-urlencode "user=admin' OR '1'='1' --" "$U/login"
expect "XSS in POST JSON body"       403 $H -X POST -H 'Content-Type: application/json' --data '{"comment":"<script>alert(document.cookie)</script>"}' "$U/api/comments"
expect "normal POST form"            200 $H -X POST --data "name=John&city=Lahore" "$U/contact"
expect "normal POST JSON"            200 $H -X POST -H 'Content-Type: application/json' --data '{"name":"John","items":[1,2,3]}' "$U/api/order"
expect "scanner User-Agent"          403 $H -A "Nikto/2.5.0" "$U/"
# deterministic, harmless payloads (random bytes occasionally matched a CRS rule -> flaky 403)
yes 'openwaf e2e upload payload 0123456789' | head -c 5000000 > run/5mb.bin
yes 'openwaf e2e upload payload 0123456789' | head -c 12000000 > run/12mb.bin
expect "5 MB upload (curl sends Expect)" 200 $H -X POST -F "file=@run/5mb.bin" "$U/upload"
expect "12 MB upload capped"         413 $H -X POST -F "file=@run/12mb.bin" "$U/upload"
expect "bare entrypoint (no WAF)"    200 $H "$BARE/$SQLI_QS"

echo "== websocket bypass regression (madebymode#25 / acouvreur#30)"
expect "SQLi GET + Upgrade: websocket"   403 $H -H "Upgrade: websocket" "$U/$SQLI_QS"
expect "SQLi POST + Upgrade: websocket"  403 $H -H "Upgrade: websocket" -X POST --data-urlencode "user=admin' OR '1'='1' --" "$U/login"
WS=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -m 3)
expect "real websocket handshake"        101 $H "${WS[@]}" "$U/echo"
expect "websocket handshake with attack" 403 $H "${WS[@]}" "$U/echo$SQLI_QS"

echo "== real client IP (spoofed headers ignored, not Traefik's IP)"
curl -s -o /dev/null -H "Host: $H" -H "X-Forwarded-For: 203.0.113.66" -H "X-Real-Ip: 198.51.100.77" "$U/?spoofcheck=1%27%20OR%201=1--"
sleep 1
traefik_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q traefik)")
seen=$(audit_ip spoofcheck)
check "WAF saw client IP $seen (Traefik is $traefik_ip)" \
  test -n "$seen" -a "$seen" != 203.0.113.66 -a "$seen" != 198.51.100.77 -a "$seen" != "$traefik_ip"

echo "== WAF unavailable"
dc stop waf >/dev/null 2>&1
expect "WAF down, failOpen=false -> 502" 502 $H "$U/"
sed -i.bak 's/failOpen: false/failOpen: true/' run/dynamic/waf.yml && rm -f run/dynamic/waf.yml.bak
sleep 4
expect "WAF down, failOpen=true -> online (hot reload)" 200 $H "$U/"
sed -i.bak 's/failOpen: true/failOpen: false/' run/dynamic/waf.yml && rm -f run/dynamic/waf.yml.bak
dc start waf >/dev/null 2>&1
for _ in $(seq 1 30); do
  [ "$(http_code -H "Host: $H" "$U/?id=1%27%20OR%201=1--")" = 403 ] && break
  sleep 2
done
expect "WAF back -> attacks blocked again" 403 $H "$U/?id=1%27%20UNION%20SELECT%20password--"
