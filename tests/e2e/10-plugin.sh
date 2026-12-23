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
# an encoded slash in a path never reaches a rule or an app: the engine refuses it (404), so path rules written
# for "/" cannot be evaded with %2F (the web UI's API keeps "/" values out of its paths for this reason)
expect "%2F in a path: refused before the rules (404)"           404 $H "$U/files/a%2Fb"
expect "the custom-rules guide's /old-admin/ example with %2F (404)" 404 $H "$U/old-admin%2Fx"
# deterministic, harmless payloads (random bytes occasionally matched a CRS rule -> flaky 403)
yes 'openwaf e2e upload payload 0123456789' | head -c 5000000 > run/5mb.bin
yes 'openwaf e2e upload payload 0123456789' | head -c 12000000 > run/12mb.bin
expect "5 MB upload (curl sends Expect)" 200 $H -X POST -F "file=@run/5mb.bin" "$U/upload"
expect "12 MB upload capped"         413 $H -X POST -F "file=@run/12mb.bin" "$U/upload"
expect "bare entrypoint (no WAF)"    200 $H "$BARE/$SQLI_QS"
allow_server() { dc exec -T neighbour wget -q -S -O /dev/null http://allow/ 2>&1 | tr -d '\r' | sed -n 's/^ *Server: //p'; }
check "the allow container (on the Traefik network) names no nginx version: Server: $(allow_server)" \
  test "$(allow_server)" = nginx

echo "== request body limits (the engine image's defaults: 128 KiB for bodies without files; plugin: 10 MiB)"
json_body() { # BYTES FILE - a JSON document of exactly BYTES bytes with a few keys (an article / editor save)
  python3 -c 'import json, sys
n = int(sys.argv[1]); words = "an ordinary article with nothing special in it "
doc = {"title": "e2e", "content": ""}
doc["content"] = (words * (n // len(words) + 1))[: n - len(json.dumps(doc))]
open(sys.argv[2], "w").write(json.dumps(doc))' "$1" "$2"
}
json_body 131072 run/128k.json
json_body 131073 run/128k-plus-1.json
json_body 300000 run/300k.json
JSON=(-X POST -H "Content-Type: application/json")
expect "JSON of exactly 128 KiB (the no-files limit)" 200 $H "${JSON[@]}" --data-binary @run/128k.json "$U/api/save"
expect "JSON of 128 KiB + 1 byte: 413 from the engine" 413 $H "${JSON[@]}" --data-binary @run/128k-plus-1.json "$U/api/save"
# KNOWN LIMITATION (until the body handling is designed): a 300 KB JSON is refused, not inspected in part
expect "300 KB JSON: 413 today (known limitation)" 413 $H "${JSON[@]}" --data-binary @run/300k.json "$U/api/save"
expect "a 5 MB file (multipart) is above the no-files limit: fine" 200 $H -X POST -F "file=@run/5mb.bin" "$U/upload"
python3 -c 'import json; json.dump({"pad": "x" * 100000, "q": "<script>alert(document.cookie)</script>"}, open("run/attack.json", "w"))'
expect "an attack in a 100 KB JSON body is blocked" 403 $H "${JSON[@]}" --data-binary @run/attack.json "$U/api/save"

echo "== WebSocket and server-sent events through the plugin (jmalloc/echo-server)"
check "WebSocket: handshake 101, messages echo both ways" \
  python3 ws_echo.py 127.0.0.1 8000 echo.localhost /socket "hello openwaf" "a second message"
# after the upgrade the connection is the app's: WebSocket frames are not inspected (only the handshake is)
check "WebSocket frames after the upgrade are not inspected (documented)" \
  python3 ws_echo.py 127.0.0.1 8000 echo.localhost /socket "1' UNION SELECT password FROM users--"
expect "a WebSocket handshake with an attack is blocked" 403 echo.localhost -H "Connection: Upgrade" \
  -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -m 3 \
  "$U/socket$SQLI_QS"
sse_streams() { # the first events arrive while the stream is still open (not buffered until it ends)
  local out
  out=$(curl -s -N -m 3 -H "Host: echo.localhost" http://127.0.0.1:8002/.sse)
  [ "$(grep -c '^event:' <<< "$out")" -ge 2 ]
}
check "server-sent events stream through the plugin" sse_streams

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
sed -i.bak '/^    waf:$/,/^    waf-nokey:$/s/failOpen: false/failOpen: true/' run/dynamic/waf.yml && rm -f run/dynamic/waf.yml.bak  # waf@file only
sleep 4
expect "WAF down, failOpen=true -> online (hot reload)" 200 $H "$U/"
sed -i.bak '/^    waf:$/,/^    waf-nokey:$/s/failOpen: true/failOpen: false/' run/dynamic/waf.yml && rm -f run/dynamic/waf.yml.bak
dc start waf >/dev/null 2>&1
for _ in $(seq 1 30); do
  [ "$(http_code -H "Host: $H" "$U/?id=1%27%20OR%201=1--")" = 403 ] && break
  sleep 2
done
expect "WAF back -> attacks blocked again" 403 $H "$U/?id=1%27%20UNION%20SELECT%20password--"
