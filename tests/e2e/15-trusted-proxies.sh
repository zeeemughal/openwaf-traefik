#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Sites behind a CDN or another proxy: with trustedProxies, the plugin takes the visitor address from X-Forwarded-For
# only through trusted proxies and sets X-Real-Ip to it - the engine logs it and the app (whoami) receives it. From
# any other address, forwarded headers are ignored: the visitor is the peer. dynamic/proxied.yml, entrypoint proxied.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
P=proxied.localhost
VISITOR=203.0.113.7   # documentation addresses (RFC 5737)
FORGED=192.0.2.9

app_real_ip() { # whoami's echo of X-Real-Ip (stdin)
  tr -d '\r' | sed -n 's/^X-Real-Ip: //p' | head -1
}
from_proxy() { # PATH [XFF] - whoami's answer through the proxied entrypoint, sent by the neighbour container (the "proxy")
  local xff=()
  [ -n "${2:-}" ] && xff=(--header "X-Forwarded-For: $2")
  dc exec -T neighbour wget -q -T 5 -O - --header "Host: $P" ${xff[@]+"${xff[@]}"} --header "X-Real-Ip: $FORGED" \
    "http://traefik:84$1" 2>/dev/null
}

echo "== sites behind a CDN or another proxy (trustedProxies)"
proxy_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q neighbour)")
sed -i.bak "s#192\.0\.2\.254/32#$proxy_ip/32#" run/dynamic/proxied.yml && rm -f run/dynamic/proxied.yml.bak
seen=""
for _ in $(seq 1 20); do # Traefik reloads the dynamic configuration
  seen=$(from_proxy / "198.51.100.200, $VISITOR, 198.51.100.1" | app_real_ip)
  [ "$seen" = "$VISITOR" ] && break
  sleep 1
done
check "through the trusted proxy: the app gets the visitor ($seen), not the forged X-Real-Ip or an entry left of it" \
  test "$seen" = "$VISITOR"
m="tpvisitor$RANDOM"
from_proxy "/?$m=1%27%20OR%201=1--" "198.51.100.200, $VISITOR, 198.51.100.1" >/dev/null
sleep 1
check "through the trusted proxy: the engine logs the visitor" test "$(audit_ip "$m")" = "$VISITOR"
seen=$(from_proxy / | app_real_ip)
check "through the trusted proxy without X-Forwarded-For: the proxy ($seen)" test "$seen" = "$proxy_ip"

# from this host (the Docker gateway, not trusted): forged headers are ignored
seen=$(curl -s -H "Host: $P" -H "X-Forwarded-For: $VISITOR" -H "X-Real-Ip: $FORGED" http://127.0.0.1:8004/ | app_real_ip)
m="tppeer$RANDOM"
curl -s -o /dev/null -H "Host: $P" -H "X-Forwarded-For: $VISITOR" -H "X-Real-Ip: $FORGED" \
  "http://127.0.0.1:8004/?$m=1%27%20OR%201=1--"
sleep 1
logged=$(audit_ip "$m")
check "from an untrusted address: the app and the engine get the peer ($seen, logged $logged), not the forged headers" \
  test -n "$seen" -a "$seen" = "$logged" -a "$seen" != "$VISITOR" -a "$seen" != "$FORGED" -a "$seen" != "$proxy_ip"
