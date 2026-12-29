#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Sites behind a CDN or another proxy: with trustedProxies, the plugin takes the visitor address from X-Forwarded-For
# only through trusted proxies and sets X-Real-Ip to it - the engine logs it and the app (whoami) receives it. From
# any other address, forwarded headers are ignored: the visitor is the peer. dynamic/proxied.yml; entrypoints proxied
# (forwarded headers kept from everyone: the plugin alone decides) and cdn (forwardedHeaders.trustedIPs, as documented).
# The neighbour container (172.30.250.10) is the proxy.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
P=proxied.localhost
PROXY=172.30.250.10
VISITOR=203.0.113.7   # documentation addresses (RFC 5737)
FORGED=192.0.2.9
ATTACK="1%27%20OR%201=1--"

app_real_ip() { # whoami's echo of X-Real-Ip (stdin)
  tr -d '\r' | sed -n 's/^X-Real-Ip: //p' | head -1
}
from_proxy() { # PORT PATH [XFF [WGET_ARGS...]] - whoami's answer through Traefik's entrypoint PORT, sent by the proxy
  local port=$1 path=$2 xff=()
  [ -n "${3:-}" ] && xff=(--header "X-Forwarded-For: $3")
  shift 3 2>/dev/null || shift $#
  dc exec -T neighbour wget -q -T 5 -O - --header "Host: $P" ${xff[@]+"${xff[@]}"} --header "X-Real-Ip: $FORGED" \
    "$@" "http://traefik:$port$path" 2>/dev/null
}

echo "== sites behind a CDN or another proxy (trustedProxies)"
check "the proxy has its fixed address $PROXY" test "$(docker inspect -f \
  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q neighbour)")" = "$PROXY"

seen=$(from_proxy 84 / "198.51.100.200, $VISITOR, 198.51.100.1" | app_real_ip)
check "through the trusted proxy: the app gets the visitor ($seen), not the forged X-Real-Ip or an entry left of it" \
  test "$seen" = "$VISITOR"
m="tpvisitor$RANDOM"
from_proxy 84 "/?$m=$ATTACK" "198.51.100.200, $VISITOR, 198.51.100.1" >/dev/null
sleep 1
check "through the trusted proxy: the engine logs the visitor" test "$(audit_ip "$m")" = "$VISITOR"
seen=$(from_proxy 84 / | app_real_ip)
check "through the trusted proxy without X-Forwarded-For: the proxy ($seen)" test "$seen" = "$PROXY"

# from this host (the Docker gateway, not trusted): forged headers are ignored
seen=$(curl -s -H "Host: $P" -H "X-Forwarded-For: $VISITOR" -H "X-Real-Ip: $FORGED" http://127.0.0.1:8004/ | app_real_ip)
m="tppeer$RANDOM"
curl -s -o /dev/null -H "Host: $P" -H "X-Forwarded-For: $VISITOR" -H "X-Real-Ip: $FORGED" \
  "http://127.0.0.1:8004/?$m=$ATTACK"
sleep 1
logged=$(audit_ip "$m")
check "from an untrusted address: the app and the engine get the peer ($seen, logged $logged), not the forged headers" \
  test -n "$seen" -a "$seen" = "$logged" -a "$seen" != "$VISITOR" -a "$seen" != "$FORGED" -a "$seen" != "$PROXY"

echo "== ... with forwardedHeaders.trustedIPs on the entrypoint (the documented setup)"
seen=$(from_proxy 85 / "$VISITOR" --header "Connection: X-Real-Ip" | app_real_ip)
check "trusted by Traefik and the plugin: the app gets the visitor ($seen), also with Connection: X-Real-Ip" \
  test "$seen" = "$VISITOR"
m="tpcdn$RANDOM"
from_proxy 85 "/?$m=$ATTACK" "$VISITOR" --header "Connection: X-Real-Ip" >/dev/null
sleep 1
check "trusted by Traefik and the plugin: the engine logs the visitor" test "$(audit_ip "$m")" = "$VISITOR"
# this host (the gateway) is in the plugin's range here, but not in Traefik's: Traefik removes its X-Forwarded-For
# Asserted as "neither the visitor nor the forged value", not "== the gateway": the source address of a request to a
# published port depends on Docker's port mapping (gateway, docker-proxy, NAT), so it is shown for reference only.
gateway=$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' openwaf-e2e_default)
seen=$(curl -s -H "Host: $P" -H "X-Forwarded-For: $VISITOR" -H "X-Real-Ip: $FORGED" http://127.0.0.1:8005/ | app_real_ip)
check "not trusted by Traefik: X-Forwarded-For removed, the app gets the peer ($seen, gateway $gateway)" \
  test -n "$seen" -a "$seen" != "$VISITOR" -a "$seen" != "$FORGED"
