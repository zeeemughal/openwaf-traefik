#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# App scoping through the real stack: seeded fuzz of hosts / paths / entrypoints - the settings the engine applies are
# never looser than those of the app whose router Traefik picked, and equal the model (fuzz_scoping.py).
# FUZZ_SEED / FUZZ_COUNT: the random part (CI: a fixed seed and count; locally: thousands).
# shellcheck source-path=SCRIPTDIR
. ./lib.sh

fuzz() { # SEED COUNT [--fixed]
  dc exec -T backend python - "$@" < fuzz_scoping.py > "run/fuzz-$1.json"
}
plan_hosts() { ow --json app list | jq -r '[.plan.hosts[] | "\(.host) \(.ambiguous != "")"] | sort | join(" ")'; }

echo "== apps: scoping through Traefik (fuzz)"
backend_config scoping.yml
check "app list reads the routers (snapshot)" ow app list
check "apply with the app plan" ow apply
# the second host of s3's OR rule shares the `fuzz` service with every app: a conflict (strictest), in the plan too
want="rv1.rv.localhost false rv2.rv.localhost false rv5.rv.localhost true rv6.rv.localhost true \
rv7.rv.localhost true rv8.rv.localhost true rv9a.rv.localhost false rv9b.rv.localhost false s1.fuzz.localhost false \
s2.fuzz.localhost false s3-long-second-name-for-priority.fuzz.localhost false s3.fuzz.localhost false \
s4.fuzz.localhost true"
got=$(plan_hosts)
result "plan: hosts; s4 (priority), rv5 (stripPrefix), rv6/rv7 (HostRegexp), rv8 (same priority) ambiguous" "$([ "$got" = "$want" ] && echo 0 || echo 1)" "$got"
[ "$got" = "$want" ] || ow --json app list | jq -c '.plan.hosts[] | {host, ambiguous}'

check "fixed cases + seeded fuzz (seed ${FUZZ_SEED:-4242}, ${FUZZ_COUNT:-300} requests): never looser, engine = model" \
  fuzz "${FUZZ_SEED:-4242}" "${FUZZ_COUNT:-300}" --fixed
jq -c '{requests, routed, skipped, engine_off, violations: (.violations | length),
  model_mismatches: (.model_mismatches | length)}' "run/fuzz-${FUZZ_SEED:-4242}.json" 2>/dev/null
expect "an app in block mode blocks (s1 /api, SQLi)"   403 s1.fuzz.localhost "$U/api/x$SQLI_QS"
without_rv7() { # R2: rv7's catch-all removed: the off app must switch the engine off for real (engine_off > 0)
  sed '/rv7-/d' dynamic/scoping.yml > run/dynamic/scoping.yml
  local _
  for _ in $(seq 1 20); do
    dc exec -T traefik wget -qO- http://127.0.0.1:8080/api/http/routers | grep -q 'rv7-catch' || break
    sleep 1
  done
  if ! ow app list >/dev/null || ! ow apply >/dev/null; then
    return 1
  fi
  ow --json app list | jq -c '{source: .plan.source, hosts: [.plan.hosts[] | select(.host | test("^s[13]\\."))
    | {host, ambiguous, prefixes: [.prefixes[] | {path, mode: .settings.mode, p: .settings.paranoia}]}]}'
  dc exec -T backend python -c 'import json; d = json.load(open("/data/state/apps-plan.json"))
print(d["source"], [(h["host"], [(p["path"], p["settings"]["mode"]) for p in h["prefixes"]]) for h in d["hosts"]
       if h["host"].startswith("s1.")])'
  dc exec -T backend python - "$((${FUZZ_SEED:-4242} + 1))" "${FUZZ_COUNT:-300}" --fixed --no-rv7 --min-off 1 \
    < fuzz_scoping.py > "run/fuzz-no-rv7.json"
  local rc=$?
  cp dynamic/scoping.yml run/dynamic/scoping.yml
  for _ in $(seq 1 20); do
    dc exec -T traefik wget -qO- http://127.0.0.1:8080/api/http/routers | grep -q 'rv7-catch' && break
    sleep 1
  done
  ow app list >/dev/null && ow apply >/dev/null
  return $rc
}
check "fuzz without rv7: never looser, engine = model, and the off app switches the engine off" without_rv7
jq -c '{requests, routed, engine_off, violations: (.violations | length), model_mismatches: (.model_mismatches |
  length)}' run/fuzz-no-rv7.json 2>/dev/null
jq -c '.violations[:4][] | {host, path, entrypoint, status, picked, engine, route, looser}' run/fuzz-no-rv7.json \
  2>/dev/null
engine_mode() { # HOST PATH [CURL_ARGS...] - the mode the engine applied to a request the app answered (200):
  # off (the probe rule 1000 never ran), monitor or block; "error" when the request did not reach the app
  local host=$1 path=$2 marker="em$RANDOM$RANDOM" code line
  shift 2
  code=$(http_code -H "Host: $host" "$@" "$U$path?em=$marker")
  [ "$code" = 200 ] || { echo "error $code"; return; }
  sleep 1
  line=$(grep -a "em=$marker" run/logs/audit.log | grep -a "scoping probe" | tail -1)
  if [ -z "$line" ]; then echo off; elif grep -q 'm=1' <<< "$line"; then echo monitor; else echo block; fi
}
check "an app in monitor mode: the engine monitors (s1 /)" test "$(engine_mode s1.fuzz.localhost /x)" = monitor
check "an app switched off: the engine is off (s1 /api/admin)" test "$(engine_mode s1.fuzz.localhost /api/admin)" = off
# Traefik cleans //api/admin to /api/admin and routes it to the admin app (off): the engine follows
check "s1 //api/admin: cleaned by Traefik -> admin (off)" \
  test "$(engine_mode s1.fuzz.localhost //api/admin --path-as-is)" = off
expect "ambiguous host s4: the strictest (block)"       403 s4.fuzz.localhost "$U/x$SQLI_QS"
https_code() { # HOST PATH - HTTPS status with the host's SNI
  curl -sk -o /dev/null -w '%{http_code}' --resolve "$1:8443:127.0.0.1" "https://$1:8443$2"
}
check "F1: HTTPS /pub goes to the TLS root (block p4): SQLi 403" test "$(https_code rv1.rv.localhost "/pub/x$SQLI_QS")" = 403
expect "F3: stripPrefix before a router WAF: /api/x -> the strictest"     403 rv5.rv.localhost "$BARE/api/x$SQLI_QS"
expect "F3: ... and /api/api/x"                                          403 rv5.rv.localhost "$BARE/api/api/x$SQLI_QS"
expect "F13: an automatic member of a block app (fresh plan)"            403 rv9b.rv.localhost "$U/x$SQLI_QS"
applied_source() { dc exec -T backend python -c 'import json; print(json.load(open("/data/state/apps-plan.json"))["source"])'; }
stale_member_strict() { # the snapshot made older than the grace period: last-known members stay strict (F13)
  local _ code
  for _ in 1 2 3; do # the backend's own 30 s refresh may renew the snapshot in between: try again
    if ! dc exec -T backend python -c 'import json; p = "/data/state/traefik-snapshot.json"; d = json.load(open(p))
d["time"] -= 3600; json.dump(d, open(p, "w"))' || ! ow apply >/dev/null 2>&1; then
      continue
    fi
    [ "$(applied_source)" = anchors ] || continue
    code=$(http_code -H "Host: rv9b.rv.localhost" "$U/x$SQLI_QS")
    [ "$(applied_source)" = anchors ] || continue
    [ "$code" = 403 ] && return 0
    echo "rv9b got $code with a stale snapshot"
    return 1
  done
  return 1
}
check "F13: stale snapshot - an automatic member keeps its app's block mode" stale_member_strict
router_gone_when_stopped() { # F5's premise: Traefik's docker provider drops a stopped container's routers
  dc stop app >/dev/null 2>&1 || return 1
  local _ gone=1
  for _ in $(seq 1 15); do
    if ! dc exec -T traefik wget -qO- http://127.0.0.1:8080/api/http/routers | grep -q '"name":"app@docker"'; then
      gone=0
      break
    fi
    sleep 1
  done
  dc start app >/dev/null 2>&1
  for _ in $(seq 1 30); do [ "$(http_code -H 'Host: app.localhost' "$U/")" = 200 ] && break; sleep 1; done
  return $gone
}
check "F5 premise: a stopped docker container's router leaves Traefik's API" router_gone_when_stopped
backend_config openwaf.yml
check "back to the base config" ow apply
