#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Rate limits under concurrent requests, in each counter collection (resource, session, user): through Traefik, and
# at the engine (rate_engine.py, in the engine's network namespace: held-open requests, many client addresses).
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
A=app.localhost
COLLECTIONS="resource session user"

echo "== rate limits: concurrent requests (each collection)"
{ echo "mode: block"; echo "sites: {app.localhost: {mode: block}}"; echo "rate_limits:"
  for c in $COLLECTIONS; do
    # through Traefik (this host's address)
    echo "  - {name: t-$c-count, limit: 40, window: 120, path: /rlt-$c/p/, collection: $c}"
    echo "  - {name: t-$c-ban, limit: 3, window: 10, penalty: 15, path: /rlt-$c/b/, collection: $c}"
    # at the engine (rate_engine.py)
    echo "  - {name: x-$c-p, limit: 40, window: 120, path: /rlx-$c/p/, collection: $c}"
    echo "  - {name: x-$c-a, limit: 1000, window: 120, path: /rlx-$c/a/, collection: $c}"
    echo "  - {name: x-$c-b, limit: 5, window: 120, penalty: 600, path: /rlx-$c/b/, collection: $c}"
    echo "  - {name: x-$c-w, limit: 5, window: 10, path: /rlx-$c/w/, collection: $c}"
    echo "  - {name: x-$c-f, limit: 1, window: 120, penalty: 600, path: /rlx-$c/f/, collection: $c}"
    echo "  - {name: x-$c-v, limit: 2, window: 10, penalty: 30, path: /rlx-$c/v/, collection: $c}"
    echo "  - {name: x-$c-k, limit: 15, window: 10, path: /rlx-$c/k/, collection: $c}"
  done
} > run/concurrency.yml
backend_config run/concurrency.yml
before_errors=$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")
check "27 rate limits, 9 per collection, applied" ow apply
check "the resource collection is opened with setrsc (parallel updates are merged)" \
  sh -c "grep -q 'setrsc:rl:%{REMOTE_ADDR}' run/rules/openwaf-before.conf && ! grep -q 'initcol:resource' run/rules/openwaf-before.conf"

burst() { # N PATH - N requests at the same time (no request is held open)
  seq 1 "$1" | xargs -P "$1" -I{} curl -s -o /dev/null -w '%{http_code}\n' -H "Host: $A" "$U$2?n={}"
}
allowed_before_429() { # PATH - sequential requests answered 200 before the first 429 (at most 60)
  local i
  for i in $(seq 0 59); do
    [ "$(http_code -H "Host: $A" "$U$1")" = 429 ] && { echo "$i"; return; }
  done
  echo 60
}
status_retry() { # PATH - "STATUS RETRY-AFTER"
  curl -s -D - -o /dev/null -H "Host: $A" "$U$1" | tr -d '\r' |
    awk -F': ' 'NR==1{s=$0; sub(/^HTTP\/[0-9.]+ /,"",s); sub(/ .*/,"",s)} tolower($1)=="retry-after"{r=$2} END{print s, r}'
}
# every request the engine answered is counted: 30 at once on a limit of 40 leave 10. A request the plugin got no
# answer for in time (a busy test machine) may or may not have been counted: then 10 up to 40 - answered
for c in $COLLECTIONS; do
  codes=$(burst 30 "/rlt-$c/p/x" | sort | uniq -c | awk '{printf " %s x %s", $1, $2}')
  answered=$(sed -n 's/.* \([0-9]*\) x 200.*/\1/p' <<< "$codes")
  k=$(allowed_before_429 "/rlt-$c/p/x")
  check "$c, through Traefik: concurrent requests are all counted (burst:$codes; limit 40: 10 more allowed, got $k)" \
    test "$k" -ge 10 -a "$k" -le $((40 - ${answered:-0})) -a "${answered:-0}" -ge 20
done
# a burst on a ban rule (limit 3, window 10 s, penalty 15 s): how many of the burst are refused depends on timing
# (requests that run at the same time read the same counter); the client must be banned right after it
for c in $COLLECTIONS; do
  refused=$(burst 30 "/rlt-$c/b/x" | grep -c 429)
  read -r st ra <<< "$(status_retry "/rlt-$c/b/x")"
  check "$c, through Traefik: burst of 30 on a limit of 3 ($refused refused), then banned: $st, Retry-After $ra" \
    test "$st" = 429 -a "${ra:-0}" -ge 13 -a "${ra:-99}" -le 15
done
# the client stays silent until shortly before the window ends, then keeps sending every 4 s for longer than the
# window and the penalty: every request is refused (each one sets the ban's end to 15 s from then), then it stays
# silent for longer than the penalty and is released
sleep 7
bad=""
for t in 7 11 15 19 23; do
  for c in $COLLECTIONS; do
    read -r st ra <<< "$(status_retry "/rlt-$c/b/x")"
    [ "$st" = 429 ] && [ "${ra:-0}" -ge 13 ] || bad="$bad $c@${t}s:$st/$ra"
  done
  sleep 4
done
check "a silent client is still blocked before the window ends; a client that keeps sending stays banned (sliding)${bad:+ - not:$bad}" \
  test -z "$bad"
sleep 13
released=""
for c in $COLLECTIONS; do released="$released $(http_code -H "Host: $A" "$U/rlt-$c/b/x")"; done
check "released after the penalty without requests:$released" test "$released" = " 200 200 200"

echo "== rate limits: concurrent requests at the engine (held-open requests, window boundaries, simultaneous first hits)"
engine_out=$(docker run --rm --network "container:$(dc ps -q waf)" -v "$PWD/rate_engine.py:/rate_engine.py:ro" \
  --entrypoint python3 "$(docker inspect --format '{{.Config.Image}}' "$(dc ps -q backend)")" /rate_engine.py 2>&1)
while IFS= read -r line; do
  case $line in
    "PASS "*) result "engine: ${line#PASS }" 0 ;;
    "FAIL "*) result "engine: ${line#FAIL }" 1 ;;
    "INFO "*) echo "   ${line#INFO }" ;;
    "{"*) echo "   measured: $line" ;;
    *) [ -n "$line" ] && result "engine: unexpected output" 1 "$line" ;;
  esac
done <<< "$engine_out"
check "the engine checks ran" grep -q '^PASS ' <<< "$engine_out"
check "no per-IP record was too large to store" \
  test "$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")" = "$before_errors"
backend_config openwaf.yml
check "back to the e2e config" ow apply
