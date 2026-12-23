#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Per-app settings from Docker labels (both middleware orders, admin locks, spoofed headers) and rate limits.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
A=app.localhost
MON=monitor.localhost
L=labels.localhost
X=excl.localhost
PL=pl.localhost
ST=static.localhost
# 13 quotes in one parameter: CRS 942430 (paranoia level 2) - 200 at paranoia 1, 403 at paranoia 2
PL2_QS="?q=a%27b%27c%27d%27e%27f%27g%27h%27i%27j%27k%27l%27m%27n"

engine_calls() { # MARKER - requests with MARKER the engine allowed (its allow backend logs them)
  sleep 1
  dc logs allow 2>/dev/null | grep -c -- "$1"
}
no_spoofed_header_reaches_app() { # whoami echoes the request headers it received
  local echo
  echo=$(curl -s -H "Host: $A" -H "X-OpenWAF-Mode: off" -H "X-OpenWAF-Exclude: ,942100," "$U/")
  grep -q "^Host: $A" <<< "$echo" && ! grep -qi "^X-Openwaf-" <<< "$echo"
}
sites_show() { ow sites | grep -q -- "$1"; }
static_engine_calls() { # engine calls for a static file on static.localhost, after one request that teaches the
  local m="st-$RANDOM" # plugin whether the engine allows relaxing settings (X-OpenWAF-Labels-Relax)
  http_code -H "Host: $ST" "$BARE/" >/dev/null
  http_code -H "Host: $ST" "$BARE/$m.css" >/dev/null
  engine_calls "$m"
}
from_traefik() { # HOST PATH - HTTP status of a request sent from inside the Traefik container (another client IP)
  dc exec -T traefik wget -q -S -O /dev/null --header "Host: $1" "http://127.0.0.1:80$2" 2>&1 |
    grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}

echo "== per-app settings (Docker labels): settings instance first, then the inspecting instance"
backend_config labels.yml
check "labels policy applied (stricter_only: false, exclude_rules: [913100])" ow apply
expect "label mode=monitor: SQLi let through"          200 $L "$BARE/$SQLI_QS"
m="lbl1-$RANDOM"
expect "label site: normal page"                        200 $L "$BARE/?$m=1"
check "one engine call for the request" test "$(engine_calls "$m")" = 1
expect "label excludeRules=913100: scanner UA allowed"  200 $X -A "Nikto/2.5.0" "$BARE/"
expect "label excludeRules: other attacks still blocked" 403 $X "$BARE/$SQLI_QS"
expect "paranoia 1 site: CRS 942430 (PL2) not active"   200 $A "$U/$PL2_QS"
expect "label paranoia=2: CRS 942430 blocks"            403 $PL "$BARE/$PL2_QS"
check "label skipStaticFiles with the engine's consent: static file skips the engine" \
  test "$(static_engine_calls)" = 0

echo "== per-app settings: OpenWAF on the entrypoint, the app's instance after it"
expect "entrypoint inspects with the site's settings: SQLi blocked" 403 $L "$U/$SQLI_QS"
m="lbl2-$RANDOM"
expect "normal page"                                    200 $L "$U/?$m=1"
check "one engine call, never two" test "$(engine_calls "$m")" = 1
check "plugin logged that the app's settings were not applied" \
  sh -c 'docker compose logs traefik 2>&1 | grep -q "\[waf-labels@docker\] per-app settings not applied"'
check "openwaf sites: applied settings (settings instance first)" \
  sites_show "labels from waf-labels@docker: applied mode=monitor paranoia=2 exclude_rules=913100"
check "openwaf sites: ignored settings (entrypoint first)" sites_show "already inspected by waf@file"
# one host, two routers: monitor on bare (labels before the WAF), block on web (the entrypoint WAF first)
check "openwaf sites: one host, routers in different modes -> mixed" \
  sites_show "labels.localhost *mixed (block 1, monitor 1) 2 routers, all inspected"

echo "== per-app settings: only with the engine key (anybody reaching the engine directly, an old plugin)"
backend_config labels.yml
check "labels policy (stricter_only: false) applied" ow apply
to_engine() { # KEY-HEADER... - status of an SQLi with X-OpenWAF-Mode: off sent straight to the engine (no plugin)
  local m="eng-$RANDOM"
  dc exec -T traefik wget -q -S -O /dev/null --header "Host: $A" --header "X-OpenWAF-Mode: off" "$@" \
    "http://waf:8080/?$m=1%27%20UNION%20SELECT%20password%20FROM%20users--" 2>&1 |
    grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}
# every request needs the key now (50-engine-auth.sh): without it the engine refuses it (511), mode=off or not
check "no key: refused (511), X-OpenWAF-Mode: off never applies" test "$(to_engine)" = 511
check "wrong key: refused (511)" test "$(to_engine --header "X-OpenWAF-Key: wrong-key-0123456789abcdefghijklmno")" = 511
check "the right key (positive control): mode=off applies" test "$(to_engine --header "X-OpenWAF-Key: $ENGINE_KEY")" = 200
# review of #13, M1: an app's mode=block is a tightening setting - it applies under the default stricter_only too
tighten() { # MODE - status of an SQLi on the monitor-mode site, straight to the engine, with X-OpenWAF-Mode: MODE
  dc exec -T traefik wget -q -S -O /dev/null --header "Host: $MON" --header "X-OpenWAF-Key: $ENGINE_KEY" \
    ${1:+--header "X-OpenWAF-Mode: $1"} "http://waf:8080/?t=$RANDOM&q=1%27%20UNION%20SELECT%20password%20FROM%20users--" \
    2>&1 | grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}
check "control: the monitor-mode site lets an SQLi through" test "$(tighten)" = 200
check "label mode=block: blocked" test "$(tighten block)" = 403
expect "keyed request through the plugin, blocked (key in the audit log entry?)" 403 $L -A "keycheck" "$U/$SQLI_QS"
key_nowhere() {
  ow collect >/dev/null
  sleep 1
  ! grep -aq "$ENGINE_KEY" run/logs/audit.log &&
    ! dc logs 2>&1 | grep -q "$ENGINE_KEY" &&
    ! dc exec -T backend cat /data/audit-trail.jsonl | grep -q "$ENGINE_KEY" &&
    ! { ow --json logs --action all --hours 1 --limit 500; ow --json status; ow --json sites; ow config; } 2>&1 |
      grep -q "$ENGINE_KEY" &&
    ! for path in /api/status /api/config /api/sites "/api/logs?action=all&hours=1" /api/audit; do
      dc exec -T traefik wget -q -O - --header "Authorization: Bearer $TOKEN" "http://backend:8080$path"
    done 2>&1 | grep -q "$ENGINE_KEY"
}
check "the engine key is in no log, audit trail, event or CLI output" key_nowhere
masked() { # the engine's audit log masks the header (sanitiseRequestHeader); the stored event too
  local uid
  uid=$(grep -a keycheck run/logs/audit.log | tail -1 | jq -r '.transaction.transaction_id // .transaction.id')
  local key='.request.headers | to_entries[] | select(.key | ascii_downcase == "x-openwaf-key") | .value'
  grep -a keycheck run/logs/audit.log | tail -1 | jq -e "$key | test(\"^[*]+\$\")" >/dev/null &&
    ow --json explain "$uid" | jq -e "$key == \"(removed)\"" >/dev/null
}
check "the key header is masked in the audit log and not stored" masked

echo "== per-app settings: spoofed headers and admin locks"
expect "client X-OpenWAF-Mode: off does not switch the WAF off" 403 $A -H "X-OpenWAF-Mode: off" "$U/$SQLI_QS"
expect "client X-OpenWAF-Exclude does not exclude"      403 $A -H "X-OpenWAF-Exclude: ,913100," -A "Nikto/2.5.0" "$U/"
check "X-OpenWAF-* headers from clients never reach the app" no_spoofed_header_reaches_app
check "labels set --stricter-only on" ow labels set --stricter-only on
expect "stricter_only: label mode=monitor ignored"      403 $L "$BARE/$SQLI_QS"
expect "stricter_only: label exclusion ignored"          403 $X -A "Nikto/2.5.0" "$BARE/"
expect "stricter_only: label paranoia=2 (stricter) applies" 403 $PL "$BARE/$PL2_QS"
check "stricter_only: label skipStaticFiles (relaxing) ignored - static file inspected" \
  test "$(static_engine_calls)" = 1
check "labels set --allowed off --stricter-only off" ow labels set --allowed off --stricter-only off
expect "labels not allowed: mode=monitor ignored"        403 $L "$BARE/$SQLI_QS"
expect "labels not allowed: paranoia=2 ignored"          200 $PL "$BARE/$PL2_QS"
check "labels set --allowed on" ow labels set --allowed on
expect "allowed again: mode=monitor applies"             200 $L "$BARE/$SQLI_QS"
check "labels set --exclude-rules ''" ow labels set --exclude-rules ''
expect "exclusion not in labels.exclude_rules: ignored"  403 $X -A "Nikto/2.5.0" "$BARE/"

echo "== rate limits"
backend_config openwaf.yml
check "rate add (3 per 10 s, /rl-e2e/, app.localhost)" \
  ow rate add --name e2e-block --limit 3 --window 10 --site $A --path /rl-e2e/
episode_start=$(date +%s) # the episode's events: from here on, URI /rl-e2e/ (no earlier event of the site counts)
codes=""
for _ in 1 2 3 4 5 6; do codes="$codes $(http_code -H "Host: $A" "$U/rl-e2e/x")"; done
check "3 allowed, then 429:$codes" test "$codes" = " 200 200 200 429 429 429"
retry_after() { curl -s -D - -o /dev/null -H "Host: $1" "$U$2" | tr -d '\r' | awk -F': ' 'tolower($1)=="retry-after"{print $2}'; }
retry=$(retry_after $A /rl-e2e/x)
check "Retry-After = the seconds left in the window, passed on by the plugin ($retry)" \
  test "${retry:-x}" -ge 1 -a "${retry:-99}" -le 10
check "per client IP: another client is not limited" test "$(from_traefik $A /rl-e2e/x)" = 200
expect "other paths are not limited"                    200 $A "$U/other"
expect "static files are not counted"                   200 $A "$U/rl-e2e/a.css"
expect "a ;-suffix is not a static file (Tomcat / Spring path parameter)" 429 $A "$U/rl-e2e/x;.css"
expect "nor a script with a path after it (PATH_INFO)"   429 $A "$U/rl-e2e/x.php/a.css"
expect "the limit is per site"                          200 $MON "$U/rl-e2e/x"
episode_events() { # the stored Rate limit events of this episode (after a collect), one line each
  ow collect >/dev/null
  ow --json logs --site $A --action blocked --hours 1 --limit 500 | jq -r --argjson t "$episode_start" \
    '.[] | select(.category == "Rate limit" and .ts >= $t and (.uri | startswith("/rl-e2e/"))) |
     "\(.ts) \(.rule_id) \(.status) \(.uri)"'
}
# The engine writes an audit log entry after it answered, and the collector stores only what is in the file: poll
# until the episode's event is stored, then once more after the collector's interval (3 s) and a margin - a second
# event of the same episode would be in the log by then. The 429 checks above prove the episode did not restart.
episode_seen=""
for _ in $(seq 1 10); do
  episode_seen=$(episode_events)
  [ -n "$episode_seen" ] && break
  sleep 1
done
sleep 4
episode_seen=$(episode_events)
check "one log event per episode (category Rate limit): $(grep -c . <<< "$episode_seen") - ${episode_seen//$'\n'/; }" \
  test "$(grep -c . <<< "$episode_seen")" = 1
sleep 11
expect "released after the window"                      200 $A "$U/rl-e2e/x"
check "rate add count rule (1 per 10 s, /rl-count/)" \
  ow rate add --name e2e-count --limit 1 --window 10 --path /rl-count/ --action count
codes=""
for _ in 1 2 3; do codes="$codes $(http_code -H "Host: $A" "$U/rl-count/x")"; done
check "count mode never blocks:$codes" test "$codes" = " 200 200 200"
counted() { ow collect >/dev/null; test "$(ow --json logs --action counted --hours 1 | jq length)" -ge 1; }
check "count mode is logged as counted" counted
check "rate add with a penalty (2 per 10 s, 30 s ban)" \
  ow rate add --name e2e-ban --limit 2 --window 10 --penalty 30 --site $A --path /rl-ban/
codes=""
for _ in 1 2 3; do codes="$codes $(http_code -H "Host: $A" "$U/rl-ban/x")"; done
retry=$(retry_after $A /rl-ban/x)
check "penalty: banned:$codes, Retry-After = the ban left ($retry)" \
  test "$codes" = " 200 200 429" -a "${retry:-0}" -ge 25 -a "${retry:-99}" -le 30
sleep 11
expect "penalty: still banned after the window"          429 $A "$U/rl-ban/x"
check "rate add for a burst (3 per 10 s, 30 s ban)" \
  ow rate add --name e2e-burst --limit 3 --window 10 --penalty 30 --site $A --path /rl-burst/
# 20 parallel requests (a brute-forcer does not wait). Requests that run at the same time read the same stored
# counter, so a burst can pass before it is counted (ModSecurity's persistent collections; documented) - but it is
# counted: the next request is refused and the episode is logged, although the counter skipped values
expect "burst: a first request (the counter exists)"     200 $A "$U/rl-burst/x"
seq 1 20 | xargs -P 20 -I{} curl -s -o /dev/null -H "Host: $A" "$U/rl-burst/x?n={}"
expect "burst: the next request is refused"              429 $A "$U/rl-burst/x"
burst_logged() {
  ow collect >/dev/null
  test "$(ow --json logs --site $A --action blocked --hours 1 --limit 500 |
    jq '[.[] | select(.category == "Rate limit" and (.uri | startswith("/rl-burst/")))] | length')" -ge 1
}
check "burst: logged" burst_logged
check "rate del e2e-burst" ow rate del e2e-burst
check "rate del e2e-ban" ow rate del e2e-ban
check "rate preset login" ow rate preset login --site $A
check "rate list shows 3 rules" test "$(ow --json rate list | jq length)" = 3
check "rate del (all)" sh -c 'docker compose exec -T backend openwaf rate del e2e-block >/dev/null &&
  docker compose exec -T backend openwaf rate del e2e-count >/dev/null &&
  docker compose exec -T backend openwaf rate del 0 >/dev/null'
check "back to the e2e config" ow apply

echo "== rate limits: every rule counts one client (per-IP records stay small enough to be stored)"
names() { # N PREFIX - N rule names (any names fit: OpenWAF assigns each rule a counter collection once)
  local i
  for i in $(seq 1 "$1"); do printf '%s-%s ' "$2" "$i"; done
}
rules_yml() { # PATH NAME... - a config with these rules on PATH (limit 2 per 60 s, 600 s ban)
  local path=$1 name
  shift
  { echo "mode: block"; echo "sites: {app.localhost: {mode: block}}"; echo "rate_limits:"
    for name in "$@"; do echo "  - {name: $name, limit: 2, window: 60, path: $path, penalty: 600}"; done
  } > run/many.yml
  backend_config run/many.yml
}
# shellcheck disable=SC2046  # word splitting of the names is intended
rules_yml /rl-many/ $(names 30 "many-$RANDOM")
check "30 rate limits on one path (the maximum) applied" ow apply
before_errors=$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")
codes=""
for _ in 1 2 3 4; do codes="$codes $(from_traefik $A /rl-many/x)"; done
check "all 30 count the same client: 3rd request blocked:$codes" test "$codes" = " 200 200 429 429"
check "no per-IP record was too large to store" \
  test "$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")" = "$before_errors"

echo "== rate limits: all 30 rules replaced; every new rule bans on its own, all at once for one client (#20)"
# The same client as above still holds the 30 counters of the rules just replaced (one ban of 600 s, the rest
# expire with their window). One SDBM record holds about 12 counters: without deleting the removed rules' counters
# the new rules overflow the client's records and stop counting it. Then the worst case: each of the 30 new rules
# (10 per collection) at its ban value - every rule must still ban and every record must still be stored.
# Host echo.localhost: the events stay out of app.localhost's logs (70-body-limits.sh reads those).
{ echo "mode: block"; echo "sites: {app.localhost: {mode: block}}"; echo "rate_limits:"
  for i in $(seq 1 30); do echo "  - {name: each-$i-$RANDOM, limit: 2, window: 60, path: /rl-each/$i/, penalty: 600}"; done
} > run/each.yml
backend_config run/each.yml
check "30 rate limits, one path each, applied (replacing the 30 above)" ow apply
# (30 replaced rules, plus the rules the sections above removed within the last 2 hours)
check "the replaced rules' counters are deleted when a collection is opened" \
  test "$(grep -o 'setvar:!\(resource\|session\|user\)\.__expire_rl' run/rules/openwaf-before.conf | wc -l)" -ge 30
check "10 rules per collection" sh -c "docker compose exec -T backend openwaf --json rate list |
  jq -e '[group_by(.collection)[] | length] == [10, 10, 10]'"
before_errors=$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")
bad=""
for i in $(seq 1 30); do
  codes=""
  for _ in 1 2 3; do codes="$codes $(from_traefik echo.localhost "/rl-each/$i/x")"; done
  [ "$codes" = " 200 200 429" ] || bad="$bad rule $i:$codes;"
done
check "each rule: 3rd request of the client blocked${bad:+ - not:$bad}" test -z "$bad"
banned=""
for i in 1 2 3 28 29 30; do banned="$banned $(from_traefik echo.localhost "/rl-each/$i/x")"; done
check "with all 30 bans stored, rules 1-3 and 28-30 (first and last of each collection) still ban:$banned" \
  test "$banned" = " 429 429 429 429 429 429"
check "no per-IP record was too large to store (30 bans)" \
  test "$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")" = "$before_errors"

echo "== rate limits: editing other rules within a window keeps a rule's counter and its ban"
# 13 rules made with the CLI (it stores each rule's counter collection in openwaf.yml), the stable one last; then
# four rules before it are removed and one is added. A collection chosen by position (before) moved it - resetting
# its counter and lifting the ban
backend_config openwaf.yml
stable="stable-$RANDOM"
read -r -a others <<< "$(names 12 "other-$RANDOM")"
added_all() {
  local name
  for name in "${others[@]}" "$stable"; do ow rate add --name "$name" --limit 2 --window 60 --penalty 600 \
    --path /rl-stable/ --no-apply >/dev/null || return 1; done
  ow apply
}
check "13 rules added with the CLI" added_all
codes=""
for _ in 1 2 3; do codes="$codes $(from_traefik $A /rl-stable/x)"; done
check "the client is banned:$codes" test "$codes" = " 200 200 429"
edit_others() {
  local name
  for name in "${others[@]:0:4}"; do ow rate del "$name" --no-apply >/dev/null || return 1; done
  ow rate add --name "added-$RANDOM" --limit 2 --window 60 --path /rl-stable/ --no-apply >/dev/null && ow apply
}
check "four rules before it removed, one added" edit_others
check "the ban survives the edits of other rules" test "$(from_traefik $A /rl-stable/x)" = 429
check "no per-IP record was too large to store (after the edits)" \
  test "$(dc logs waf 2>&1 | grep -c "Failed to write to DBM")" = "$before_errors"
echo "== rate limits: a hand-edited openwaf.yml (review of #15, M1; #19)"
read -r -a hand <<< "$(names 12 "hand-$RANDOM")"
hstable="hstable-$RANDOM"
rules_yml /rl-hand/ "${hand[@]}" "$hstable"  # written by hand: no collections
yml_sum() { dc exec -T backend sha256sum /data/openwaf.yml; }
hand_sum=$(yml_sum)
check "13 hand-written rules applied" ow apply
# the assigned collections are kept in the backend's state, not written into the file (#19: comments stay)
check "openwaf apply left openwaf.yml as written" test "$(yml_sum)" = "$hand_sum"
# another client than the sections above: their 43 rules (600 s bans) still fill the Traefik container's records -
# variables of removed rules stay in a client's record until they expire (see docs: at most 10 rules per record)
codes=""
for _ in 1 2 3; do codes="$codes $(http_code -H "Host: $A" "$U/rl-hand/x")"; done
check "the client is banned:$codes" test "$codes" = " 200 200 429"
hand_edit() { # remove the first four rules by hand (still without collections), then openwaf apply
  dc exec -T backend python -c 'import yaml
path = "/data/openwaf.yml"
data = yaml.safe_load(open(path))
data["rate_limits"] = data["rate_limits"][4:]
open(path, "w").write(yaml.safe_dump(data, sort_keys=False))' && ow apply
}
check "four rules before it removed by hand, openwaf apply" hand_edit
check "the ban survives the hand edit" test "$(http_code -H "Host: $A" "$U/rl-hand/x")" = 429
backend_config openwaf.yml
check "back to the e2e config" ow apply

echo "== automatic list updates"
check "openwaf status shows the list update schedule" sh -c 'docker compose exec -T backend openwaf status | grep -q "lists:      automatic updates every 24 h"'
