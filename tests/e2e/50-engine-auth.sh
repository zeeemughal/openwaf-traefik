#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Engine authentication: every plugin -> engine request carries the engine key (from engineKeyFile); the engine
# refuses everything else (511) before any rate counter, ban or log entry under the X-Real-Ip it carries. Another
# container on Traefik's network (an app) cannot ban visitors or forge log entries; the key never shows in Traefik's
# API; a missing / wrong key is "engine unavailable" (errorStatus / failOpen), never a block of every visitor; a
# key rotation under load loses no request.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
A=app.localhost
FORGED=198.51.100.77    # documentation addresses (RFC 5737), "forged" by the neighbour container
FORGED_EARLY=198.51.100.88
SQLI="1%27%20UNION%20SELECT%20password%20FROM%20users--"

from_neighbour() { # PATH [WGET_ARGS...] - status of a request straight to the engine from another app container
  local path=$1
  shift
  dc exec -T neighbour wget -q -S -T 5 -O /dev/null --header "Host: $A" "$@" "http://waf:8080$path" 2>&1 |
    grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}
current_key() { dc exec -T backend cat /engine-key/engine-key | tr -d '\r\n'; }
events_from() { # IP - stored events from this address (all actions)
  ow collect >/dev/null
  ow --json logs --ip "$1" --action all --hours 1 --limit 100 | jq length
}
traefik_api() { dc exec -T traefik wget -q -O - "http://127.0.0.1:8080$1"; }
traefik_log_has() { dc logs traefik 2>&1 | grep -q -F -- "$1"; }

echo "== engine authentication: an app on Traefik's network calls the engine with a forged X-Real-Ip"
backend_config openwaf.yml
check "rate limit with a penalty (2 per 60 s, 120 s ban) on /forge/" \
  ow rate add --name e2e-forge --limit 2 --window 60 --penalty 120 --site $A --path /forge/
victim=$(client_ip)   # this host's address as the engine sees it through Traefik
check "the victim's address is known ($victim)" test -n "$victim"
codes=""
for _ in $(seq 1 14); do codes="$codes $(from_neighbour /forge/x --header "X-Real-Ip: $victim")"; done
check "14 forged requests without the key: all refused (511)" test "$codes" = "$(printf ' 511%.0s' $(seq 1 14))"
expect "the victim is not rate limited or banned through Traefik" 200 $A "$U/forge/x"
m="forged-$RANDOM"
check "a forged SQLi without the key: refused (511)" \
  test "$(from_neighbour "/?$m=$SQLI" --header "X-Real-Ip: $FORGED")" = 511
sleep 1
check "no audit log entry for the refused requests" sh -c "! grep -aq '$m' run/logs/audit.log && ! grep -aq '$FORGED' run/logs/audit.log"
check "no event stored under the forged address" test "$(events_from $FORGED)" = 0
# Apache answers these itself (before ModSecurity): no audit log entry either
long=$(head -c 10000 /dev/zero | tr '\0' a)
check "a request with an oversized header: Apache refuses it itself (400)" \
  test "$(from_neighbour "/?$m=early" --header "X-Real-Ip: $FORGED_EARLY" --header "X-Long: $long")" = 400
sleep 1
check "... and writes no audit log entry for it" sh -c "! grep -aq '$FORGED_EARLY' run/logs/audit.log"
# positive control: the same with the engine key (what the plugin does) is trusted - so the checks above can fail.
# The request through Traefik above was the first counted one (the 14 forged ones were not counted at all)
codes=""
for _ in 1 2 3; do codes="$codes $(from_neighbour /forge/x --header "X-Real-Ip: $victim" --header "X-OpenWAF-Key: $ENGINE_KEY")"; done
check "control: with the key, the forged address is counted:$codes" test "$codes" = " 200 429 429"
expect "control: ... and banned through Traefik" 429 $A "$U/forge/x"
m="keyed-$RANDOM"
check "control: a keyed SQLi is blocked (403)" \
  test "$(from_neighbour "/?$m=$SQLI" --header "X-Real-Ip: $FORGED" --header "X-OpenWAF-Key: $ENGINE_KEY")" = 403
check "control: ... and stored under the forged address" test "$(events_from $FORGED)" = 1
engine_healthy() { # the image's healthcheck calls /healthz without a key: it gets 511, but checks only curl's exit code
  local _
  for _ in $(seq 1 30); do
    [ "$(docker inspect --format '{{.State.Health.Status}}' "$(dc ps -q waf)")" = healthy ] && return 0
    sleep 2
  done
  return 1
}
check "the engine stays healthy (the image's healthcheck has no key)" engine_healthy
backend_config openwaf.yml
check "back to the e2e config" ow apply
check "the key file belongs to the backend, group $KEY_GID (engine-key.sh as root, OPENWAF_ENGINE_KEY_GID): 999 $KEY_GID 640" \
  test "$(dc exec -T backend stat -c '%u %g %a' /engine-key/engine-key | tr -d '\r')" = "999 $KEY_GID 640"

echo "== engine authentication in monitor mode and for sites switched off (the refusal is the first rule, always)"
mode_case() { # NAME OPENWAF_YML_LINES - forged requests under a rate rule with a penalty, in that mode
  local name=$1 path="/forge-$1/" codes
  { printf '%s\n' "$2"
    echo "rate_limits: [{name: forge-$name, limit: 2, window: 60, penalty: 120, site: $A, path: $path}]"
  } > run/mode.yml
  backend_config run/mode.yml
  check "$name: applied" ow apply
  codes=""
  for _ in $(seq 1 6); do codes="$codes $(from_neighbour "${path}x" --header "X-Real-Ip: $victim")"; done
  check "$name: 6 forged requests without the key: all refused (511)" test "$codes" = "$(printf ' 511%.0s' $(seq 1 6))"
  check "$name: a forged SQLi without the key: refused (511)" \
    test "$(from_neighbour "/?m$RANDOM=$SQLI" --header "X-Real-Ip: $FORGED")" = 511
  expect "$name: the victim is not banned through Traefik" 200 $A "$U${path}x"
}
forged_entries=$(grep -ac "$FORGED" run/logs/audit.log)
mode_case global-monitor "mode: monitor"
codes=""
for _ in 1 2 3; do codes="$codes $(from_neighbour /forge-global-monitor/x --header "X-Real-Ip: $victim" --header "X-OpenWAF-Key: $ENGINE_KEY")"; done
check "global-monitor control: with the key the forged address is counted:$codes" test "$codes" = " 200 429 429"
mode_case site-monitor "$(printf 'mode: block\nsites: {%s: {mode: monitor}}' $A)"
mode_case site-off "$(printf 'mode: block\nsites: {%s: {mode: \"off\"}}' $A)"
check "no new audit entry under the forged address in any mode" \
  test "$(grep -ac "$FORGED" run/logs/audit.log)" = "$forged_entries"
backend_config openwaf.yml
check "back to the e2e config (modes)" ow apply

echo "== engine authentication: custom rules cannot switch it off (review of #22 M1, #18)"
custom_case() { # NAME BODY - the change is refused, the previous rules stay, a request without the key still gets 511
  local name=$1
  check "$name: refused" sh -c "! printf '%s\n' '$2' | docker compose exec -T backend openwaf custom-rules set - >/dev/null 2>&1"
  check "$name: a request without the key still gets 511" test "$(from_neighbour "/?c=$RANDOM")" = 511
}
custom_case "M1 reproduction: quoted id" 'SecRuleRemoveById "4108007"'
custom_case "id range" 'SecRuleRemoveById 4108000-4108010'
custom_case "wide range" 'SecRuleRemoveById 1-9999999'
custom_case "several ids" 'SecRuleRemoveById 942100 "4108007"'
custom_case "continuation line" "$(printf 'SecRuleRemoveById \\\n  4108007')"
custom_case "id split across a continuation (round 2)" "$(printf 'SecRuleRemoveById 41080\\\n07')"
custom_case "status:511abc (ModSecurity reads 511)" 'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:511abc"'
custom_case "status split across a continuation" "$(printf 'SecRule ARGS "@rx x" "id:10001,phase:1,deny,\\\nstatus:511"')"
custom_case "PCRE class in RemoveByMsg (round 2, L6)" 'SecRuleRemoveByMsg "[[:alpha:]]"'
# shellcheck disable=SC1003  # the backslash is the rule text (a continuation line), not an escape
custom_case "M2 reproduction: split id + a 511 only for the check's host" "$(printf '%s\n' \
  'SecRuleRemoveById 41080\' '07' \
  'SecRule REQUEST_HEADERS:Host "@streq openwaf-auth-check.invalid" "id:10001,phase:1,deny,status:511abc,chain"' \
  'SecRule &REQUEST_HEADERS:X-OpenWAF-Key "@eq 0" "t:none"')"
custom_case "update action, quoted" 'SecRuleUpdateActionById "4108007" "pass"'
custom_case "update target" 'SecRuleUpdateTargetById 4108006 "!REQUEST_HEADERS"'
custom_case "by tag" 'SecRuleRemoveByTag openwaf'
custom_case "by msg (any)" 'SecRuleRemoveByMsg .'
custom_case "ctl:ruleRemoveById" 'SecAction "id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=4108007"'
custom_case "ctl:ruleRemoveByTag" "SecAction \"id:10001,phase:1,pass,nolog,ctl:ruleRemoveByTag=openwaf\""
custom_case "status 0511" 'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:0511"'
check "control: a harmless custom rule is accepted" \
  sh -c "printf '%s\n' 'SecRuleRemoveById 942100' | docker compose exec -T backend openwaf custom-rules set - >/dev/null"
check "control: ... and a request without the key still gets 511" test "$(from_neighbour "/?c=$RANDOM")" = 511
check "after all these attempts openwaf status says: engine auth: enforced" \
  sh -c "docker compose exec -T backend openwaf status | grep -q '^engine auth: enforced'"
# hand-written rule files (engine without the backend) are not linted: the backend's status still finds out, by
# asking the engine; and SecRuleRemoveByTag / ...ByMsg / ctl:ruleRemove* never reach the refusal (no tag, no msg,
# it runs first) - verified on the engine itself, bypassing the backend's checks
reload_after() { # CHECKSUM - wait until the watcher reloaded rules with another checksum
  local _
  for _ in $(seq 1 30); do
    [ "$(jq -r .checksum run/status/reload.json)" != "$1" ] && [ "$(watcher_status)" = reloaded ] && return 0
    sleep 1
  done
  return 1
}
# the backend writes the rule files as uid 999 (0644): edit them as root inside the engine container
RULES_IN_ENGINE=/etc/modsecurity.d/owasp-crs/plugins/openwaf-before.conf
hand() { # LINE - append to the engine's rules (checked: really in the file), wait for the reload
  local was
  was=$(jq -r .checksum run/status/reload.json)
  dc exec -T -u 0 waf cp "$RULES_IN_ENGINE" /tmp/before.saved
  printf '%s\n' "$1" | dc exec -T -u 0 waf sh -c "cat >> $RULES_IN_ENGINE"
  dc exec -T waf grep -qxF -- "$1" "$RULES_IN_ENGINE" && reload_after "$was" && sleep 1
}
hand_restore() {
  local was
  was=$(jq -r .checksum run/status/reload.json)
  dc exec -T -u 0 waf sh -c "cat /tmp/before.saved > $RULES_IN_ENGINE" && reload_after "$was" && sleep 1
}
for line in 'SecRuleRemoveByMsg "."' 'SecRuleRemoveByTag "."' 'SecRuleUpdateTargetByMsg "." "!REQUEST_HEADERS"' \
  'SecAction "id:10002,phase:1,pass,nolog,ctl:ruleRemoveById=4108007"' \
  'SecAction "id:10002,phase:1,pass,nolog,ctl:ruleEngine=Off"'; do
  check "engine, hand-written \`$line\`: in the rules and reloaded" hand "$line"
  check "engine, hand-written \`$line\`: a request without the key still gets 511" \
    test "$(from_neighbour "/?h=$RANDOM")" = 511
  hand_restore
done
direct_ip_keyed() { # status of a keyed request with an IP address as Host (the direct-IP rule, which has a msg)
  dc exec -T neighbour wget -q -S -T 5 -O /dev/null --header "Host: 192.0.2.9" --header "X-OpenWAF-Key: $ENGINE_KEY" \
    "http://waf:8080/" 2>&1 | grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}
check "hand-written SecRuleRemoveByMsg: in the rules and reloaded" hand 'SecRuleRemoveByMsg "."'
check "control: that SecRuleRemoveByMsg does remove rules with a msg (direct IP: 403 -> 200 with the key)" \
  test "$(direct_ip_keyed)" = 200
hand_restore
check "control: ... and the direct-IP rule is back" \
  test "$(direct_ip_keyed)" = 403
# the worst case, written into the inner rules by hand (no backend check): remove every rule by id (also with an id
# that ModSecurity's atoi wraps to 4108007), and the review's H1 rules - relay a 511 from another server for requests
# without the key unless they carry a marker header. The gate is outside ModSecurity: none of it matters
worst_case() {
  printf '%s\n' 'SecRuleRemoveById 1-2147483647' 'SecRuleRemoveById 4299075303' \
    'SecRule &REQUEST_HEADERS:X-OpenWAF-Key "@eq 0" "id:10031,phase:1,t:none,nolog,proxy:http://relay511/,chain"' \
    'SecRule &REQUEST_HEADERS:X-Bypass "@eq 0" "t:none"' \
    "SecAction \"id:10050,phase:1,pass,log,auditlog,msg:'inner-seen'\""
}
check "worst-case inner rules: in the rules and reloaded" hand "$(worst_case)"
m="worst-$RANDOM"
gate_answer() { # URL [HEADER=VALUE...] - "<status> <X-OpenWAF-Engine-Auth or ->" of a request straight to the engine
  # (from the backend container: busybox wget shows no headers of an error answer)
  dc exec -T backend python -c '
import http.client, ssl, sys, urllib.parse
url = urllib.parse.urlsplit(sys.argv[1])
headers = {"Host": "app.localhost", **dict(h.split("=", 1) for h in sys.argv[2:])}
if url.scheme == "https":
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=5, context=ssl._create_unverified_context())
else:
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
conn.request("GET", (url.path or "/") + ("?" + url.query if url.query else ""), headers=headers)
r = conn.getresponse()
print(r.status, r.getheader("X-OpenWAF-Engine-Auth") or "-")' "$@" | tr -d '\r'
}
check "worst case: keyless + X-Bypass + forged X-Real-Ip + SQLi: the gate's 511 (refused)" \
  test "$(gate_answer "http://waf:8080/?$m=$SQLI" "X-Bypass=1" "X-Real-Ip=$FORGED_EARLY")" = "511 refused"
check "worst case: keyless: the gate's 511" test "$(gate_answer "http://waf:8080/?$m-2=1")" = "511 refused"
sleep 1
check "worst case: no audit entry - ModSecurity never saw them (0 rows, also not under the forged address)" \
  sh -c "! grep -aq '$m' run/logs/audit.log && ! grep -aq '$FORGED_EARLY' run/logs/audit.log"
check "control: a keyed request reaches the inner rules (the inner-seen rule writes an entry)" \
  sh -c "docker compose exec -T neighbour wget -q -O /dev/null --header 'Host: $A' --header 'X-OpenWAF-Key: $ENGINE_KEY' 'http://waf:8080/?$m-keyed=1' 2>/dev/null; sleep 1; grep -aq '$m-keyed' run/logs/audit.log"
check "worst case: openwaf status still says enforced (the truth: the gate holds)" \
  sh -c "docker compose exec -T backend openwaf status | grep -q '^engine auth: enforced'"
hand_restore
check "the TLS port is gated too: keyless 511 (refused)" test "$(gate_answer https://waf:8443/)" = "511 refused"
check "the TLS port: with the key it passes the gate" \
  test "$(gate_answer https://waf:8443/ "X-OpenWAF-Key=$ENGINE_KEY")" = "200 -"
check "the inner listener is not reachable from the network" \
  sh -c "docker compose exec -T neighbour wget -q -T 3 -O /dev/null http://waf:8081/ 2>&1 | grep -q -i 'refused\|timed out'"
# the gate passes the URI exactly as received (nocanon): the inner rules inspect the raw path, as with one layer
raw_status() { gate_answer "http://waf:8080$1" "X-OpenWAF-Key=$ENGINE_KEY" | cut -d' ' -f1; }
for path in /static/%2e%2e/admin.php /a/%2e%2e/b /a/.%2e/b; do
  check "raw URI to the inner rules: keyed $path blocked (403, like one layer)" test "$(raw_status "$path")" = 403
done
check "raw URI: keyed /x/%25%32%65%25%32%65/y allowed (200, like one layer)" \
  test "$(raw_status /x/%25%32%65%25%32%65/y)" = 200
check "raw URI: keyless still the gate's 511" test "$(gate_answer "http://waf:8080/a/%2e%2e/b")" = "511 refused"
check "the engine key never reaches the allow backend (every request it logged: key=-)" sh -c \
  "docker compose logs allow 2>&1 | grep -q 'key=' && ! docker compose logs allow 2>&1 | grep 'key=' | grep -qv 'key=-\$'"
# a 511 produced inside (a rule relaying another server's answer, even one that sends the gate's header) is a block:
# the gate strips the header from proxied answers, and the plugin needs both - so failOpen never lets it through
check "relay rule: in the rules and reloaded" \
  hand 'SecRule REQUEST_HEADERS:X-Relay "@streq 1" "id:10041,phase:1,t:none,nolog,proxy:http://relay511/"'
check "a relayed 511 from inside: no gate header (stripped)" \
  test "$(gate_answer http://waf:8080/ "X-Relay=1" "X-OpenWAF-Key=$ENGINE_KEY")" = "511 -"
expect "through the plugin with failOpen: a relayed 511 is a block, not passed on" 511 relay.localhost -H "X-Relay: 1" "$BARE/"
expect "control: without the relay header the failOpen middleware passes normal traffic" 200 relay.localhost "$BARE/"
check "... and it is not logged as an authentication failure" \
  sh -c "! docker compose logs traefik 2>&1 | grep -q '\[waf-open@file\] engine authentication failed'"
hand_restore
# the post-apply / status check is the safety net for what the gate cannot know: a gate file that accepts anything
gate_file=/etc/modsecurity.d/owasp-crs/plugins/openwaf-gate.conf
gate_was=$(jq -r .checksum run/status/reload.json)
dc exec -T -u 0 waf sh -c "cp $gate_file /tmp/gate.saved && printf 'Define OPENWAF_KEY_RX \".\"\n' > $gate_file"
check "a hand-edited gate file that accepts any key: reloaded" reload_after "$gate_was"
sleep 1
check "... requests without the key get through (what the gate file must never say)" \
  test "$(from_neighbour "/?g=$RANDOM")" = 200
check "openwaf status reports it: engine authentication not enforced" \
  sh -c "docker compose exec -T backend openwaf status | grep -q 'engine authentication not enforced'"
check "openwaf apply writes the generated gate again" ow apply
check "and authentication is enforced again (status)" \
  sh -c "docker compose exec -T backend openwaf status | grep -q '^engine auth: enforced'"
check "keyless: the gate's 511 again" test "$(gate_answer "http://waf:8080/?g2=1")" = "511 refused"
check "back to no custom rules" sh -c "printf '' | docker compose exec -T backend openwaf custom-rules set - >/dev/null"

echo "== engine authentication: the key is not in Traefik's API"
for path in /api/http/middlewares /api/rawdata; do
  check "not in $path" sh -c "! docker compose exec -T traefik wget -q -O - http://127.0.0.1:8080$path | grep -q '$ENGINE_KEY'"
done
check "the middleware shows only the key file's path" sh -c \
  "docker compose exec -T traefik wget -q -O - http://127.0.0.1:8080/api/http/middlewares/waf@file | grep -q '/dynamic/openwaf/engine-key'"
check "Traefik's file provider skips the key subdirectories (no error for them)" \
  sh -c "! docker compose logs traefik 2>&1 | grep -i -E 'error.*(engine-key|/dynamic/(openwaf|wrongkey))'"
check "openwaf status: no key warning" sh -c "! docker compose exec -T backend openwaf status | grep -q -i 'engine key is visible'"
printf 'http:\n  middlewares:\n    waf-inline:\n      plugin:\n        openwaf:\n          wafUrl: http://waf:8080\n          engineKey: "%s"\n' \
  "$ENGINE_KEY" > run/dynamic/inline.yml
sleep 3
check "control: an inline key in the dynamic configuration is visible in the API" \
  sh -c "docker compose exec -T traefik wget -q -O - http://127.0.0.1:8080/api/rawdata | grep -q '$ENGINE_KEY'"
check "control: openwaf status warns about it, without printing the key" sh -c \
  "out=\$(docker compose exec -T backend openwaf status); echo \"\$out\" | grep -q 'engine key is visible in Traefik' &&
   echo \"\$out\" | grep -q 'waf-inline@file has an inline engineKey' && ! echo \"\$out\" | grep -q '$ENGINE_KEY'"
rm -f run/dynamic/inline.yml
sleep 3

echo "== engine authentication: a missing or wrong key is 'engine unavailable', never a block of every visitor"
expect "no engineKeyFile: errorStatus for a normal page"      503 nokey.localhost "$BARE/"
expect "no engineKeyFile: errorStatus for an attack (not 403)" 503 nokey.localhost "$BARE/?q=$SQLI"
expect "wrong key: errorStatus"                                 503 wrongkey.localhost "$BARE/"
expect "wrong key with failOpen: passed on (uninspected)"       200 wrongopen.localhost "$BARE/"
expect "wrong key with failOpen: an attack passes too (failOpen trades protection for availability)" \
  200 wrongopen.localhost "$BARE/?q=$SQLI"
check "logged as an authentication failure (no engineKeyFile)" \
  traefik_log_has "[waf-nokey@file] engine authentication failed (blocking)"
check "logged as an authentication failure (wrong key)" \
  traefik_log_has "[waf-wrongkey@file] engine authentication failed (blocking)"
check "logged as an authentication failure (wrong key, fail open)" \
  traefik_log_has "[waf-wrongkey-open@file] engine authentication failed (fail open)"
check "an app's own instance (Docker labels) cannot read the key file for its own wafUrl" \
  traefik_log_has "engineKeyFile is only accepted on middlewares of Traefik's file provider"
check "... so its router never reaches the app" sh -c "test \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: steal.localhost' $BARE/)\" != 200"
expect "the working key: normal page"   200 $A "$U/"
expect "the working key: attack blocked" 403 $A "$U/?q=$SQLI"

echo "== engine authentication: key rotation under load"
load_start() { # parallel requests through Traefik (normal pages) until load_stop
  rm -f run/load.stop run/load.txt
  load_since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  load_pids=()
  local w
  for w in 1 2 3 4; do
    # one line per request: status, curl's exit code, writer/sequence (in the URL: found again in Traefik's access
    # log) and the start time; one write per line (printf), so the four writers never interleave inside a line
    (n=0; while [ ! -e run/load.stop ]; do
      n=$((n + 1)); t=${EPOCHREALTIME:-}
      code=$(http_code -m 10 -H "Host: $A" "$U/load/?w=$w&n=$n"); rc=$?
      printf '%s rc=%s w=%s n=%s t=%s\n' "$code" "$rc" "$w" "$n" "$t" >> run/load.txt
    done) &
    load_pids+=($!)
  done
}
load_stop() { # sets total / failed / load_detail. Not in $(...): a subshell cannot wait for the loops (bash 5.2 then
  touch run/load.stop # loops on "not a child of this shell")
  wait "${load_pids[@]}"
  total=$(grep -c . run/load.txt)
  failed=$(grep -c -v '^200 rc=0 ' run/load.txt)   # OK = a 200 with no curl error
  load_detail=""
  [ "$failed" = 0 ] && return
  # what went wrong: the statuses (count per status / curl exit code), and for every failed request what Traefik
  # logged for it (access log line, by its URL), then what the plugin and the engine logged during the load
  load_detail=$(awk '!($1 == "200" && $2 == "rc=0") {print $1 "/" $2}' run/load.txt | sort | uniq -c | awk '{printf " %s x%s", $2, $1}')
  echo "-- load: failed requests (status/curl exit code):$load_detail"
  local code rc w n t
  grep -v '^200 rc=0 ' run/load.txt | head -20 | while read -r code rc w n t; do
    echo "   $code $rc $w $n $t"
    dc logs --since "$load_since" traefik 2>&1 | grep -F "/load/?$w&$n " | head -3
  done
  echo "-- plugin (Traefik) log during the load:"
  dc logs --since "$load_since" traefik 2>&1 | grep -F 'openwaf: ' | grep -v -F 'engine key file' | tail -20
  echo "-- engine error log during the load:"
  dc logs --since "$load_since" waf 2>&1 | grep -E ':(error|warn|crit|alert|emerg)\]|AH0' | tail -40
}
load_start
sleep 2
ow apply >/dev/null
sleep 2
load_stop
check "baseline: a plain apply (graceful reload) under load: $total requests, $failed failed$load_detail" \
  test "$total" -gt 20 -a "$failed" = 0
old_key=$(current_key)
auth_failures_before=$(dc logs traefik 2>&1 | grep -c "\[waf@file\] engine authentication failed")
load_start
sleep 2
check "openwaf key --rotate" ow key --rotate
new_key=$(current_key)
sleep 4   # the plugin re-reads the file within 2 s
check "the plugin picked up the new key" traefik_log_has "engine key file /dynamic/openwaf/engine-key changed: using the new key"
check "during the grace period the engine accepts both keys" sh -c \
  "test \"\$(docker compose exec -T traefik wget -q -S -O /dev/null --header 'Host: $A' --header 'X-OpenWAF-Key: $old_key' http://waf:8080/ 2>&1 | grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2)\" = 200"
sleep 8   # OPENWAF_KEY_ROTATION_GRACE=10 in the e2e stack
check "after the grace period an apply drops the previous key" ow apply
sleep 2
load_stop
check "rotation under load: $total requests, $failed failed$load_detail" test "$total" -gt 20 -a "$failed" = 0
check "no authentication failure of the main middleware during the rotation" \
  test "$(dc logs traefik 2>&1 | grep -c "\[waf@file\] engine authentication failed")" = "$auth_failures_before"
check "the new key works, the previous one is refused" sh -c "
  test \"\$(docker compose exec -T traefik wget -q -S -O /dev/null --header 'Host: $A' --header 'X-OpenWAF-Key: $new_key' http://waf:8080/ 2>&1 | grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2)\" = 200 &&
  test \"\$(docker compose exec -T traefik wget -q -S -O /dev/null --header 'Host: $A' --header 'X-OpenWAF-Key: $old_key' http://waf:8080/ 2>&1 | grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2)\" = 511"
check "openwaf status: no rotation in progress any more" sh -c \
  "docker compose exec -T backend openwaf status | grep -q '^engine key: set$'"
# OPENWAF_ENGINE_KEY_GID (Traefik as a non-root user): the rotated key file is 0640 in group KEY_GID - a non-root
# user in that group reads it, one outside it does not
key_as() { as_root --user "$1" -v "$PWD/run/dynamic/openwaf:/k:ro" helper cat /k/engine-key 2>/dev/null | tr -d '\r\n'; }
check "a non-root user in group $KEY_GID reads the rotated key" test "$(key_as "65532:$KEY_GID")" = "$new_key"
check "a non-root user outside that group cannot read it" \
  sh -c "! docker compose run --rm --no-deps -T --user 65532:65532 -v '$PWD/run/dynamic/openwaf:/k:ro' helper cat /k/engine-key >/dev/null 2>&1"
check "openwaf status: no warning about the key file's group" sh -c \
  "! docker compose exec -T backend openwaf status | grep -q 'not group $KEY_GID'"
ENGINE_KEY=$new_key
