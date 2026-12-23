#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Issue #30: requests some CRS rules could not inspect (their regex hit the PCRE match limit).
#  - The raised limit (MODSEC_PCRE_MATCH_LIMIT=1000000): an attack in the same field as about 100 KB of an ordinary
#    WordPress post (fixtures/long-post.html) is caught by the rule the image's 100000 skipped (941200), and the post
#    alone is inspected without a limit error. The attack followed by the post is the case that evaded at 100000: the
#    regex scans from the attack to the end of the field, so the text after it exhausts the limit (verified: these
#    checks fail with MODSEC_PCRE_MATCH_LIMIT=100000).
#  - Requests that still hit the limit: blocked in block mode ("Not fully inspected", 4100005), logged in monitor mode
#    (4100006).
# The CRS rules already flag parts of the post content (code samples, block comments), so "blocked" alone proves
# nothing: every check reads the audit log entry of its own request.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
A=app.localhost
MON=monitor.localhost
POST=fixtures/long-post.html
ATTACK='<v:vmlframe src="x.htm">'   # CRS 941200 (VML frame XSS)

post_json() { # HOST MARKER JSON_FILE - POST it through Traefik; prints the status
  http_code -H "Host: $1" -H "Content-Type: application/json" --data-binary "@$3" "$U/pcre/$2"
}
audit_entry() { # MARKER - the audit log entry of the request with MARKER in its URI
  sleep 1
  grep -a "/pcre/$1" run/logs/audit.log | tail -1
}
matched() { # ENTRY RULE_ID - the rule matched (a message names it that is not its PCRE limit error)
  jq -e --arg id "[id \"$2\"]" \
    '[.audit_data.messages[]? | select(contains($id) and (contains("Execution error") | not))] | length > 0' \
    <<< "$1" >/dev/null
}
not_matched() { ! matched "$@"; }
limit_errors() { # ENTRY - number of "PCRE limits exceeded" errors in the entry
  jq '[(.audit_data.messages // []), (.audit_data.error_messages // []) | .[] | select(contains("PCRE limits exceeded"))]
      | length' <<< "$1"
}
blocked_by() { # ENTRY - id of the rule whose message starts with "Access denied"
  jq -r '[.audit_data.messages[]? | select(startswith("Access denied")) | capture("\\[id \"(?<id>[0-9]+)\"\\]").id][0]
      // ""' <<< "$1"
}

echo "== PCRE limits (issue #30)"
backend_config openwaf.yml
check "apply" ow apply
body=run/pcre-post.json
jq -Rs '{title: "Long post", content: .}' < "$POST" > "$body"
jq -Rs --arg a "$ATTACK" '{title: "Long post", content: (. + "\n<p>" + $a + "</p>\n")}' < "$POST" > run/pcre-attack.json
jq -Rs --arg a "$ATTACK" '{title: "Long post", content: ("<p>" + $a + "</p>\n" + .)}' < "$POST" > run/pcre-attack-first.json
# much longer than the CRS rules' regexes can inspect within the limit, as one field (synthetic, not an attack)
jq -n '{content: (("[a].map.call " * 1600) + "`")}' > run/pcre-trip.json

m="post-$RANDOM"
post_json $A "$m" "$body" >/dev/null
e=$(audit_entry "$m")
check "long post: inspected without a PCRE limit error" test "$(limit_errors "$e")" = 0
check "long post: 941200 does not match the post itself" not_matched "$e" 941200
check "long post: not fully inspected rules not involved" not_matched "$e" 4100005

m="attack-$RANDOM"
expect "attack after the long post: blocked" 403 $A -H "Content-Type: application/json" \
  --data-binary @run/pcre-attack.json "$U/pcre/$m"
e=$(audit_entry "$m")
check "attack after the long post: 941200 matched" matched "$e" 941200
check "attack after the long post: no PCRE limit error" test "$(limit_errors "$e")" = 0

m="attackfirst-$RANDOM"
expect "attack followed by the long post: blocked" 403 $A -H "Content-Type: application/json" \
  --data-binary @run/pcre-attack-first.json "$U/pcre/$m"
e=$(audit_entry "$m")
check "attack followed by the long post: 941200 matched" matched "$e" 941200
check "attack followed by the long post: no PCRE limit error" test "$(limit_errors "$e")" = 0

m="trip-$RANDOM"
expect "over the PCRE limit, block mode: blocked" 403 $A -H "Content-Type: application/json" \
  --data-binary @run/pcre-trip.json "$U/pcre/$m"
e=$(audit_entry "$m")
check "over the PCRE limit: the limit was hit" test "$(limit_errors "$e")" -gt 0
check "over the PCRE limit, block mode: blocked by 4100005 (not fully inspected)" test "$(blocked_by "$e")" = 4100005

m="tripmon-$RANDOM"
expect "over the PCRE limit, monitor mode: let through" 200 $MON -H "Content-Type: application/json" \
  --data-binary @run/pcre-trip.json "$U/pcre/$m"
e=$(audit_entry "$m")
check "over the PCRE limit, monitor mode: logged by 4100006" matched "$e" 4100006
check "over the PCRE limit, monitor mode: 4100005 not involved" not_matched "$e" 4100005
sleep 2
cat=$(ow --json logs --site $A --limit 50 | jq -r '[.[] | select(.rule_id == "4100005")][0].category // ""')
check "logs: category 'Not fully inspected' ($cat)" test "$cat" = "Not fully inspected"

# a phase-1 rule over the limit (a very long Content-Type header, CRS 921421): the image's own rule 200005
# (TX:/^MSC_/, before the CRS phase-2 rules) blocks it in block mode; monitor mode only logs (OpenWAF removes 200005
# per request: its PCRE flags, 4100006 logs)
CT="x; $(printf 'application/%.0s' $(seq 1 600))"
m="ph1-$RANDOM"
expect "phase-1 rule over the PCRE limit, block mode: blocked" 403 $A -H "Content-Type: $CT" "$U/pcre/$m"
e=$(audit_entry "$m")
check "phase-1 rule over the PCRE limit: the limit was hit" test "$(limit_errors "$e")" -gt 0
check "phase-1 rule over the PCRE limit, block mode: blocked by 200005" test "$(blocked_by "$e")" = 200005
m="ph1mon-$RANDOM"
expect "phase-1 rule over the PCRE limit, monitor mode: let through" 200 $MON -H "Content-Type: $CT" "$U/pcre/$m"
e=$(audit_entry "$m")
check "phase-1 rule over the PCRE limit, monitor mode: the limit was hit" test "$(limit_errors "$e")" -gt 0
check "phase-1 rule over the PCRE limit, monitor mode: logged by 4100006" matched "$e" 4100006
check "phase-1 rule over the PCRE limit, monitor mode: 200005 removed" not_matched "$e" 200005

# The published CRS advisories GHSA-r5qm-vwh2-5phm (942190) and GHSA-xf3w-pvhr-9rj8 (932xxx): one argument whose
# inspection took about 1 s (942190, 128 KiB at our match limit) and about 10 s (932xxx, 64 KiB) per request before
# CRS 4.32.0. Timed at the engine (no plugin timeout in the way); the bound is generous for shared runners.
# A time bound only: a fast 403 (e.g. from the match-limit rule) passes too; what it checks is the time.
echo "== CPU cost of the published CRS 4.32.0 regex fixes"
KEY=$(dc exec -T backend cat /engine-key/engine-key | tr -d '\r\n')
python3 -c 'import json; print(json.dumps({"a": "exec x " * 18000}))' > run/cpu-942190.json
python3 -c 'import json; print(json.dumps({"a": "'"'"'||'"'"'" * 16384}))' > run/cpu-932.json
for name in 942190 932; do
  dc exec -T waf sh -c "cat > /tmp/cpu-$name.json" < "run/cpu-$name.json"
  r=$(dc exec -T waf curl -s -o /dev/null -w '%{http_code} %{time_total}' -H "X-OpenWAF-Key: $KEY" -H "Host: $A" \
    -H "Content-Type: application/json" --data-binary "@/tmp/cpu-$name.json" "http://127.0.0.1:8080/cpu/$name")
  check "$name case: inspected in under 1 s ($r s)" \
    python3 -c "import sys; c, t = sys.argv[1].split(); sys.exit(not (c in ('200', '403') and float(t) < 1))" "$r"
done
