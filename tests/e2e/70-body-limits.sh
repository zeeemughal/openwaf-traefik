#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Request body limits per site and per path (openwaf.yml `limits:`): defaults = the image's 128 KiB / 1000 fields,
# the engine ceilings follow the highest configured limit, every content type ends in 413 when the non-file body is
# over the limit (the engine's own body processor decides, not a Content-Type regex), too many fields -> 400, a body
# without Content-Length -> 400. A raised path limit never applies to a confusable raw path or to another site;
# monitor mode only logs; a site that is off is not checked.
# Most checks go straight to the engine key gate from inside the engine container (curl --path-as-is with the key):
# the inner layer sees the raw path (the gate proxies with nocanon), the case a raised limit must survive. Traefik
# normalises paths itself, so going through it would pass the path table without testing anything.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
A=app.localhost
MON=monitor.localhost
ISO=iso.localhost
OFF=off.localhost
DEF=default.localhost   # no site settings: the global limits
D=run/limits
mkdir -p "$D"

body_json() { # FILE BYTES - a JSON body of exactly BYTES bytes ({"a":"xxx..."})
  python3 -c 'import sys; n=int(sys.argv[2]); open(sys.argv[1],"w").write("{\"a\":\"" + "x"*(n-8) + "\"}")' "$1" "$2"
}
body_form() { # FILE FIELDS - an urlencoded body with FIELDS fields
  python3 -c 'import sys; open(sys.argv[1],"w").write("&".join(f"f{i}=v" for i in range(int(sys.argv[2]))))' "$1" "$2"
}
engine_key() { dc exec -T backend cat /engine-key/engine-key | tr -d '\r\n'; }
to_engine() { # FILE - copy a body file into the engine container (/tmp/<name>)
  local name
  name=$(basename "$1")
  dc exec -T waf sh -c "cat > /tmp/$name" < "$1"
}
gate() { # HOST PATH [CURL_ARGS...] - status of a keyed request straight to the gate, the raw path kept as written
  local host=$1 path=$2
  shift 2
  dc exec -T waf curl -s -o /dev/null -w '%{http_code}' --path-as-is -H "X-OpenWAF-Key: $KEY" -H "Host: $host" \
    "$@" "http://127.0.0.1:8080$path"
}
entry() { # MARKER - the audit log entry of the request with MARKER in its URI (empty: none)
  sleep 1
  grep -a "$1" run/logs/audit.log | tail -1
}
entry_without_key() { # MARKER - the request's audit log entry exists (a JSON entry for that request) and does not
  local e # hold the engine key: an empty result never passes as "not found"
  e=$(entry "$1")
  jq -e --arg m "$1" '.request.request_line | contains($m)' >/dev/null 2>&1 <<< "$e" && ! grep -qF -- "$KEY" <<< "$e"
}
explain_without_key() { # UID - `openwaf explain` shows that stored event and the output does not hold the engine key
  local out
  out=$(ow --json explain "$1")
  jq -e --arg u "$1" '.type == "event" and .unique_id == $u' >/dev/null 2>&1 <<< "$out" && ! grep -qF -- "$KEY" <<< "$out"
}
blocked_by() { # MARKER - id of the rule that answered (message starting with "Access denied"), "" if none
  entry "$1" | jq -r '[.audit_data.messages[]? | select(startswith("Access denied"))
    | capture("\\[id \"(?<id>[0-9]+)\"\\]").id][0] // ""' 2>/dev/null
}
matched() { # MARKER RULE_ID - the rule left a message in the request's audit log entry
  entry "$1" | jq -e --arg id "[id \"$2\"]" '[.audit_data.messages[]? | select(contains($id))] | length > 0' >/dev/null
}
not_matched() { ! matched "$@"; }
expect_rule() { # NAME STATUS RULE MARKER CMD... - the command prints STATUS and RULE answered the request
  local name=$1 want=$2 rule=$3 marker=$4 got by
  shift 4
  got=$("$@")
  by=$(blocked_by "$marker")
  if [ "$got" = "$want" ] && [ "$by" = "$rule" ]; then result "$name ($got, $by)" 0
  else result "$name" 1 "expected $want by $rule, got $got by '${by}'"; fi
}
expect_status() { # NAME STATUS CMD...
  local name=$1 want=$2 got
  shift 2
  got=$("$@")
  if [ "$got" = "$want" ]; then result "$name ($got)" 0; else result "$name" 1 "expected $want got $got"; fi
}

echo "== body limits: defaults (nothing configured) = 0.1.0 behaviour"
backend_config openwaf.yml
check "apply (defaults)" ow apply
KEY=$(engine_key)
check "engine ceilings: the image's 128 KiB / 1000 fields" \
  sh -c "grep -qx 'SecRequestBodyNoFilesLimit 131072' run/rules/openwaf-config.conf && \
    grep -qx 'SecArgumentsLimit 1000' run/rules/openwaf-config.conf"
body_json "$D/j131072.json" 131072
body_json "$D/j131073.json" 131073
body_form "$D/f999.txt" 999   # + the query's m= = 1000 fields
body_form "$D/f1001.txt" 1001
body_form "$D/f1000.txt" 1000
for f in j131072.json j131073.json f999.txt f1000.txt f1001.txt; do to_engine "$D/$f"; done
expect_status "default: 131072-byte JSON passes" 200 \
  gate $DEF "/d?m=def1" -H "Content-Type: application/json" --data-binary @/tmp/j131072.json
m="def2-$RANDOM"
expect_rule "default: 131073-byte JSON -> 413" 413 4109004 "$m" \
  gate $DEF "/d?m=$m" -H "Content-Type: application/json" --data-binary @/tmp/j131073.json
expect_status "default: 1000 fields pass (999 in the body + 1 in the query)" 200 \
  gate $DEF "/d?m=def3" --data-binary @/tmp/f999.txt
m="def3b-$RANDOM"
expect_rule "default: 1001 fields (1000 in the body + 1 in the query) -> 400 (the engine's ceiling counts both)" \
  400 200002 "$m" gate $DEF "/d?m=$m" --data-binary @/tmp/f1000.txt
m="def4-$RANDOM"
expect_rule "default: 1001 fields -> 400 (the engine's field ceiling, 200002)" 400 200002 "$m" \
  gate $DEF "/d?m=$m" --data-binary @/tmp/f1001.txt
check "default: 1001 fields - the engine says why (SecArgumentsLimit exceeded)" \
  sh -c "grep -a '$m' run/logs/audit.log | grep -q 'SecArgumentsLimit exceeded'"
m="def5-$RANDOM"
expect_rule "default: monitor site, 1001 fields -> logged, passed" 200 "" "$m" \
  gate $MON "/d?m=$m" --data-binary @/tmp/f1001.txt
check "default: monitor site, 1001 fields: 4109018 logged" matched "$m" 4109018
check "default: monitor site, 1001 fields: 200002 removed" not_matched "$m" 200002

echo "== body limits: per site / per path"
backend_config limits.yml
check "apply (limits.yml)" ow apply
check "engine ceilings follow the highest limit (200 KiB, 1500 fields)" \
  sh -c "grep -qx 'SecRequestBodyNoFilesLimit 204800' run/rules/openwaf-config.conf && \
    grep -qx 'SecArgumentsLimit 1500' run/rules/openwaf-config.conf"
check "status shows the limits and the ceilings" \
  sh -c "docker compose exec -T backend openwaf status | grep -q 'engine ceilings: 200 KiB, 1500 fields'"

# content types: 10000 bytes of non-file data against app.localhost's 8192 - every variant ends in 413
python3 - "$D" <<'EOF'
import sys
d = sys.argv[1]
pad = "x" * 10000
def mp(name, boundary, parts):
    body = b""
    for disposition, data in parts:
        body += f"--{boundary}\r\nContent-Disposition: form-data; {disposition}\r\n\r\n".encode() + data + b"\r\n"
    open(f"{d}/{name}", "wb").write(body + f"--{boundary}--\r\n".encode())
open(f"{d}/ct.json", "w").write('{"a":"' + pad + '"}')
open(f"{d}/ct.form", "w").write("a=" + pad)
open(f"{d}/ct.txt", "w").write(pad)
open(f"{d}/ct.xml", "w").write("<a>" + pad + "</a>")
mp("ct.mp", "XB", [('name="a"', pad.encode())])
# under the limit: a small field and a 50 KB file (files do not count)
mp("ok.mp", "XB", [('name="a"', b"hello"), ('name="f"; filename="f.bin"', b"y" * 50000)])
open(f"{d}/ok.json", "w").write('{"a":"' + "x" * 4000 + '"}')
EOF
for f in ct.json ct.form ct.txt ct.xml ct.mp ok.mp ok.json; do to_engine "$D/$f"; done
ct_row() { # NAME CONTENT_TYPE FILE RULE [STATUS] - CONTENT_TYPE "" = no Content-Type header at all
  local m="ct$RANDOM" header="Content-Type: $2"
  [ -n "$2" ] || header="Content-Type:"
  expect_rule "content type $1: over the limit -> ${5:-413}" "${5:-413}" "$4" "$m" \
    gate $A "/ct?m=$m" -H "$header" --data-binary "@/tmp/$3"
}
ct_row "application/json" "application/json" ct.json 4109004
ct_row "JSON, upper case + charset" "Application/JSON; charset=UTF-8" ct.json 4109004
ct_row "application/vnd.api+json" "application/vnd.api+json" ct.json 4109004
ct_row "form" "application/x-www-form-urlencoded" ct.form 4109004
ct_row "form + charset" "application/x-www-form-urlencoded; charset=utf-8" ct.form 4109004
ct_row "text/plain" "text/plain" ct.txt 4109004
ct_row "text/xml" "text/xml" ct.xml 4109004
ct_row "unknown type" "application/x-unknown" ct.txt 4109004
ct_row "missing" "" ct.txt 4109004
ct_row "multipart/form-data" "multipart/form-data; boundary=XB" ct.mp 4109012
ct_row "multipart, upper case" "Multipart/Form-Data; boundary=XB" ct.mp 4109012
ct_row "multipart/related (not parsed: counted whole)" "multipart/related; boundary=XB" ct.mp 4109004
# a multipart body without a boundary cannot be parsed: the image's 200002 refuses it first (fail closed)
ct_row "multipart/form-data without a boundary" "multipart/form-data" ct.mp 200002 400
expect_status "JSON under the limit passes" 200 \
  gate $A "/ct?m=ok1" -H "Content-Type: application/json" --data-binary @/tmp/ok.json
expect_status "multipart: small field + 50 KB file passes (files do not count)" 200 \
  gate $A "/ct?m=ok2" -H "Content-Type: multipart/form-data; boundary=XB" --data-binary @/tmp/ok.mp

# fields: app.localhost allows 40 (query + body)
body_form "$D/f41.txt" 41
body_form "$D/f39.txt" 39
body_form "$D/f15.txt" 15
for f in f41.txt f39.txt f15.txt; do to_engine "$D/$f"; done
expect_status "40 fields pass (39 in the body + 1 in the query)" 200 gate $A "/f?m=f40" --data-binary @/tmp/f39.txt
m="f41-$RANDOM"
expect_rule "41 fields -> 400 (Too many fields)" 400 4109014 "$m" gate $A "/f?m=$m" --data-binary @/tmp/f41.txt
F41=$m
q=$(python3 -c 'print("&".join(f"q{i}=1" for i in range(30)))')
m="fq-$RANDOM"
expect_rule "30 query + 15 body fields -> 400 (both count)" 400 4109014 "$m" \
  gate $A "/f?m=$m&$q" --data-binary @/tmp/f15.txt

# path limits
body_json "$D/j150k.json" 153600
body_json "$D/j210k.json" 215040
body_json "$D/j3k.json" 3000
body_json "$D/j20k.json" 20000
body_form "$D/f1200.txt" 1200
body_form "$D/f1600.txt" 1600
for f in j150k.json j210k.json j3k.json j20k.json f1200.txt f1600.txt; do to_engine "$D/$f"; done
J=(-H "Content-Type: application/json")
expect_status "raised path /big: 150 KB JSON passes (above the image's 128 KiB)" 200 \
  gate $A "/big?m=big1" "${J[@]}" --data-binary @/tmp/j150k.json
expect_status "raised path /big/sub: 150 KB JSON passes (prefix)" 200 \
  gate $A "/big/sub?m=big2" "${J[@]}" --data-binary @/tmp/j150k.json
m="big3-$RANDOM"
expect_rule "raised path /big: 210 KB JSON -> 413 (over the path limit)" 413 4109004 "$m" \
  gate $A "/big?m=$m" "${J[@]}" --data-binary @/tmp/j210k.json
expect_status "raised path /big: 1200 fields pass" 200 gate $A "/big?m=big4" --data-binary @/tmp/f1200.txt
m="big5-$RANDOM"
expect_rule "raised path /big: 1600 fields -> 400 (over the engine ceiling, 200002)" 400 200002 "$m" \
  gate $A "/big?m=$m" --data-binary @/tmp/f1600.txt
expect_status "raised regex path /re/42: 20 KB passes" 200 gate $A "/re/42?m=re1" "${J[@]}" --data-binary @/tmp/j20k.json
m="re2-$RANDOM"
expect_rule "regex is anchored: /re/42/x gets the site limit" 413 4109004 "$m" \
  gate $A "/re/42/x?m=$m" "${J[@]}" --data-binary @/tmp/j20k.json
for p in /tiny /TINY /x/../tiny //tiny /%74iny; do
  m="tiny$RANDOM"
  expect_rule "lowered path $p: 3000 bytes -> 413 (every spelling)" 413 4109004 "$m" \
    gate $A "$p?m=$m" "${J[@]}" --data-binary @/tmp/j3k.json
done
# the real path: Traefik -> plugin -> gate -> inner (the plugin's request line, the gate's verdict header)
expect "through Traefik: raised path /big, 150 KB JSON passes" 200 $A "${J[@]}" --data-binary @"$D/j150k.json" \
  "$U/big?m=tr1"
m="tr2-$RANDOM"
code=$(http_code -H "Host: $A" "${J[@]}" --data-binary @"$D/j210k.json" "$U/big?m=$m")
check "through Traefik: raised path /big, 210 KB -> 413 by 4109004 ($code)" \
  test "$code" = 413 -a "$(blocked_by "$m")" = 4109004
m="tr3-$RANDOM"
code=$(http_code -H "Host: $A" "${J[@]}" --data-binary @"$D/j150k.json" "$U/BIG?m=$m")
check "through Traefik: /BIG gets the site limit ($code)" test "$code" = 413 -a "$(blocked_by "$m")" = 4109004
for p in /contact /Contact /contact/ '/contact;x' /contact/.; do
  m="ct$RANDOM"
  expect_rule "lowered exact path $p: 3000 bytes -> 413" 413 4109004 "$m" \
    gate $A "$p?m=$m" "${J[@]}" --data-binary @/tmp/j3k.json
done
# an attack after 150 KB of padding on the raised path is still inspected (no partial inspection)
python3 -c 'import sys; open(sys.argv[1],"w").write("{\"pad\":\"" + "x"*150000 + "\",\"q\":\"<script>alert(1)</script>\"}")' \
  "$D/pad.json"
to_engine "$D/pad.json"
expect_status "raised path: an attack after 150 KB of padding is blocked" 403 \
  gate $A "/big?m=pad1" "${J[@]}" --data-binary @/tmp/pad.json

echo "== body limits: a raised path limit never applies to a confusable raw path"
# 150 KB JSON: passes only with /big's raised limit. A row passes when the site's limit applied (413 from 4109004)
# or Apache refused the path before ModSecurity (no audit log entry) - never 200.
confusion_row() { # RAW_PATH
  local m="pc$RANDOM" got by
  local sep="?"
  case "$1" in *\?*) sep="&" ;; esac
  # with a forged "clean" verdict: the gate replaces it
  got=$(gate $A "$1${sep}m=$m" "${J[@]}" -H "X-OpenWAF-Raw-Path: clean" --data-binary @/tmp/j150k.json)
  by=$(blocked_by "$m")
  if [ "$got" = 413 ] && [ "$by" = 4109004 ]; then result "path $1: site limit applied (413)" 0
  elif [ "$got" != 200 ] && [ -z "$(entry "$m")" ]; then result "path $1: refused before the rules ($got)" 0
  else result "path $1" 1 "got $got by '$by' - the raised limit applied?"; fi
}
expect_status "control: /big itself gets the raised limit" 200 \
  gate $A "/big?m=pc0" "${J[@]}" --data-binary @/tmp/j150k.json
for p in /BIG /Big /%62ig /big%2fx /big%2Fx /x/../big /x/%2e%2e/big /./big /big/. //big /big//x '/big;x' \
  '/big/x;.json' '/big\x' /bigger /big%00 /big/%2e%2e/x /x%2f..%2fbig; do
  confusion_row "$p"
done

m="pc-inner-$RANDOM"
code=$(dc exec -T waf curl -s -o /dev/null -w '%{http_code}' -H "Host: $A" "${J[@]}" --data-binary @/tmp/j150k.json \
  "http://127.0.0.1:8081/big?m=$m")
check "without the gate's X-OpenWAF-Raw-Path (inner listener directly) the limit is not raised: $code" \
  test "$code" = 413 -a "$(blocked_by "$m")" = 4109004

echo "== body limits: site isolation"
m="iso-$RANDOM"
expect_rule "another site, same path /big: its own limit applies" 413 4109004 "$m" \
  gate $ISO "/big?m=$m" "${J[@]}" --data-binary @/tmp/j150k.json
m="iso2-$RANDOM"
expect_rule "an unconfigured host, same path /big: the global limit applies" 413 4109004 "$m" \
  gate $DEF "/big?m=$m" "${J[@]}" --data-binary @/tmp/j150k.json

m="iso3-$RANDOM"
expect_rule "fields: an unconfigured host, same path /big (ceiling 1500): the global 1000 applies" 400 4109014 "$m" \
  gate $DEF "/big?m=$m" --data-binary @/tmp/f1200.txt

echo "== body limits: multipart with a non-file part over the engine ceiling (200 KiB)"
python3 - "$D" <<'EOF2'
import sys
body = '--XB\r\nContent-Disposition: form-data; name="a"\r\n\r\n' + "x" * 215040 + "\r\n--XB--\r\n"
open(sys.argv[1] + "/mpbig.mp", "w").write(body)
EOF2
to_engine "$D/mpbig.mp"
MP=(-H "Content-Type: multipart/form-data; boundary=XB")
m="mpc1-$RANDOM"
expect_status "block mode: the engine's own 413" 413 gate $A "/mpc?m=$m" "${MP[@]}" --data-binary @/tmp/mpbig.mp
check "block mode: audit-logged, no OpenWAF rule answered" sh -c "test -n \"\$(grep -a '$m' run/logs/audit.log)\""
check "block mode: the engine says why" \
  sh -c "grep -a '$m' run/logs/audit.log | grep -q 'larger than the configured limit'"
MPC=$m
m="mpc2-$RANDOM"
expect_status "monitor mode: also the engine's own 413 (known: multipart is read in monitor mode)" 413 \
  gate $MON "/mpc?m=$m" "${MP[@]}" --data-binary @/tmp/mpbig.mp

echo "== body limits: monitor mode only logs"
m="mon1-$RANDOM"
expect_status "monitor: 20 KB over the site limit passes" 200 gate $MON "/m?m=$m" "${J[@]}" --data-binary @/tmp/j20k.json
check "monitor: logged as would be blocked (4109013)" matched "$m" 4109013
m="mon2-$RANDOM"
expect_status "monitor: 41 fields pass" 200 gate $MON "/m?m=$m" --data-binary @/tmp/f41.txt
check "monitor: logged (4109015)" matched "$m" 4109015
m="mon3-$RANDOM"
expect_status "monitor: 210 KB JSON above the engine ceiling passes" 200 \
  gate $MON "/m?m=$m" "${J[@]}" --data-binary @/tmp/j210k.json
check "monitor: logged as not inspected (4109005)" matched "$m" 4109005
check "monitor: and as over the limit (4109013)" matched "$m" 4109013
m="mon4-$RANDOM"
expect_status "monitor: 1600 fields above the engine ceiling pass" 200 gate $MON "/m?m=$m" --data-binary @/tmp/f1600.txt
check "monitor: logged (4109018)" matched "$m" 4109018
check "monitor: 200002 not involved" not_matched "$m" 200002
python3 -c 'import json,sys; json.dump({f"k{i}": 1 for i in range(1600)}, open(sys.argv[1], "w"))' "$D/k1600.json"
to_engine "$D/k1600.json"
m="monk-$RANDOM"
expect_status "monitor: JSON with 1600 keys (over the 1500 ceiling) passes" 200 \
  gate $MON "/m?m=$m" "${J[@]}" --data-binary @/tmp/k1600.json
check "monitor: logged as too many fields (4109018)" matched "$m" 4109018
m="blockk-$RANDOM"
expect_rule "block mode: JSON with 1600 keys -> 400 (200002)" 400 200002 "$m" \
  gate $A "/big?m=$m" "${J[@]}" --data-binary @/tmp/k1600.json
m="mon5-$RANDOM"
expect_status "monitor: malformed JSON passes" 200 gate $MON "/m?m=$m" "${J[@]}" --data-binary '{"a" 1}'
check "monitor: the parse error is logged (4109019)" matched "$m" 4109019
m="mon6-$RANDOM"
expect_rule "block mode: malformed JSON is still refused" 400 200002 "$m" \
  gate $A "/m?m=$m" "${J[@]}" --data-binary '{"a" 1}'
m="mon7-$RANDOM"
expect_status "monitor: a chunked body without Content-Length passes (logged)" 200 \
  gate $MON "/m?m=$m" "${J[@]}" -H "Transfer-Encoding: chunked" --data-binary @/tmp/j20k.json
check "monitor: logged: Transfer-Encoding (4109003)" matched "$m" 4109003
check "monitor: logged: no Content-Length (4109017)" matched "$m" 4109017

echo "== body limits: a site that is off is not checked"
expect_status "off: 20 KB over its limit passes" 200 gate $OFF "/o?m=off1" "${J[@]}" --data-binary @/tmp/j20k.json
check "off: nothing logged" sh -c "sleep 1; ! grep -aq 'm=off1' run/logs/audit.log"

echo "== body limits: Content-Length"
# 20 KB: the gate streams it on chunked (a small body it would buffer and send with Content-Length)
m="te-$RANDOM"
expect_rule "a chunked body straight to the engine (no Content-Length) -> 400" 400 4109002 "$m" \
  gate $A "/te?m=$m" "${J[@]}" -H "Transfer-Encoding: chunked" --data-binary @/tmp/j20k.json
m="tf-$RANDOM"
code=$(http_code -H "Host: $A" "${J[@]}" -H "Transfer-Encoding: chunked" --data-binary @"$D/j20k.json" "$U/tf?m=$m")
check "through Traefik a chunked 20 KB body gets the size limit (the plugin sends Content-Length): $code" \
  test "$code" = 413
check "... answered by 4109004" test "$(blocked_by "$m")" = 4109004
expect "through Traefik: 4 KB JSON passes" 200 $A "${J[@]}" --data-binary @"$D/ok.json" "$U/tf?m=ok"

echo "== body limits: logs"
ow collect >/dev/null
logs=$(ow --json logs --site $A --action all --limit 200)
check "logs: 'Body limit' with the size and the limit" \
  jq -e '[.[] | select(.category == "Body limit" and .rule_id == "4109004")] | length > 0' <<< "$logs"
check "logs: 'Too many fields'" jq -e '[.[] | select(.category == "Too many fields")] | length > 0' <<< "$logs"
stored_uid() { # MARKER RULE - unique id of the stored event with MARKER in its URI answered by RULE; waits up to
  # 20 s for the collector (collects on every try)
  local _ uid
  for _ in $(seq 1 20); do
    ow collect >/dev/null
    uid=$(ow --json logs --site $A --action all --limit 1000 |
      jq -r --arg m "$1" --arg r "$2" '[.[] | select((.uri | contains($m)) and .rule_id == $r)][0].unique_id // empty')
    [ -n "$uid" ] && { echo "$uid"; return 0; }
    sleep 1
  done
  return 1
}
uid=$(stored_uid "$F41" 4109014)
data=$(ow --json explain "$uid" | jq -r '.messages[] | select(.id == "4109014") | .data')
# 41 fields in the body + the query's m=
check "explain: the field count and the limit ($data)" test "$data" = "42 fields, limit 40"
mon=$(ow --json logs --site $MON --action all --limit 200)
check "logs: monitor events are 'monitored', category Body limit" \
  jq -e '[.[] | select(.category == "Body limit" and .action == "monitored")] | length > 0' <<< "$mon"
# shellcheck disable=SC2016  # $m is jq's variable
check "logs: the engine's own 413 (multipart over the ceiling) is 'Body limit'" \
  jq -e --arg m "$MPC" '[.[] | select((.uri | contains($m)) and .category == "Body limit")] | length > 0' <<< "$logs"
check "logs: JSON keys over the ceiling (200002) is 'Too many fields'" \
  jq -e '[.[] | select((.uri | contains("blockk-")) and .category == "Too many fields")] | length > 0' <<< "$logs"
def=$(ow --json logs --site $DEF --action all --limit 200)
check "logs: the engine's own field refusal (200002) is 'Too many fields'" \
  jq -e '[.[] | select(.category == "Too many fields" and .status == 400)] | length > 0' <<< "$def"

echo "== multipart: a file part with an empty file name must be empty"
# A file part with an empty file name must not carry data (browsers never send such a part with content).
python3 - "$D" <<'EOF2'
import sys
d = sys.argv[1]
attack = "1' UNION SELECT password FROM users--"
def part(disp, data, ctype=None, ctype_first=False):
    cd = f"Content-Disposition: form-data; {disp}\r\n"
    ct = f"Content-Type: {ctype}\r\n" if ctype else ""
    return (ct + cd if ctype_first else cd + ct) + "\r\n" + data
def write(name, *parts):
    body = "".join(f"--XB\r\n{p}\r\n" for p in parts) + "--XB--\r\n"
    open(f"{d}/{name}", "w", newline="").write(body)
write("mp-field.mp", part('name="q"', attack))
write("mp-empty.mp", part('name="q"; filename=""', attack))
write("mp-empty-benign.mp", part('name="q"; filename=""', "hello"))
write("mp-empty-ct-first.mp", part('name="q"; filename=""', attack, "text/plain", ctype_first=True))
write("mp-unquoted.mp", part('name="q"; filename=', attack))
write("mp-single-quotes.mp", part("name=\"q\"; filename=''", attack))
write("mp-star-after.mp", part("name=\"q\"; filename=\"\"; filename*=UTF-8''x.txt", attack))
write("mp-star-before.mp", part("name=\"q\"; filename*=UTF-8''x.txt; filename=\"\"", attack))
write("mp-star-empty.mp", part("name=\"q\"; filename=\"x.txt\"; filename*=UTF-8''", attack))
write("mp-duplicate.mp", part('name="q"; filename=""; filename="x.txt"', attack))
write("mp-same-name.mp", part('name="d"; filename="a.txt"', "", "text/plain"), part('name="d"; filename=""', attack))
write("mp-browser-empty.mp", part('name="t"', "hello"),
      part('name="f"; filename=""', "", "application/octet-stream"))
write("mp-list-one-empty.mp", part('name="docs[]"; filename=""', "", "application/octet-stream"),
      part('name="docs[]"; filename="a.pdf"', "%PDF-1.4 data", "application/pdf"))
write("mp-star-same.mp", part("name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''a.txt", "data", "text/plain"))
write("mp-star-differ.mp", part("name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''b.txt", "data", "text/plain"))
write("mp-file.mp", part('name="t"', "hello"), part('name="f"; filename="f.bin"', "y" * 5000, "application/octet-stream"))
EOF2
for f in "$D"/mp-*.mp; do to_engine "$f"; done
mp_row() { # NAME STATUS RULE FILE [HOST] - a multipart body straight to the engine (gate)
  local m="mp$RANDOM"
  expect_rule "$1" "$2" "$3" "$m" gate "${5:-$A}" "/mp?m=$m" "${MP[@]}" --data-binary "@/tmp/$4"
}
mp_row "control: the attack in a field -> 403 (CRS)" 403 949110 mp-field.mp
mp_row "the attack in a part with filename=\"\" -> 400" 400 4109023 mp-empty.mp
mp_row "any data in a part with filename=\"\" -> 400" 400 4109023 mp-empty-benign.mp
mp_row "filename=\"\", Content-Type before Content-Disposition -> 400" 400 4109023 mp-empty-ct-first.mp
# these two the engine refuses itself (body parse error / strict multipart validation), before the check
mp_row "unquoted empty filename= -> 400" 400 200002 mp-unquoted.mp
mp_row "filename='' -> 400" 400 200003 mp-single-quotes.mp
# ModSecurity 2.9.17 refuses these itself (strict multipart validation / a duplicate filename), before the check
mp_row "filename=\"\" with a filename* -> 400" 400 200003 mp-star-after.mp
mp_row "filename* first, then filename=\"\" -> 400" 400 200003 mp-star-before.mp
mp_row "a file name with an empty filename* -> 400" 400 200003 mp-star-empty.mp
mp_row "filename=\"\" then filename=\"x.txt\" -> 400" 400 200002 mp-duplicate.mp
mp_row "same name: an empty real file, then filename=\"\" with data -> 400" 400 4109023 mp-same-name.mp
mp_row "browser form with an empty file input passes" 200 "" mp-browser-empty.mp
mp_row "several inputs of one name, one left empty, passes" 200 "" mp-list-one-empty.mp
mp_row "a form with a real file passes" 200 "" mp-file.mp
mp_row "a file with the same filename and filename* passes" 200 "" mp-star-same.mp
# ModSecurity 2.9.17: differing filename / filename* -> the image's 200005, in monitor mode too (4100007 removes only
# its PCRE flags there)
mp_row "filename and filename* differ -> 403" 403 200005 mp-star-differ.mp
mp_row "monitor: filename and filename* differ -> 403" 403 200005 mp-star-differ.mp $MON
# the rule's log text is fixed text and numbers: nothing from the request (a part's name) is expanded into it
python3 - "$D" <<'EOF2'
import sys
d = sys.argv[1]
for n, name in enumerate(("%{REQUEST_METHOD}", "%{REQUEST_HEADERS.Host}", "%{REQUEST_HEADERS.X-OpenWAF-Raw-Path}")):
    body = f'--XB\r\nContent-Disposition: form-data; name="{name}"; filename=""\r\n\r\ndata\r\n--XB--\r\n'
    open(f"{d}/mp-macro{n}.mp", "w", newline="").write(body)
EOF2
for n in 0 1 2; do
  to_engine "$D/mp-macro$n.mp"
  m="mpmac$n-$RANDOM"
  expect_rule "part name with a macro $n -> 400" 400 4109023 "$m" gate $A "/mp?m=$m" "${MP[@]}" --data-binary "@/tmp/mp-macro$n.mp"
  data=$(entry "$m" | jq -r '[.audit_data.messages[] | select(contains("[id \"4109023\"]"))][0]' |
    sed -n 's/.*\[data "\([^"]*\)".*/\1/p')
  check "part name with a macro $n: log text is the part's position only ($data)" \
    test "$data" = "multipart file part 1 has an empty file name and 4 bytes of content"
  check "part name with a macro $n: the audit log entry is there and holds no engine key" entry_without_key "$m"
done
# padded part header lines (about 112 KB) cost no more than an ordinary body: the script is linear
python3 - "$D" <<'EOF2'
import sys
pad = "".join(f"X-Pad-{n}: a" + " " * 4000 + "b\r\n" for n in range(28))
body = f'--XB\r\nContent-Disposition: form-data; name="f"; filename="x.txt"\r\n{pad}\r\ny\r\n--XB--\r\n'
open(sys.argv[1] + "/mp-pad.mp", "w", newline="").write(body)
EOF2
to_engine "$D/mp-pad.mp"
# default.localhost: the global 128 KiB limit (app.localhost's 8 KiB would refuse it before the script runs)
r=$(dc exec -T waf curl -s -o /dev/null -w '%{http_code} %{time_total}' -H "X-OpenWAF-Key: $KEY" -H "Host: $DEF" \
  "${MP[@]}" --data-binary @/tmp/mp-pad.mp "http://127.0.0.1:8080/mp?m=mppad")
check "padded part header lines (112 KB): inspected and passed in under 0.5 s ($r s)" \
  python3 -c "import sys; c, t = sys.argv[1].split(); sys.exit(not (c == '200' and float(t) < 0.5))" "$r"
m="mpmon-$RANDOM"
expect_status "monitor: filename=\"\" with data passes" 200 \
  gate $MON "/mp?m=$m" "${MP[@]}" --data-binary @/tmp/mp-empty-benign.mp
check "monitor: logged as would be blocked (4109024)" matched "$m" 4109024
m="mptr-$RANDOM"
code=$(http_code -H "Host: $A" "${MP[@]}" --data-binary @"$D/mp-empty.mp" "$U/mp?m=$m")
check "through Traefik: the attack in a part with filename=\"\" -> 400 by 4109023 ($code)" \
  test "$code" = 400 -a "$(blocked_by "$m")" = 4109023
MPTR=$m
expect "through Traefik: a browser form with an empty file input passes" 200 $A "${MP[@]}" \
  --data-binary @"$D/mp-browser-empty.mp" "$U/mp?m=mptr-ok"
uid=$(stored_uid "$MPTR" 4109023)
check "logs: the stored event (explain) is shown and does not hold the engine key" explain_without_key "$uid"
check "logs: category Protocol violation" \
  sh -c "docker compose exec -T backend openwaf --json logs --site $A --action all --limit 1000 |
    jq -e --arg u '$uid' '[.[] | select(.unique_id == \$u and .category == \"Protocol violation\")] | length == 1'"

echo "== a body the engine cannot finish parsing: refused with 400 in block AND monitor mode, logged"
# The phase-2 rules (custom deny rules among them) never run for such a body: it is never passed on, in any mode.
printf '%s\r\n%s\r\n\r\n%s\r\n' '--XB' 'Content-Disposition: form-data; name="a"' 'x' > "$D/trunc.mp"   # no final boundary
to_engine "$D/trunc.mp"
X=(-H "Content-Type: text/xml")
unparsed_row() { # NAME CURL_ARGS... - block site -> 400 + 4109025, monitor site -> 400 + 4109026
  local name=$1 m
  shift
  m="up$RANDOM"
  expect_status "block: $name -> 400" 400 gate $A "/up?m=$m" "$@"
  check "block: $name: logged (4109025)" matched "$m" 4109025
  m="up$RANDOM"
  expect_status "monitor: $name -> 400 too" 400 gate $MON "/up?m=$m" "$@"
  check "monitor: $name: logged as refused in monitor mode too (4109026)" matched "$m" 4109026
}
unparsed_row 'JSON cut off ({"a":)' "${J[@]}" --data-binary '{"a":'
unparsed_row 'JSON cut off ({"a":1)' "${J[@]}" --data-binary '{"a":1'
unparsed_row 'chunked JSON cut off' "${J[@]}" -H "Transfer-Encoding: chunked" --data-binary '{"a":'
unparsed_row 'XML cut off' "${X[@]}" --data-binary '<a><b>'
# a multipart body without its final boundary: ModSecurity 2.9.17 parses it in phase 2 and the image's multipart
# rules refuse it, in monitor mode too
for site in $A $MON; do
  m="up$RANDOM"
  expect_status "$site: multipart without the final boundary -> 400" 400 gate "$site" "/up?m=$m" "${MP[@]}" \
    --data-binary @/tmp/trunc.mp
  by=$(blocked_by "$m")
  check "$site: multipart without the final boundary: refused by the engine's rule ($by)" \
    sh -c "printf '%s' '$by' | grep -qE '^20000[234]$'"
done
m="upok-$RANDOM"
expect_status "control: complete JSON passes" 200 gate $A "/up?m=$m" "${J[@]}" --data-binary '{"a":1}'
check "control: nothing logged by 4109025" not_matched "$m" 4109025
for site in $A $MON; do
  expect_status "$site: a rule's own status:500 in phase 1 stays 500 (also with a cut-off body)" 500 \
    gate "$site" "/custom500p1?m=c5-$RANDOM" "${J[@]}" --data-binary '{"a":'
  expect_status "$site: a rule's own status:500 in phase 2 stays 500" 500 \
    gate "$site" "/custom500p2?m=c5-$RANDOM" "${J[@]}" --data-binary '{"a":1}'
  # a phase-2 custom deny rule cannot be skipped with a cut-off body (review of #60, M1): never passed on
  expect_status "$site: phase-2 custom deny rule, cut-off body -> 400, not passed on" 400 \
    gate "$site" "/custom500p2?m=c5-$RANDOM" "${J[@]}" --data-binary '{"a":'
  expect_status "$site: phase-2 custom deny rule, chunked cut-off body -> 400, not passed on" 400 \
    gate "$site" "/custom500p2?m=c5-$RANDOM" "${J[@]}" -H "Transfer-Encoding: chunked" --data-binary '{"a":'
done
expect_status "a site that is off: JSON cut off" 200 gate $OFF "/up?m=upoff" "${J[@]}" --data-binary '{"a":'
m="uptr-$RANDOM"
code=$(http_code -H "Host: $A" "${J[@]}" --data-binary '{"a":' "$U/up?m=$m")
check "through Traefik: block mode, JSON cut off -> 400 ($code)" test "$code" = 400
UPTR=$m
expect "through Traefik: monitor mode, JSON cut off -> 400 (not passed to the app)" 400 $MON "${J[@]}" \
  --data-binary '{"a":' "$U/up?m=uptr-mon"
uid=$(stored_uid "$UPTR" 4109025)
check "logs: blocked, category Not fully inspected" \
  sh -c "docker compose exec -T backend openwaf --json logs --site $A --action all --limit 1000 |
    jq -e --arg u '$uid' '[.[] | select(.unique_id == \$u and .action == \"blocked\" and .status == 400
      and .category == \"Not fully inspected\")] | length == 1'"
# the error document's files are reachable only through the internal error redirect: a client asking for them (or
# for the rule files next to them) gets the allow backend's empty answer (off.localhost: no CRS rule in the way)
for p in /.openwaf-engine/error /etc/modsecurity.d/owasp-crs/plugins/openwaf-gate.conf \
  /etc/modsecurity.d/owasp-crs/plugins/openwaf-body-refused.asis; do
  out=$(dc exec -T waf curl -s -i -H "X-OpenWAF-Key: $KEY" -H "Host: $OFF" "http://127.0.0.1:8080$p")
  check "$p: not served from the rules dir" sh -c "printf '%s' \"\$1\" | head -1 | grep -q ' 200' &&
    ! printf '%s' \"\$1\" | grep -q 'OPENWAF_KEY_RX\|could not be parsed'" _ "$out"
done

echo "== a body the engine cannot finish parsing: the per-app relax header survives the 400 (review of #60, L1)"
{ cat limits.yml; echo "labels: {allowed: true, stricter_only: false}"; } > run/relax.yml
backend_config run/relax.yml
check "apply (labels may relax protection)" ow apply
relax() { # PATH CURL_ARGS... - the X-OpenWAF-Labels-Relax header of the engine's answer ("" = none)
  local path=$1
  shift
  dc exec -T waf curl -s -D - -o /dev/null -H "X-OpenWAF-Key: $KEY" -H "Host: $A" "$@" "http://127.0.0.1:8080$path" |
    tr -d '\r' | sed -n 's/^[Xx]-[Oo]pen[Ww][Aa][Ff]-[Ll]abels-[Rr]elax: *//p'
}
check "control: a normal answer carries X-OpenWAF-Labels-Relax: 1" \
  test "$(relax "/rx?m=rx1" "${J[@]}" --data-binary '{"a":1}')" = 1
check "the 400 for a cut-off body carries it too" test "$(relax "/rx?m=rx2" "${J[@]}" --data-binary '{"a":')" = 1
backend_config limits.yml
check "back to limits.yml" ow apply

