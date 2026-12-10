#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Re-record backend/tests/fixtures/events.json from the real stack (Traefik + plugin + CRS engine + backend):
# known requests against a block site and a monitor site, then their audit log entries with the expected labels.
# Usage: tests/e2e/record-fixtures.sh       (starts and stops the e2e stack; needs docker compose, curl, jq, python3)
set -u
cd "$(dirname "$0")" || exit 1
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
trap 'dc down -v >/dev/null 2>&1' EXIT
SECTIONS=none KEEP=1 ./test.sh >/dev/null || { echo "stack did not start"; exit 1; }
backend_config security.yml # global monitor, app.localhost block, /admin/ only from 192.0.2.0/24
ow apply >/dev/null || { echo "apply failed"; exit 1; }
: > run/logs/audit.log

send() { # MARKER HOST QUERY [CURL_ARGS...]
  local marker=$1 host=$2 query=$3
  shift 3
  curl -s -o /dev/null -H "Host: $host" "$@" "$U/fx-$marker/$query"
}
for site in block:app.localhost monitor:monitor.localhost; do
  label=${site%%:*}
  host=${site#*:}
  send "sqli-$label" "$host" "?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
  send "xss-$label" "$host" "?q=%3Cscript%3Ealert(1)%3C/script%3E"
  send "lfi-$label" "$host" "?f=../../../../etc/passwd"
  send "rfi-$label" "$host" "?url=http://203.0.113.5/shell.txt?"
  send "rce-$label" "$host" "?cmd=%3Buname%20-a"
  send "scanner-$label" "$host" "" -A "Nikto/2.5.0"
done
curl -s -o /dev/null -H "Host: app.localhost" "$U/admin/?fx=access-block"
# request bodies (form, JSON, nested JSON): the explain suggestions take the variable name from these events
sqli="1' UNION SELECT password FROM users--"
send sqliform-block app.localhost "" --data-urlencode "sql=$sqli" --data-urlencode "limit=10"
send sqlijson-block app.localhost "" -H "Content-Type: application/json" \
  --data "$(jq -cn --arg s "$sqli" '{sql: $s, limit: 10}')"
send sqlinested-block app.localhost "" -H "Content-Type: application/json" \
  --data "$(jq -cn --arg s "$sqli" '{query: {sql: $s}, page: 1}')"
sleep 2
python3 ../../backend/tests/fixtures/record_events.py run/logs/audit.log ../../backend/tests/fixtures/events.json
