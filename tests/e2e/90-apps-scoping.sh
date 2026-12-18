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
plan_hosts() { ow --json app list | jq -r '.plan.hosts[] | "\(.host) \(.ambiguous != "")"' | sort | tr '\n' ' '; }

echo "== apps: scoping through Traefik (fuzz)"
backend_config scoping.yml
check "app list reads the routers (snapshot)" ow app list
check "apply with the app plan" ow apply
want="s1.fuzz.localhost false s2.fuzz.localhost false s3.fuzz.localhost false s4.fuzz.localhost true "
got=$(plan_hosts)
result "plan: 4 hosts, only s4 ambiguous (explicit priority)" "$([ "$got" = "$want" ] && echo 0 || echo 1)" "$got"
[ "$got" = "$want" ] || ow --json app list | jq -c '.plan.hosts[] | {host, ambiguous}'

check "fixed cases + seeded fuzz (seed ${FUZZ_SEED:-4242}, ${FUZZ_COUNT:-300} requests): never looser, engine = model" \
  fuzz "${FUZZ_SEED:-4242}" "${FUZZ_COUNT:-300}" --fixed
jq -c '{requests, routed, skipped, engine_off, violations: (.violations | length),
  model_mismatches: (.model_mismatches | length)}' "run/fuzz-${FUZZ_SEED:-4242}.json" 2>/dev/null
expect "an app in block mode blocks (s1 /api, SQLi)"   403 s1.fuzz.localhost "$U/api/x$SQLI_QS"
expect "an app in monitor mode logs only (s1 /, SQLi)" 200 s1.fuzz.localhost "$U/x$SQLI_QS"
expect "an app switched off (s1 /api/admin, SQLi)"      200 s1.fuzz.localhost "$U/api/admin$SQLI_QS"
# Traefik routes /%2Fapi/admin to the site (monitor): the engine sees an encoded path -> the strictest (block)
expect "s1 /%2Fapi/admin: unclean -> the strictest"     403 s1.fuzz.localhost "$U/%2Fapi/admin$SQLI_QS" --path-as-is
# Traefik cleans //api/admin to /api/admin and routes it to the admin app (off): the engine follows
expect "s1 //api/admin: cleaned by Traefik -> admin (off)" 200 s1.fuzz.localhost "$U//api/admin$SQLI_QS" --path-as-is
expect "ambiguous host s4: the strictest (block)"       403 s4.fuzz.localhost "$U/x$SQLI_QS"
backend_config openwaf.yml
check "back to the base config" ow apply
