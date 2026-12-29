#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Shared helpers for the e2e sections (sourced by test.sh and by every section; safe to source twice).
# Requirements on the host: docker compose, curl, jq.
# shellcheck disable=SC2034  # variables are used by the sections that source this file

dc() { docker compose "$@"; }
U=http://127.0.0.1:8000           # protected entrypoint (Traefik -> OpenWAF plugin -> engine)
BARE=http://127.0.0.1:8001        # entrypoint without WAF (comparison only)
SQLI_QS="?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
TOKEN=e2e-test-token-not-a-secret-0123456789  # REST API token of the e2e backend (test only)
ENGINE_KEY=e2e-engine-key-not-a-secret-0123456789  # run/dynamic/openwaf/engine-key: engineKeyFile of waf@file (test only)
KEY_GID=4242  # OPENWAF_ENGINE_KEY_GID of the backend (docker-compose.yml): Traefik as a non-root user in this group
WRONG_KEY=e2e-wrong-engine-key-not-a-secret-0123456  # run/dynamic/wrongkey/engine-key (waf-wrongkey@file)
: "${pass:=0}" "${fail:=0}"

result() { # NAME RC [DETAIL] - count and print one check
  if [ "$2" = 0 ]; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1${3:+: $3}"; fi
}
check() { # NAME COMMAND... - passes when the command succeeds (output hidden)
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then result "$name" 0; else result "$name" 1; fi
}
http_code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
expect() { # NAME EXPECTED_STATUS HOST CURL_ARGS... - HTTP status of a request with this Host header
  local name=$1 want=$2 host=$3 got
  shift 3
  got=$(http_code -H "Host: $host" "$@")
  if [ "$got" = "$want" ]; then result "$name ($got)" 0; else result "$name" 1 "expected $want got $got"; fi
}
watcher_status() { jq -r .result run/status/reload.json 2>/dev/null; }
wait_status() { # RESULT - wait up to 20 s for the engine watcher to report it
  local _
  for _ in $(seq 1 20); do
    [ "$(watcher_status)" = "$1" ] && return 0
    sleep 1
  done
  return 1
}
ow() { dc exec -T backend openwaf "$@"; }
# a one-off root job in the compose file's helper service (the allow image; Dependabot keeps its pin in step): runs
# deploy/engine-key.sh as root like `sudo` on a server, and removes run dirs that belong to the engine's uid
as_root() { dc run --rm --no-deps -T "$@"; }
api_status() { # PATH [TOKEN] - HTTP status of a REST API call, from another container (the port is not published)
  local auth=()
  [ -n "${2:-}" ] && auth=(--header "Authorization: Bearer $2")
  # busybox wget prints the status as a header line (-S) or, for errors, in its error message
  dc exec -T traefik wget -q -S -O /dev/null ${auth[@]+"${auth[@]}"} "http://backend:8080$1" 2>&1 |
    grep -o 'HTTP/1\.[01] [0-9]*' | tail -1 | cut -d' ' -f2
}
backend_config() { dc exec -T backend sh -c 'cat > /data/openwaf.yml' < "$1"; }
backend_md5() { dc exec -T backend md5sum "$1" | cut -c1-32; }
# checksum of the engine's rules dir, computed inside the engine exactly like engine/watcher.sh does
# (the backend's Python implementation, openwaf.apply.watcher_checksum, is tested against the same pipeline)
rules_checksum() {
  dc exec -T waf sh -c 'find /etc/modsecurity.d/owasp-crs/plugins -type f -exec md5sum {} + | sort | md5sum | cut -c1-32'
}
audit_ip() { # MARKER - client IP of the last audit log entry whose request contains MARKER
  grep -a "$1" run/logs/audit.log | tail -1 | jq -r .transaction.remote_address
}
client_ip() { # the IP the engine sees for requests from this host
  local marker="ipcheck$RANDOM"
  curl -s -o /dev/null -H "Host: app.localhost" "$U/?$marker=1%27%20OR%201=1--"
  sleep 1
  audit_ip "$marker"
}

stack_up() { # fresh run dirs, start the stack, wait until the WAF blocks an attack through Traefik
  if [ -d run/dynamic/openwaf ]; then # owned by uid 999 since the last run (engine-key.sh as root): remove it as root
    as_root -v "$PWD/run/dynamic:/d" helper rm -rf /d/openwaf >/dev/null 2>&1
  fi
  rm -rf run && mkdir -p run/rules run/logs run/status run/dynamic
  cp ../../engine/rules/* run/rules/ && cp dynamic/*.yml run/dynamic/
  mkdir -p run/dynamic/openwaf run/dynamic/wrongkey
  printf '%s\n' "$ENGINE_KEY" > run/dynamic/openwaf/engine-key
  printf '%s\n' "$WRONG_KEY" > run/dynamic/wrongkey/engine-key
  chmod -R a+rwX run # shared run dirs (engine uid 999, backend uid 999, this user) - the key dir is set up below
  # the engine key in a subdirectory of Traefik's dynamic configuration dir (the plugin's engineKeyFile; the backend
  # mounts only that subdirectory), and its digest in the engine's initial rules: the documented engine-only setup,
  # run as root (sudo on a server) - the key dir and file then belong to the backend (999:999, 755 / 640, file group
  # KEY_GID: OPENWAF_ENGINE_KEY_GID as for the backend)
  as_root -e OPENWAF_ENGINE_KEY_GID=$KEY_GID -v "$PWD/run:/e2e" -v "$PWD/../../deploy/engine-key.sh:/engine-key.sh:ro" helper \
    sh /engine-key.sh /e2e/dynamic/openwaf /e2e/rules >/dev/null || { echo "engine-key.sh failed"; exit 1; }
  local out
  out=$(dc up -d --build --quiet-pull 2>&1) || { echo "compose up failed:"; echo "$out" | tail -40; dc logs --tail 50; exit 1; }
  local _
  for _ in $(seq 1 60); do # ready = the WAF answers through Traefik (attack blocked)
    [ "$(http_code -H "Host: app.localhost" "$U/?id=1%27%20OR%201=1--")" = 403 ] && return 0
    sleep 2
  done
  echo "stack did not become ready"
  dc logs --tail 50
  exit 1
}
stack_down() { # the EXIT trap: on a failure first the containers' logs (the stack is gone after this, so a later CI
  local rc=$? # step could not print them), then stop the stack unless KEEP=1
  if [ "$rc" != 0 ] || [ "${fail:-0}" != 0 ]; then
    [ -n "${GITHUB_ACTIONS:-}" ] && echo "::group::container logs (last 100 lines per container)"
    echo "== container logs (exit status $rc, $fail failed)"
    dc logs --no-color --tail 100
    [ -n "${GITHUB_ACTIONS:-}" ] && echo "::endgroup::"
  fi
  [ "${KEEP:-0}" = 1 ] || dc down -v >/dev/null 2>&1
  return "$rc"
}
