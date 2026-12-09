#!/bin/sh
# OpenWAF engine watcher – runs inside the official owasp/modsecurity-crs:apache image (no image changes).
# When the OpenWAF rule files change, test the Apache config and reload gracefully; report the result in
# reload.json for the backend. A failed test leaves the running config untouched (the backend then restores the
# previous rule files; without the backend, fix the files by hand).
set -u
RULES=${OPENWAF_RULES:-/etc/modsecurity.d/owasp-crs/plugins}
STATUS=${OPENWAF_STATUS:-/var/openwaf/status/reload.json}
INTERVAL=${OPENWAF_INTERVAL:-2}

# checksum over every file in the rules dir (the backend computes the same: openwaf.apply.watcher_checksum)
sum() { find "$RULES" -type f -exec md5sum {} + 2>/dev/null | sort | md5sum | cut -c1-32; }

# report RESULT CHECKSUM MESSAGE -> {"result":..,"time":..,"checksum":..,"message":..}
# The message is made JSON-safe by replacing newlines, double quotes and backslashes with spaces (tr) and is cut
# to 500 characters; written to a temp file and renamed so readers never see a partial file.
report() {
  msg=$(printf '%s' "$3" | tr '\n"\134' '   ' | cut -c1-500)
  printf '{"result":"%s","time":%s,"checksum":"%s","message":"%s"}\n' "$1" "$(date +%s)" "$2" "$msg" > "$STATUS.tmp" \
    && mv "$STATUS.tmp" "$STATUS"
}

# wait for Apache to be up before the first comparison
until [ -s /usr/local/apache2/logs/httpd.pid ]; do sleep 1; done
last=$(sum)
report started "$last" "watching $RULES"
while sleep "$INTERVAL"; do
  now=$(sum)
  [ "$now" = "$last" ] && continue
  last=$now
  if out=$(httpd -t 2>&1); then
    if httpd -k graceful 2>&1; then
      report reloaded "$now" "config test ok"
    else
      report error "$now" "graceful reload failed"
    fi
  else
    report invalid "$now" "$out"
  fi
done
