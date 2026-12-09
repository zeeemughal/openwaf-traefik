#!/bin/sh
# OpenWAF engine watcher – runs inside the official owasp/modsecurity-crs:apache image (no image changes).
# When the OpenWAF rule files change, test the Apache config and reload gracefully; report the result for the
# dashboard. A failed test leaves the running config untouched (the dashboard restores the previous rule files).
RULES=${OPENWAF_RULES:-/etc/modsecurity.d/owasp-crs/plugins}
STATUS=${OPENWAF_STATUS:-/var/openwaf/status/reload.json}
INTERVAL=${OPENWAF_INTERVAL:-2}
sum() { find "$RULES" -type f -exec md5sum {} + 2>/dev/null | sort | md5sum | cut -c1-32; }
report() { printf '{"result":"%s","time":%s,"checksum":"%s","message":"%s"}\n' "$1" "$(date +%s)" "$2" \
             "$(printf '%s' "$3" | tr '\n"\\' "   " | cut -c1-500)" > "$STATUS.tmp" && mv "$STATUS.tmp" "$STATUS"; }
# wait for Apache to be up before the first comparison
until [ -s /usr/local/apache2/logs/httpd.pid ]; do sleep 1; done
last=$(sum); report started "$last" "watching $RULES"
while sleep "$INTERVAL"; do
  now=$(sum)
  [ "$now" = "$last" ] && continue
  last=$now
  if out=$(httpd -t 2>&1); then
    httpd -k graceful 2>&1 && report reloaded "$now" "config test ok" || report error "$now" "graceful reload failed"
  else
    report invalid "$now" "$out"
  fi
done
