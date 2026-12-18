#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Apps (membership only): suggested apps from Traefik's API, configure, automatic joining by backend URL name and
# Traefik service, an `app:` option on a file middleware, the rules unchanged, app settings refused.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh

apps_json() { ow --json app list; }
suggested_shop() { # the id of the suggested group: every route on shop's service / backend URL name (opt too: with
  # no app named blog yet, its app: option names an unknown app and is ignored)
  apps_json | jq -r '.suggestions[] | select(.routes == ["opt.apps.localhost", "shop.apps.localhost",
    "shop.apps.localhost/api", "shop2.apps.localhost", "www.shop.apps.localhost"]) | .id'
}
member() { # ROUTE APP VIA
  apps_json | jq -e --arg r "$1" --arg a "$2" --arg v "$3" \
    '.routes[] | select(.route == $r and .status == "member" and .app == $a and .via == $v)' >/dev/null
}
refused_settings() {
  printf 'apps: {shop: {routes: [shop.apps.localhost], mode: monitor}}\n' |
    dc exec -T backend openwaf validate - 2>&1 | grep -q "app settings are not enforced yet"
}

echo "== apps: membership from Traefik's API (nothing enforced yet)"
backend_config openwaf.yml
check "apply the base config" ow apply
expect "a router with an app: option loads (Traefik accepts the option)" 200 opt.apps.localhost "$U/"
check "suggested app: shop's routes grouped (same URL name / same service)" test -n "$(suggested_shop)"
before=$(rules_checksum)
check "configure the suggested app" ow app configure "$(suggested_shop)" --name shop
check "anchor" member shop.apps.localhost shop anchor
check "configure wrote the group's routes as anchors" \
  sh -c 'docker compose exec -T backend openwaf --json config | jq -e ".apps.shop.routes | length == 5" >/dev/null'
check "remove two anchors: they join again automatically (same Traefik service)" \
  ow app set shop --remove-route www.shop.apps.localhost --remove-route opt.apps.localhost
check "same Traefik service: automatic" member www.shop.apps.localhost shop automatic
check "remove the path anchor: same backend URL name: automatic" ow app set shop --remove-route shop.apps.localhost/api
check "same backend URL name: automatic" member shop.apps.localhost/api shop automatic
check "a second app" ow app set blog --route blog.apps.localhost
check "app: option on a file middleware wins over automatic joining" member opt.apps.localhost blog "file option"
joins() { ow audit -n 100 | jq -s '[.[] | select(.interface == "discovery" and .command == "app membership: joined")]
  | length'; }
check "joins recorded in the audit trail" test "$(joins)" -ge 3
check "REST API: GET /api/apps" test "$(api_status /api/apps "$TOKEN")" = 200
check "the rules are unchanged by apps" test "$(rules_checksum)" = "$before"
check "app settings refused until enforced" refused_settings
check "remove the apps" sh -c 'docker compose exec -T backend openwaf app remove shop >/dev/null &&
  docker compose exec -T backend openwaf app remove blog >/dev/null'
