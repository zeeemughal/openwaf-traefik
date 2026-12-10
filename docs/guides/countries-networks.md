# Countries, VPN and datacenter lists

OpenWAF can block (or only allow) **countries**, and block or log **Tor**, **VPN** and **datacenter / hosting**
networks - where most bots run. The lists are downloaded by your server, never bundled.

## 1. Download the lists

```sh
docker exec openwaf-backend openwaf lists update
docker exec openwaf-backend openwaf lists status
```

All six sources take about 40 seconds. After that, the backend updates the lists your config uses **once a day** by
itself (`OPENWAF_LISTS_UPDATE_INTERVAL`, at least 3600 s; [how to set it](../reference/environment.md#set-backend-variables)).
A failed download keeps the list you have.

!!! info "Rules need data"
    A country or network rule without its list is refused with "run `openwaf lists update`". OpenWAF never skips
    such a rule silently: an "allow only these countries" rule without data would lock everyone out.

## 2. Configure

These settings have no CLI command yet (the web UI shows them read-only). Add them to `openwaf.yml`
([how to edit it](index.md#edit-openwafyml-by-hand)), then run `openwaf validate` and `openwaf apply`.

### Countries

```yaml
countries:
  mode: block            # off | block (deny these) | allow (only these; private networks always allowed)
  list: [XX, YY]         # two-letter country codes
  exempt_paths: [/.well-known/]   # certificates keep working
  database: user         # user (ip-location-db, daily, public domain) | dbip (DB-IP Lite, monthly, CC BY 4.0)
```

Per site, a country rule can follow the global rule, change it, or use its own:

```yaml
countries:
  mode: block
  list: [XX]
  sites:
    shop.example.com: {setting: changes, add: [YY]}          # global list plus YY
    intranet.example.com: {setting: own, own_mode: allow, own_list: [ZZ]}
    api.example.com: {setting: "off"}                         # no country rule
```

### Tor, VPN and datacenter networks

```yaml
anon:
  tor: block             # off | monitor (log) | block
  vpn: monitor
  datacenter: "off"
  allow_crawlers: true   # Google and Bing crawlers are never treated as datacenter traffic
  allow_relay: true      # Apple iCloud Private Relay is never treated as VPN traffic
  paths: [/login, /wp-login.php]   # optional: only these path prefixes (empty = all)
  exempt_sites: [api.example.com]  # optional
```

!!! tip
    Start with `monitor` and check `openwaf logs --action monitored` before you block VPNs or datacenters: many
    real users and services use them.

## Safety checks on downloads

Before a new list is used, OpenWAF checks it:

- Entries in private or special-purpose address space are dropped.
- Very wide ranges are dropped, also after merging: wider than `/8` (IPv4) or `/16` (IPv6) for Tor, VPN,
  datacenter, crawler and relay lists, wider than `/6` or `/12` for the country database.
- An update that changes a list in use too much is refused, and the old list stays: more than half of its entries
  added or removed, more than half of its addresses removed, or more than a `/8` (IPv4) / `/32` (IPv6) of addresses
  added. `openwaf status` and the web UI show the refusal.
- If the change is expected, check it, then apply it with `openwaf lists update --accept-large-change vpn` (one or
  more list names; in the UI: **Accept new list…**). `--force` only downloads again.

## Sources and licenses

| List | Source | License | Updates |
|---|---|---|---|
| Countries (default) | [ip-location-db](https://github.com/sapics/ip-location-db) `user-country` | Public domain (PDDL) | daily |
| Countries (optional) | [DB-IP](https://db-ip.com) IP to Country Lite | CC BY 4.0, "IP Geolocation by DB-IP" | monthly |
| Tor exit nodes | [Tor Project](https://check.torproject.org/torbulkexitlist) | public | daily |
| VPN and datacenter ranges | [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) | MIT | daily |
| Crawler allowances | Google and Bing published crawler ranges | published | daily |
| iCloud Private Relay | Apple published egress ranges | published | daily |

All options: [`countries`](../reference/configuration.md#countries) and
[`anon`](../reference/configuration.md#anon-anonymous-networks).
