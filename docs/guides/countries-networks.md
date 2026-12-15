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

### Let's Encrypt and other validators

Traefik answers Let's Encrypt's HTTP-01 challenge (`/.well-known/acme-challenge/...`) with its own router, behind the
entrypoint middlewares - so the WAF sees every validation request, and validators connect from datacenters in many
countries (and, for IP certificates, to the bare IP address). `network_exempt_paths` (default `/.well-known/`) skips
the country, Tor / VPN / datacenter and direct-IP rules for these paths:

```yaml
network_exempt_paths: [/.well-known/]   # the default; [] = no exemption
```

- Only plain validation fetches skip them: `GET` or `HEAD`, no query string (not even a bare `?`), no request body.
  `/.well-known/x?rest_route=...` (routed into WordPress by its front controller) or a `POST` is checked like any
  request.
- The path must be plain: a request whose path has `%`-encoding, `;`, a backslash, `//` or dot segments is never
  exempt (validators send plain paths). Matching is case-sensitive.
- `/.well-known/` (the default) covers every plain `GET` below it for clients from blocked networks or countries -
  including WebSocket upgrades to such a path. List narrower paths (e.g. `/.well-known/acme-challenge/`) if you
  serve anything else there.
- Only those three rule groups are skipped: the IP block list, access rules, URL allowlist, rate limits and the OWASP
  rules still apply.
- `openwaf status` (and the UI overview) warns when a blocking country, network or direct-IP rule is on and no entry
  covers `/.well-known/acme-challenge/` ("Let's Encrypt renewals will fail").

!!! tip
    Start with `monitor` and check `openwaf logs --action monitored` before you block VPNs or datacenters: many
    real users and services use them.

## Safety checks on downloads

Before a new list is used, OpenWAF checks it:

- Entries in private or special-purpose address space are dropped.
- Very wide ranges are dropped, also after merging: wider than `/8` (IPv4) or `/16` (IPv6) for Tor, VPN,
  datacenter, crawler and relay lists, wider than `/6` or `/12` for the country database.
- An update that changes a list in use too much is refused, and the old list stays: more than half of its entries
  added or removed, more than half of its addresses removed, or more new address space than half of the list's
  (at least a `/16` / `/44`, at most a `/8` / `/32`). For the country database: more than 10% of the IPv4 addresses
  moved to other countries. `openwaf status` and the web UI show the refusal.

### A refused update

1. The refused download is **kept for review**: `deploy/data/backend/lists/<name>.refused.txt` (for example
   `vpn.refused.txt`), with its SHA-256 in the backend's state. Look at it, or compare it with the list in use.
2. If the change is expected, **accept** it:

    ```sh
    docker exec openwaf-backend openwaf lists update --accept-large-change vpn
    ```

    (One or more list names; in the UI: **Accept new list…**; REST / MCP: `accept_large_change`.) This downloads the
    list again and applies it only if it matches the refused list **currently** in `<name>.refused.txt` (same
    SHA-256); a different download is refused and stored there instead.

    !!! warning "Re-check the file right before you accept"
        The automatic update keeps running. If it refuses a newer download while you review, it **replaces**
        `<name>.refused.txt` (and its SHA-256), and accepting then applies that newer content, not the one you looked
        at. Look at `<name>.refused.txt` again right before you accept. Binding the acceptance to the reviewed
        content is [issue #17](https://github.com/zeeemughal/openwaf-traefik/issues/17).

    Even when accepting, a list may not grow by more than four `/8`s
    (IPv4) or a `/20` (IPv6) at once. A refused country database is accepted only for the same version.
3. `--force` is something else: it only downloads again even when the source says nothing changed. It never
   accepts a refused update.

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
