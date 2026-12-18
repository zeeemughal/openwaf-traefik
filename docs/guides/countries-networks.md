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
- An update that changes a list in use far more than normal churn is **held**: the list in use stays, and the next
  download is checked again (see below). Held when it:
    - adds or removes more than half of the entries (a list that doubles or empties out),
    - removes more than half of an IP version's addresses,
    - adds more address space than half of the list's - at least a `/16` / `/44` - and in any case a `/8` (IPv4) or
      a `/22` (IPv6) or more. The added space is counted **gross**: a swap (a hosting `/8` removed, a broadband `/8`
      added) is a change of a `/8`, not of nothing.

    For the country database: more than 10% of the IPv4 addresses moved to other countries.

The limits are calibrated on a year of the X4BNet lists (one download a day): the largest day added 0.92 x `/8` of
IPv4 to the datacenter list (99% of the days: less than 0.54 x `/8`) and 0.51 x `/24` of IPv6 (IPv6 changes daily
only since late October 2026). A new provider's IPv6 allocation (typically a `/29`) is normal churn.

### A held update

- **A temporary problem resolves itself.** Every automatic round (daily) compares the new download with the list in
  use again; as soon as a download is normal, it is applied and the hold ends. If the source goes back to the list in
  use, the hold ends too. **An abnormal list that keeps coming back is never applied by itself**: it stays held
  until you accept it (below) - also a lasting reorganisation of the source, for example a list that gains IPv6 for
  the first time.
- **A list in use that is weeks old** because downloads failed or were not made is compared with weeks of churn:
  the limit for added space grows with its age - x1 for three weeks, then in proportion (x2 at six weeks), never
  more than four `/8`s / a `/20` (the limit for accepted updates, below). The clock stops when a hold starts: while
  an update is held, the limit stays as it was at the hold, so waiting never wears a hold down.
- **Tor, VPN and datacenter in `monitor` mode use the held list** (it only logs, it cannot block anyone); the UI marks
  it **held list used in monitor mode**. **`block` never uses a held list**: switching such a category to `block`
  uses the list in use (the last accepted one) - by itself, with the next apply. The crawler and relay exemptions
  never use a held list.
- `openwaf status`, the UI and the audit trail show why it is held and what it changes, for example
  `IPv4: added /8, the limit is less than /8 for a list in use 1 day old (IPv4: added /8 (4.1% of the list);
  entries: 1 added, 0 removed of 54581)`. A routine update reads like `IPv6: added ~1.1 x /29 (0.065% of the list),
  removed ~14 x /29 (0.8% of the list)`.

To look at it or apply it now:

1. The held download is **kept for review**: `deploy/data/backend/lists/<name>.refused.txt` (for example
   `vpn.refused.txt`), with its SHA-256 in the backend's state. Look at it, or compare it with the list in use.
2. If the change is expected, **accept** it:

    ```sh
    docker exec openwaf-backend openwaf lists update --accept-large-change vpn
    ```

    (One or more list names; in the UI: **Accept new list…**; REST / MCP: `accept_large_change`.) This downloads the
    list again and applies it only if it matches the held list **currently** in `<name>.refused.txt` (same
    SHA-256); a different download is held and stored there instead.

    !!! warning "Re-check the file right before you accept"
        The automatic update keeps running. If it holds a newer download while you review, it **replaces**
        `<name>.refused.txt` (and its SHA-256), and accepting then applies that newer content, not the one you looked
        at. Look at `<name>.refused.txt` again right before you accept. Binding the acceptance to the reviewed
        content is [issue #17](https://github.com/zeeemughal/openwaf-traefik/issues/17).

    Even when accepting, a list may not grow by more than four `/8`s
    (IPv4) or a `/20` (IPv6) at once. A held country database is accepted only for the same version.
3. `--force` is something else: it only downloads again even when the source says nothing changed. It never
   accepts a held update.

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
