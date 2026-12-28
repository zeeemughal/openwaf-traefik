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
      a `/23` (IPv6) or more. The added space is counted **gross**: a swap (a hosting `/8` removed, a broadband `/8`
      added) is a change of a `/8`, not of nothing,
    - adds, compared with the list that was in use 30 days ago, two `/8`s / a `/22` or more (the **30-day budget**:
      a change split into pieces over several days adds at most that much a month),
    - contains, within 30 days of the last hold, a day's allowance or more of the space the held updates added (the
      day's limit above: less than a `/8` / a `/23`, at most half of the list) - counted on the new list as a whole,
      not only on what it adds. So a held change never comes back whole, but a part just under a day's allowance can
      apply at once, within the 30-day budget; the rest only when no hold has happened for 30 days. The day's normal
      churn still applies.

    For the country database, a new database from the same source is held when:

    - it has less than half or more than twice the ranges of the database in use,
    - more than 10% of all IPv4 addresses change country, or more than 5% compared with the database in use 30
      days ago,
    - a country your rules use loses or gains too much of its addresses, **and** at least a `/16` (IPv4) / a `/32`
      (IPv6). Gains and losses are checked for every country a rule uses, blocked or allowed, and are counted on the
      country's own ranges before and after - wherever they went or came from:

      | Source | Per update | Compared with 30 days ago |
      |---|---|---|
      | user-country | more than 10%, or a `/8` (IPv4) / a `/20` (IPv6) or more | more than 20%, or two `/8`s / two `/20`s or more |
      | DB-IP (IPv4 only) | more than 30%, or four `/8`s or more | the same (one release a month) |

      DB-IP's IPv6 is checked by the ranges check only: its monthly releases move very large IPv6 blocks between
      countries, so a per-country limit would hold almost every release. With DB-IP, country rules get no
      per-country check for IPv6; use user-country if that matters to you.

    These checks catch wholesale changes to the countries your rules use. They cannot detect a small range being
    moved from one country to another: a change below the limits above applies like normal churn.

    "The countries your rules use" are all countries of the global rule and of every site's rule, blocked or
    allowed (a country can be both). A country that you add to a rule is checked from the next download on, also
    against the database in use 30 days ago: if it changed a lot in that time while no rule used it, the next update
    is held - review it, or it applies by itself once the copy from before the change is more than 30 days old
    (copies are kept at most once a week).

    Unlike the other lists, a country database hold that only the 30-day check makes ends by itself: the copy it is
    compared with is replaced by a copy of the database in use once that one is 30 days old (at most about 37 days
    after the hold started). A change that is too large for one update stays held until a normal download or an
    accept. If the newest DB-IP month cannot be downloaded, a hold stays as it is until that month is checked again.

    The first download and a switch of the source (user-country / DB-IP) are not compared with anything: the two
    sources differ by design, and switching is your choice. If the copies for the 30-day check
    (`lists/history/geo/`) are missing or cannot be read, the next update is held until you accept it or switch the
    source; an install from before 0.1.6, which has no copies yet, starts them with the database in use.

    The limits were replayed on public history of both sources. user-country (60 daily updates and 33 30-day
    windows, October - December 2026), with every country in use: only VG and SC would have been held for IPv4 (small
    offshore registrations that change often) and five small countries once each for IPv6; no large country. DB-IP
    (27 monthly releases, August 2024 - December 2026) moves large parts of some countries at once (GB -27% and CA
    -26% of their IPv4, the US up to 3.1 `/8`s in one release); with the limits above 5 of the 27 releases would have
    been held, for VG and four small countries.

The limits are calibrated on a year of the X4BNet lists (one download a day). The largest gross added space of the
datacenter list was 0.92 x `/8` IPv4 in a day (99% of the days: less than 0.54 x `/8`), 1.11 x `/8` in 30 days, 1.27
x `/8` in 37 days and 2.15 x `/8` in 90 days. IPv6 changes daily only since late October 2026, so its figures rest on
46 days: 0.51 x `/24` in a day, 0.74 in a week, 1.56 in 30 days (17 windows), 1.71 in 37. A new provider's IPv6 allocation (typically a `/29`)
is normal churn.

### A held update

- **A temporary problem resolves itself.** Every automatic round (daily) compares the new download with the list in
  use again; as soon as a download is normal, it is applied and the hold ends. If the source goes back to the list in
  use, the hold ends too. **An abnormal list that keeps coming back whole is never applied by itself**: it stays held
  until you accept it (below), also a lasting reorganisation of the source, for example a list that gains IPv6 for
  the first time. Parts of it are limited by the cooling-off above.
- **A list in use that is old** because downloads failed for network reasons (unreachable, timed out, an HTTP
  error) or were not made is compared with more churn - a source that serves a list failing the checks (too few
  entries, ranges that merge too wide) does not make it older: for a list in
  use more than a week old the limit is two `/8`s / a `/22`, for more than 30 days three `/8`s / a `/21` - never more,
  however old (the largest 90-day change seen was 2.15 x `/8`). After such a catch-up the 30-day budget counts the
  outage as part of its window, so the next normal update is not held. While an update is held, the age stays as it was when
  the hold started, so waiting never wears a hold down; without a valid record of the age (a lost `state.json`, a
  hold from 0.1.3) the strictest limit applies.
- **Tor, VPN and datacenter in `monitor` mode use the held list** (it only logs, it cannot block anyone), in its own
  file (`<name>-held.txt` in the engine's rules); the UI marks it **held list used in monitor mode**. A held list with
  too many new entries (a list that doubles) is not used. **`block` never uses a held list**: switching such a category
  to `block` uses the list in use (the last accepted one) - by itself, with the next apply. The crawler and relay
  exemptions never use a held list.
- `openwaf status`, the UI and the audit trail show why it is held and what it changes, for example
  `IPv4: added /8, the limit is less than /8 for a list in use 1 day old (IPv4: added /8 (4.1% of the list);
  entries: 1 added, 0 removed of 54581)`. A routine update reads like `IPv6: added ~1.1 x /29 (0.065% of the list),
  removed ~14 x /29 (0.8% of the list)`.
- The accepted copies for the 30-day budget are kept compressed in `lists/history/<name>/` (about a month of them).
  One list update runs at a time: a second one started meanwhile (the UI, the CLI) fails at once with "another list
  update is running". Each download has **5 minutes for the whole request** (DNS lookup, connecting - all of the
  source's addresses together -, TLS, headers and body) and 15 s for each connect attempt or read, so one
  unreachable source cannot stall a round for long (a download given up at the deadline may still run in
  the background for a while; nothing it receives is used). Each list's outcome is saved as soon as it is known: status
  is current during a long round, and an interrupted round keeps what it finished.
- A hold is shown (status, CLI, UI, REST, MCP) and can be accepted only while its held list
  (`<name>.refused.txt`) is there with the recorded SHA-256. A record without it is shown as "a hold is recorded,
  but its held list is missing or changed - nothing to accept"; the next download checks the list again. A hold
  recorded by 0.1.3 is kept with the strictest limits and marked `legacy`.

To look at it or apply it now:

1. The held download is **kept for review**: `deploy/data/backend/lists/<name>.refused.txt` (for example
   `vpn.refused.txt`), with its SHA-256 in the backend's state. Look at it, or compare it with the list in use.
2. If the change is expected, **accept exactly the list you reviewed** - by its SHA-256, which `openwaf lists
   status`, `openwaf status` and the UI show next to the summary:

    ```sh
    docker exec openwaf-backend openwaf lists status          # HELD sha256 1a2b3c4d5e6f (1a2b...): ...
    docker exec openwaf-backend openwaf lists update vpn --accept-large-change --sha256 <the full SHA-256>
    ```

    (One list at a time; in the UI: **Accept new list…**, which sends the SHA-256 of the list it showed; REST:
    `accept_large_change` + `expected_sha256`; MCP: the same, never beyond the hard limit.) Nothing is applied when
    the held list changed since you looked at it - an automatic round may hold a newer download meanwhile: the error
    names the new SHA-256 and summary, review that one. The list is downloaded again and applied only if it is that
    held list; a download that has moved on to a normal list is applied as an ordinary update ("the held list is
    gone"), an abnormal one is held instead. Accepting starts the 30-day budget afresh from the accepted list.

    An accepted update may add at most four `/8`s (IPv4) or a `/20` (IPv6) at once (the hard limit). A held list that
    adds more - after a reorganisation of the source - needs one more explicit flag: `--accept-large-change NAME
    --beyond-hard-cap --sha256 HEX` (REST / UI: `beyond_hard_cap`, **Accept beyond the hard limit…**). The CLI error and the UI
    show what it changes first ("IPv6: added 2 x /20 ..."); it applies only the held list's exact bytes (same
    SHA-256), the entry checks still apply, and the audit trail records the accepted SHA-256 and the summary.

    A held **country database** works the same way: its download is kept in `lists/geo.refused.txt` with its SHA-256
    (`openwaf lists update geo --accept-large-change --sha256 <the full SHA-256>`). Accepting builds exactly that
    download - nothing is downloaded again - and only while the source in use is the one it was held for. It starts
    the 30-day budget afresh. A country database held by 0.1.5 or older (recorded by its version, without a kept
    download) is shown as a hold with nothing to accept; the next download is checked again.

    !!! note "Stuck since the 2026 X4BNet reorganisations"
        The X4BNet datacenter list added more IPv6 than the hard limit twice in 2026 (IPv6 added in August: about 1.6
        x `/20`; the IPv6 list rebuilt on 2026-10-29: about 2.1 x `/20`). An installation whose datacenter list in use
        is from before such a rebuild stays held. Look at the held list once, then accept it:
        `docker exec openwaf-backend openwaf lists update datacenter --accept-large-change --beyond-hard-cap --sha256
        <the SHA-256 shown by openwaf lists status>`.
        Routine updates apply by themselves again afterwards.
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
