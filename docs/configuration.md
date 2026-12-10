# Configuration reference

The WAF policy lives in one YAML file, `openwaf.yml` (in the backend container: `/data/openwaf.yml`). A commented
example is in [`deploy/openwaf.example.yml`](../deploy/openwaf.example.yml). `openwaf validate` checks it strictly
(unknown keys are errors), `openwaf config` prints it with every default filled in, `openwaf apply` loads it.
Changes made with the CLI, the MCP server or the REST API rewrite this file (comments are not kept).

Where the backend finds things and which interfaces it runs is set with environment variables (end of this page).

## Global options

| Option | Default | Meaning |
|---|---|---|
| `mode` | `block` | `block` or `monitor` (log only; `detect` is accepted as `monitor`). Monitor raises the CRS anomaly threshold; OpenWAF's own rules (IP lists, access rules, countries, anonymous networks in `block`, direct IP) still enforce. |
| `paranoia` | `1` | OWASP CRS paranoia level 1-4 (blocking and detection level). |
| `inbound_threshold` | `5` | CRS inbound anomaly score threshold. |
| `deny_status` | `403` | HTTP status for requests blocked by OpenWAF rules and the CRS. |
| `block_direct_ip` | `true` | Deny requests without a `Host` header or with an IP address as Host (also in monitor mode). Loopback and `/.well-known/` are exempt. |
| `ip_allow` | `[]` | IPs / CIDRs that bypass the WAF completely (also accepts `{ip: ..., note: ...}`). |
| `ip_block` | `[]` | IPs / CIDRs that are always denied. |
| `custom_rules` | `""` | Your own ModSecurity rules, appended last before the CRS rules. Only `SecRule`, `SecAction`, `SecMarker`, `SecRuleRemoveById/ByTag/ByMsg`, `SecRuleUpdateTargetById/ByTag/ByMsg`, `SecRuleUpdateActionById`; ids 1-99999 or 1000000-3999999; no `exec:`, piped targets or file operators. Syntax is checked by the engine (`httpd -t`); rejected rules are rolled back. |

## `sites` (keyed by host)

Hosts are lower-cased; a port and a trailing dot are ignored (Traefik routes `example.com.` like `example.com`).
`*.example.com` matches exactly one label. Hosts that are not listed use the global settings. At most 499 sites.

| Option | Default | Meaning |
|---|---|---|
| `mode` | `inherit` | `inherit`, `monitor`, `block` or `off` (no WAF for this host). |
| `paranoia` | `0` | 1-4, `0` = inherit. |
| `inbound_threshold` | `0` | `0` = inherit. |
| `aliases` | `[]` | More hosts of the same site. |

## `access_rules` (list, at most 199)

IP rules per site and/or path. Block rules run first, then "only these IPs"; the global `ip_allow` list always wins.
Paths are matched URL-decoded, normalised (`//`, `/./`, `/../`) and case-insensitively.

| Field | Default | Meaning |
|---|---|---|
| `name` | `Access rule` | Label in logs (letters, digits, spaces, `_-.()/`). |
| `enabled` | `true` | |
| `site` | `""` | Host (or a configured site); empty = all sites. |
| `path` | `""` | Path; empty = all paths. |
| `match` | `prefix` | `prefix`, `exact` or `regex`. |
| `action` | `block` | `block` these IPs, or allow `only` these IPs. |
| `ips` | – | IPs / CIDRs (at least one). |
| `status` | `403` | HTTP status when denied. |

## `url_allow` (list, at most 999)

Requests to these paths skip the WAF. Fields: `path`, `match` (`prefix` / `exact` / `regex`), `site` (optional).
Paths are matched URL-decoded and normalised, case-sensitively.

## `exclusions` (list, at most 999)

Switch rules off for false positives - as narrowly as possible.

| Field | Default | Meaning |
|---|---|---|
| `rules` | – | Rule ids (`942100`), ranges (`942100-942999`) or tags (`tag:attack-sqli`), list or comma-separated. |
| `target` | `""` | Only for this variable, e.g. `ARGS:comment`, `REQUEST_COOKIES:session` - named exactly as ModSecurity reports it (`openwaf explain` prints it). JSON body fields are `ARGS:<key>` (nested: `ARGS:query.sql`), **not** `ARGS:json.<key>`. `openwaf exclusion add` warns when the target never matched in the last 7 days of events for that site / path. |
| `site` | `""` | Only for this host. |
| `path` | `""` | Only for this path. |
| `match` | `prefix` | `prefix`, `exact` or `regex` (for `path`). |
| `comment` | `""` | Why (one line). |

Without `site` and `path` an exclusion is global (applied at configuration time). `openwaf explain <event>` prints
the narrowest exclusion for a blocked request, ready to run (rules or the CRS tag of their family, site, exact path,
matched variable).

## `countries`

Needs the country database: `openwaf lists update`. Rules without data are refused (never a silent gap).

| Option | Default | Meaning |
|---|---|---|
| `mode` | `off` | `off`, `block` (deny these countries) or `allow` (only these countries; private networks are always allowed). |
| `list` | `[]` | Two-letter country codes. |
| `exempt_paths` | `[/.well-known/]` | Path prefixes that skip country rules (at most 99). |
| `database` | `user` | `user` (ip-location-db user-country, public domain, daily) or `dbip` (DB-IP Lite, CC BY 4.0, monthly). |
| `sites` | `{}` | Per-site settings, keyed by host (at most 489): |

Per-site country settings (`countries.sites.<host>`):

| Field | Default | Meaning |
|---|---|---|
| `setting` | `default` | `default` (follow the global rule), `changes` (global list plus `add` minus `remove`), `own` (own rule), `off` (no country rule). |
| `add` / `remove` | `[]` | For `changes`. |
| `base_mode` | `block` | The global mode the changes were made for; if the global mode flips between block and allow, the changes are ignored (reported as stale). |
| `own_mode` / `own_list` | `block` / `[]` | For `own`. |

## `anon` (anonymous networks)

Needs the lists: `openwaf lists update`.

| Option | Default | Meaning |
|---|---|---|
| `tor` / `vpn` / `datacenter` | `off` | `off`, `monitor` (log) or `block`. |
| `allow_crawlers` | `true` | Google and Bing crawlers are never treated as datacenter traffic. |
| `allow_relay` | `true` | Apple iCloud Private Relay is never treated as VPN traffic. |
| `paths` | `[]` | Only these path prefixes (empty = all paths). |
| `exempt_sites` | `[]` | Hosts the rules do not apply to. |
| `status` | `403` | HTTP status when blocked. |

## `rate_limits` (list, at most 30)

Rate limits per client IP, like AWS WAF rate-based rules (ported from OpenWAF for aaPanel): every rule counts the
requests of each client IP (the real visitor address, `REMOTE_ADDR` after the engine's `mod_remoteip`) in a fixed
window. While an IP is over the limit, its requests get `status` (429) with `Retry-After` (the seconds left), until
the window ends - or, with a `penalty`, for that many seconds from the first request over the limit (a ban, for login
pages; it can also be shorter than the window). Released automatically, the count then starts again. One log event
per IP, rule and episode (repeats are not logged). Each rule keeps one counter per client IP in the engine; at most 30
rules - any names (ModSecurity stores the counters of one IP in three small records of 10 rules each; OpenWAF
assigns every new rule the least-full record, stores it as `collection` and never changes it, so editing, disabling,
reordering or removing other rules never moves a counter). Requests of one
IP that arrive at the same moment read the same stored counter: a burst of parallel requests can pass before it is
counted (the next request is then refused), and can end a `penalty` ban at the end of the window - a limit of
ModSecurity's persistent collections. Rate limits are OpenWAF's own rules: they also enforce in monitor mode,
not on sites switched `off`, allow-listed IPs or URLs. Counters live in the engine (`SecDataDir`, in the container)
and start from zero when the engine restarts. Manage them with `openwaf rate list|add|preset|del` (`del` takes the name, or the number from `rate list` when no rule
has that name).

| Field | Default | Meaning |
|---|---|---|
| `name` | – | Unique (case-insensitive); letters, digits, spaces, `_-.()/`. The counters are keyed by the name. |
| `enabled` | `true` | |
| `limit` | – | Requests per window and client IP (1-1000000). The request after the limit is answered with `status`. |
| `window` | `60` | Seconds: `10`, `30`, `60`, `120`, `300` or `600`. |
| `site` | `""` | Host (or a configured site); empty = all sites. |
| `path` | `""` | Path; empty = all paths. Matched decoded, normalised and case-insensitively, like access rules. |
| `match` | `prefix` | `prefix`, `exact` or `regex`. |
| `methods` | `[]` | e.g. `[POST]`; empty = all methods. `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`. |
| `count_static` | `false` | Also count static files (GET/HEAD for css, js, images, fonts, media - not a script with a path after it such as `/wp-login.php/x.css` or `/default.aspx./x.css`, nothing with a `;` such as `/api/x;.js` (Java servers route it to `/api/x`), nothing still encoded after decoding). Requests the plugin skips with `skipStaticFiles` never reach the engine and are never counted. |
| `action` | `block` | `block`, or `count` (only log: try a rule out; events are labelled `counted`). |
| `penalty` | `0` | `block` only: once over the limit, the IP stays blocked this many seconds from that request on (0 = until the window ends; at most 3600 - ModSecurity drops an idle per-IP record after an hour). |
| `status` | `429` | HTTP status while blocked. |
| `collection` | (assigned) | The engine collection of the rule's counters: `resource`, `session` or `user`. Set by OpenWAF when the rule is created (the least-full one) and kept; leave it alone. A config without it (older versions) is assigned in list order. |

Presets (`openwaf rate preset login|api [--site HOST]`): `login` - POST to login pages
(`^/(?:wp-login\.php|xmlrpc\.php|.*log-?in.*|.*sign-?in.*)`), 20 per 300 s, then a 900 s ban; `api` - `/api/`, 300
per 60 s, static files counted.

## `labels` (per-app settings from Traefik / Docker labels)

What the per-app plugin options (`mode`, `paranoia`, `excludeRules`, `failOpen`, `skipStaticFiles`, see
[plugin options](#plugin-options-traefik-middleware)) may do. Enforced by the generated engine rules - the plugin
only forwards the settings. Precedence: global settings and `sites` in this file < app labels < these locks.
`openwaf sites` shows, per discovered app, what is applied and what is ignored and why.

**Engine key (required for per-app settings).** The engine applies per-app settings only on requests that carry the
engine key, sent by the inspecting middleware (plugin option `engineKey`, header `X-OpenWAF-Key`). Without it, an
older plugin or any other proxy in front of the engine that forwards a client's own `X-OpenWAF-Mode: off` would let
the client switch the WAF off (with `stricter_only: false`). Set it up once:

```
docker exec openwaf-backend openwaf labels key        # creates the key (first time) and prints it
```

and put it on the inspecting middleware in Traefik's dynamic configuration (`deploy/dynamic/openwaf.yml`):
`engineKey: <key>`. The key file is `$OPENWAF_DATA/engine-key` (0600, `OPENWAF_ENGINE_KEY_FILE` to use another one,
e.g. a Docker secret). The key is needed for settings that **relax** protection (`mode: monitor|off`, exclusions,
setting a lower paranoia level, `failOpen` / `skipStaticFiles` from settings instances): without the right key
they are ignored (fail safe). Settings that only **tighten** protection (`mode: block`, a higher paranoia level)
apply without a key - whoever sends them only tightens their own request - so an app's `mode: block` keeps working
during an upgrade or a key rotation. `openwaf status` and the UI overview warn when discovered apps have settings
that are ignored for a missing or wrong key. The generated rules contain only the key's SHA-1; the engine
masks the header in its audit log, the collector never stores it, and no REST / MCP answer or audit entry contains
it (only `openwaf labels key` on the CLI prints it). Rule files written by hand (without the backend) should keep the
`sanitiseRequestHeader:X-OpenWAF-Key` line of `engine/rules/openwaf-before.conf` when the plugin sends a key. `openwaf labels key --new` replaces it: the new key is stored only after
the rules with it were applied (if the engine rejects them, the old key and rules stay); update `engineKey` in
Traefik right after - until then relaxing per-app settings are ignored. A key file that is not a valid key is never
overwritten by `openwaf labels key` (fix it, or replace it with `--new`). The key is in Traefik's
dynamic configuration (file, API / dashboard): keep those private like any other Traefik secret. Plugin version:
this repository's `plugin/` from this change on, or the first catalog (`traefik-openwaf`) release with `engineKey`
(after v0.1.0); older plugins send no key, so their label settings are ignored. `openwaf sites` reports an
inspecting middleware without `engineKey` or with a different one.

| Option | Default | Meaning |
|---|---|---|
| `allowed` | `true` | `false`: label settings are ignored. |
| `stricter_only` | `true` | Apps may only tighten protection: `mode: block` and a higher `paranoia` apply; `monitor`, `off`, exclusions and (from a settings-only instance) `failOpen` / `skipStaticFiles` are ignored. Set `false` on a server where you trust everybody who can set labels. |
| `exclude_rules` | `[]` | Rule ids, ranges or tags (`942100`, `942100-942199`, `tag:attack-sqli`) apps may exclude with `excludeRules` (only with `stricter_only: false`). Entries are matched exactly; ModSecurity cannot take rule ids from a request, so only listed ones work. At most 499. |

A site switched `off` in this file stays off (that rule runs before the label rules). Label `mode: off` switches the
CRS off for that app; OpenWAF's own rules (IP lists, access rules, countries, anonymous networks, rate limits) still
apply - like monitor mode.

## `logs`

| Option | Default | Meaning |
|---|---|---|
| `days` | `30` | Delete events older than this. |
| `max_mb` | `1024` | Size cap of the events database (oldest events are deleted). |
| `low_score` | `false` | Also store requests that matched rules below the threshold. |

## Plugin options (Traefik middleware)

Set in Traefik's dynamic configuration (file provider, e.g. [`deploy/dynamic/openwaf.yml`](../deploy/dynamic/openwaf.yml))
or as Docker labels: `traefik.http.middlewares.<name>.plugin.openwaf.<option>=<value>`.

| Option | Default | Meaning |
|---|---|---|
| `wafUrl` | – | The engine, e.g. `http://openwaf-engine:8080`. Required unless `settingsOnly`. |
| `timeoutMillis` | `2000` | Engine answer timeout. |
| `maxBodyBytes` | `10485760` | Larger request bodies get 413 without asking the engine. |
| `failOpen` | `false` | Engine unreachable: `true` lets requests through (unprotected), `false` answers `errorStatus`. |
| `errorStatus` | `502` | Status when the engine is unreachable and `failOpen` is off. |
| `skipStaticFiles` | `false` | Plain GET/HEAD requests for static files (no query string, no body) skip the engine - headers and cookies of such requests are not inspected either. **Only for apps that serve these extensions as files.** An app with a front controller (WordPress, Laravel, a single-page app's catch-all route) or format suffixes (`/users/1.js` in Rails / Spring) runs its code for `/anything.css`, unprotected. Never skipped: a script extension in an earlier segment (`.php`, `.aspx`, `.asmx`, `.ashx`, `.do`, `.action`, `.cfm`, ...; also with trailing dots), `;`, a backslash, an encoded `/` or `\`, a `%` left after decoding. |
| `staticExtensions` | css, js, images, fonts, media | Extensions for `skipStaticFiles`. |
| `mode` | – | Per-app: `block`, `monitor` or `off` (within `labels:`). |
| `paranoia` | – | Per-app CRS paranoia level 1-4 (within `labels:`). |
| `excludeRules` | – | Per-app rule exclusions, comma separated: `942100,tag:attack-sqli` (only refs in `labels.exclude_rules`). |
| `settingsOnly` | `false` | Do not ask the engine: pass this instance's settings to the next inspecting instance. |
| `engineKey` | – | Inspecting instances: the backend's engine key (`openwaf labels key`, 32-128 characters), sent to the engine as `X-OpenWAF-Key`. Per-app settings (this instance's and a settings instance's) apply only with it. Not needed on `settingsOnly` instances. |

**Per-app settings.** `mode`, `paranoia` and `excludeRules` travel to the engine as `X-OpenWAF-Mode`,
`X-OpenWAF-Paranoia` and `X-OpenWAF-Exclude`; the plugin removes every `X-OpenWAF-*` header a client sends. A request
is inspected once per middleware chain: the first instance without `settingsOnly` asks the engine and marks the
request (in the request context, invisible to clients and apps); later instances pass it on.

- **Settings instance, then the inspecting one** - one engine call with the app's settings:
  ```
  traefik.http.middlewares.waf-myapp.plugin.openwaf.settingsOnly=true
  traefik.http.middlewares.waf-myapp.plugin.openwaf.mode=monitor
  traefik.http.middlewares.waf-myapp.plugin.openwaf.paranoia=2
  traefik.http.routers.myapp.middlewares=waf-myapp,openwaf@file
  ```
  (the router's entrypoint has no OpenWAF middleware; `openwaf@file` inspects).
- **OpenWAF on the entrypoint, an app instance on the router** - Traefik runs entrypoint middlewares first, so the
  entrypoint instance inspects with the site's settings from `openwaf.yml`, and the app's instance is skipped (one
  engine call; the plugin logs once that the app's settings were not applied, `openwaf sites` shows it). Per-app
  tuning for apps behind an entrypoint middleware goes into `openwaf.yml` (`sites:`, `exclusions:`).
- A single inspecting instance on the router (`wafUrl` + settings) works too.

`failOpen` and `skipStaticFiles` are decided by the plugin itself: an inspecting instance always uses its own; from a
settings instance they relax protection and are used only when `labels` allows it (`allowed`, `stricter_only:
false`) and the engine key matches - the engine tells the plugin with `X-OpenWAF-Labels-Relax`. The plugin learns
that from the engine's answers, so after a Traefik restart a settings instance's `failOpen` applies only once the
engine has answered (while it has been unreachable since the start, requests get `errorStatus` - the safe side). An
instance that fails open marks the request as handled: a later instance in the chain does not ask the engine again.
`skipStaticFiles` never skips paths with `;`, a backslash, an encoded `/` or `\`, or a script before the file name
(`/wp-login.php/x.css`).

## Environment variables (backend container)

| Variable | Default | Meaning |
|---|---|---|
| `OPENWAF_DATA` | `/data` | Data directory: `events.db`, downloaded lists, `state/`, `audit-trail.jsonl`. |
| `OPENWAF_CONFIG` | `$OPENWAF_DATA/openwaf.yml` | The config file. |
| `OPENWAF_RULES_DIR` | `/rules` | The engine's CRS plugin directory as mounted in the backend. |
| `OPENWAF_ENGINE_RULES_DIR` | `/etc/modsecurity.d/owasp-crs/plugins` | The same directory as mounted in the engine (used in generated paths and the checksum). |
| `OPENWAF_STATUS_FILE` | `/status/reload.json` | Written by the engine's watcher. |
| `OPENWAF_AUDIT_LOG` | `/var/log/modsec/audit.log` | ModSecurity JSON audit log. |
| `OPENWAF_RELOAD_TIMEOUT` | `20` | Seconds to wait for the engine to confirm new rules before rolling back. |
| `OPENWAF_COLLECT_INTERVAL` | `10` | Seconds between log collection rounds (`openwaf serve`). |
| `OPENWAF_LISTS_UPDATE_INTERVAL` | `86400` | `openwaf serve` updates the lists the config uses (countries, Tor, VPN, datacenter, crawlers, relay) every this many seconds; `0` = off. A failed download keeps the list in use, and so does an update that changes a list too much (more than half of its entries added or removed, more than half of its addresses removed, more addresses added than half of the list's (at least a /16 / /44, at most a /8 / /32), ranges that merge wider than /8 / /16; the country database: half / double the ranges, or more than 10% of the IPv4 addresses changing country): `openwaf status` and the UI show the refusal and the refused list is kept as `lists/<name>.refused.txt`; after checking it, `openwaf lists update --accept-large-change NAME` (or **Accept new list…** in the UI) applies exactly that list - a download with other content is refused again, and nothing that adds more than four /8s / a /20 is ever applied (`--force` only downloads again); the rules are re-applied only when a list changed. `openwaf status` shows the last round and its error. |
| `OPENWAF_LISTS_UPDATE_JITTER` | `3600` | Random extra seconds added to each interval (spreads the downloads; the first round on a new install comes within 5 minutes). |
| `OPENWAF_TRAEFIK_API` | – | Traefik API for site discovery, e.g. `http://traefik:8080` (optional, read-only). |
| `OPENWAF_TRAEFIK_API_AUTH` | – | `Authorization` header value for the Traefik API (e.g. `Basic ...`). |
| `OPENWAF_TEST_URL` | `http://<host of OPENWAF_TRAEFIK_API>` | Where the canary (`openwaf test`) sends its fake attack: Traefik's entrypoint. Without it (and without `OPENWAF_TRAEFIK_API`), `--url` is required. |
| `OPENWAF_TEST_HOST` | a discovered / configured site | Host header of the canary. Default: the first site discovered from Traefik (sites in `block` mode and on the `web` entrypoint first), else the first configured site. |
| `OPENWAF_REMOTEIP_INT_PROXY` | – | The engine's `REMOTEIP_INT_PROXY` (space or comma separated), only for `openwaf status`: it warns when all recent events come from inside this range or from one internal address - the engine then logs Traefik instead of the visitors. `deploy/docker-compose.yml` passes the same value to both. |
| `OPENWAF_API` | off | `on` enables the REST API. |
| `OPENWAF_MCP_HTTP` | off | `on` enables the MCP server over streamable HTTP (`/mcp`). |
| `OPENWAF_API_TOKEN` / `OPENWAF_API_TOKEN_FILE` | – | Bearer token (or a file containing it) for the REST API and MCP over HTTP; required for both (REST: at least 16 characters). |
| `OPENWAF_LISTEN_HOST` | `127.0.0.1` | Listen address of the REST API (and default for MCP over HTTP): an IP address or a host name. For the web UI: `openwaf-api`, the backend's name on the UI network only (docs/ui.md). |
| `OPENWAF_LISTEN_PORT` | `8080` | REST API port. |
| `OPENWAF_API_ACTOR_HEADER` | – | Request header with the user name a forward-auth proxy in front of the web UI sets (e.g. `Remote-User`): the audit trail records `user@address` instead of the UI container's address. Only a label, not authentication - set it only when that proxy always sets (overwrites) the header. |
| `OPENWAF_MCP_HOST` | `$OPENWAF_LISTEN_HOST` | Listen address of MCP over HTTP. |
| `OPENWAF_MCP_PORT` | `8081` | MCP over HTTP port. |
| `OPENWAF_MCP_ALLOWED_HOSTS` | – | Comma-separated `Host` values accepted by MCP over HTTP (DNS-rebinding protection when not on localhost). |
| `OPENWAF_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `OPENWAF_ENGINE_KEY_FILE` | `$OPENWAF_DATA/engine-key` | The engine key for per-app settings (created by `openwaf labels key`; see [`labels`](#labels-per-app-settings-from-traefik--docker-labels)). |

### Engine (`openwaf-engine` container)

The engine is the official image, configured with its own variables (see `deploy/docker-compose.yml`). One of them
must match your setup:

| Variable | Default in `deploy/docker-compose.yml` | Meaning |
|---|---|---|
| `REMOTEIP_INT_PROXY` | `172.16.0.0/12` | Network range(s) of Traefik, space separated. The engine takes the visitor's address from `X-Real-Ip` only for requests from these addresses. `deploy/detect-network.sh` writes the right value to `deploy/.env` (e.g. `10.0.1.0/24` on Dokploy). |
