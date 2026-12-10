# openwaf.yml reference

The WAF policy lives in one YAML file, `openwaf.yml` (on the server: `deploy/data/backend/openwaf.yml`; in the backend container: `/data/openwaf.yml`). A commented
example is in [`deploy/openwaf.example.yml`](#example). `openwaf validate` checks it strictly
(unknown keys are errors), `openwaf config` prints it with every default filled in, `openwaf apply` loads it.
Changes made with the CLI, the MCP server or the REST API rewrite this file (comments are not kept).

Where the backend finds things and which interfaces it runs is set with [environment variables](environment.md). The
Traefik middleware has its own [plugin options](plugin-options.md).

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

Requests to these paths skip the WAF: the OWASP rules **and** the IP block list, country and Tor / VPN /
datacenter rules and rate limits (only the global `ip_allow`, access rules and the direct-IP block run before it).
Fields: `path`, `match` (`prefix` / `exact` / `regex`), `site` (optional).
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
rules, and at most 10 enabled rules per counter record (ModSecurity stores the counters of one IP in three small
records; the record of a rule is chosen by its name, so editing, disabling or removing other rules never moves it -
a validation error names the rules that share a full record: rename or disable one). Requests of one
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

Presets (`openwaf rate preset login|api [--site HOST]`): `login` - POST to login pages
(`^/(?:wp-login\.php|xmlrpc\.php|.*log-?in.*|.*sign-?in.*)`), 20 per 300 s, then a 900 s ban; `api` - `/api/`, 300
per 60 s, static files counted.

## `labels` (per-app settings from Traefik / Docker labels)

What the per-app plugin options (`mode`, `paranoia`, `excludeRules`, `failOpen`, `skipStaticFiles`, see
[plugin options](plugin-options.md)) may do. Enforced by the generated engine rules - the plugin
only forwards the settings. Precedence: global settings and `sites` in this file < app labels < these locks.
`openwaf sites` shows, per discovered app, what is applied and what is ignored and why.

**Engine key (required for per-app settings that relax protection).** The engine applies relaxing per-app settings
only on requests that carry the engine key, sent by the inspecting middleware (plugin option `engineKey`, header
`X-OpenWAF-Key`). Without it, an older plugin or any other proxy in front of the engine that forwards a client's own
`X-OpenWAF-Mode: off` would let the client switch the WAF off (with `stricter_only: false`). Set it up once:

```
docker exec openwaf-backend openwaf labels key        # creates the key (first time) and prints it
```

and put it on the inspecting middleware in Traefik's dynamic configuration ([`deploy/dynamic/openwaf.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/dynamic/openwaf.yml)):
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
(after v0.1.0); older plugins send no key, so their relaxing label settings are ignored (tightening ones still
apply). `openwaf sites` reports an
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

## Example

A commented example with every section ([`deploy/openwaf.example.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/openwaf.example.yml)):

```yaml
--8<-- "deploy/openwaf.example.yml"
```
