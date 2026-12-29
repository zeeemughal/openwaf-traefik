# openwaf.yml reference

The WAF policy lives in one YAML file, `openwaf.yml` (on the server: `deploy/data/backend/openwaf.yml`; in the backend container: `/data/openwaf.yml`). A commented
example is in [`deploy/openwaf.example.yml`](#example). `openwaf validate` checks it strictly
(unknown keys are errors), `openwaf config` prints it with every default filled in, `openwaf apply` loads it.
Changes made with the CLI, the web UI, the MCP server or the REST API rewrite this file (comments are not kept).
`openwaf apply`, list updates and `openwaf serve` never write it.

Where the backend finds things and which interfaces it runs is set with [environment variables](environment.md). The
Traefik middleware has its own [plugin options](plugin-options.md).

## Global options

| Option | Default | Meaning |
|---|---|---|
| `mode` | `block` | `block` or `monitor` (log only; `detect` is accepted as `monitor`). Monitor raises the CRS anomaly threshold; OpenWAF's own rules (IP lists, access rules, countries, anonymous networks in `block`, direct IP) still enforce. |
| `paranoia` | `1` | OWASP CRS paranoia level 1-4 (blocking and detection level). |
| `inbound_threshold` | `5` | CRS inbound anomaly score threshold. |
| `deny_status` | `403` | HTTP status for requests blocked by OpenWAF rules and the CRS (400-599, not 511: reserved for engine authentication). |
| `block_direct_ip` | `true` | Deny requests without a `Host` header or with an IP address as Host (also in monitor mode). Loopback and `network_exempt_paths` are exempt. |
| `network_exempt_paths` | `[/.well-known/]` | Paths that skip the country, Tor / VPN / datacenter and direct-IP rules - so Let's Encrypt HTTP-01 validators (they run in datacenters in many countries; Traefik's challenge router is behind the WAF) get through. Only plain fetches: `GET` / `HEAD`, no query string, no body; the path is matched case-sensitively and must be plain (no `%`, `;`, `\`, `//`, dot segments in the request). An entry ending in `/` covers what is below it, any other entry that path and what is below it as whole segments. The IP block list, access rules, URL allowlist, rate limits and the OWASP rules still apply. At most 20; `/` is refused. [Countries and networks](../guides/countries-networks.md#lets-encrypt-and-other-validators). |
| `ip_allow` | `[]` | IPs / CIDRs that bypass the WAF completely (also accepts `{ip: ..., note: ...}`). No range wider than a /8 (IPv4) or a /16 (IPv6). |
| `ip_block` | `[]` | IPs / CIDRs that are always denied. |
| `update_check` | `true` | Update notice: `openwaf serve` asks GitHub at most once a day (plus a random delay; the first time 5-60 minutes after the start) whether a newer release exists, and `openwaf status`, the REST API / MCP `status` and the web UI (a dismissible banner on the Overview) say so. **Check now** (web UI, `openwaf update-check`, REST, MCP) asks at once, at most once a minute. It only tells you - nothing is downloaded or installed (upgrade with `deploy/upgrade.sh` on the host). What is sent: one HTTPS request a day (plus manual checks) to GitHub's API (`api.github.com`, TLS verified) with the generic User-Agent `openwaf-update-check` - no install id, host name, version or configuration. GitHub sees your server's IP address. `false` = no request at all. A blocked or failed request (no internet, GitHub's rate limit) only shows "could not check" (Settings, `openwaf status`). Written to openwaf.yml only when `false`. See [Update notice](../operations/upgrade.md#update-notice). |
| `custom_rules` | `""` | Your own ModSecurity rules, appended last before the CRS rules. Only `SecRule`, `SecAction`, `SecMarker`, `SecRuleRemoveById/ByTag/ByMsg`, `SecRuleUpdateTargetById/ByTag/ByMsg`, `SecRuleUpdateActionById`; one directive per line (no backslash continuation lines); ids 1-99999 or 1000000-3999999 (never OpenWAF's 4100000-4199999, also not in remove / update by id); `status:` 3 plain digits 100-599, not 511; tag / msg selectors literal text only; no `exec:`, piped targets or file operators. Syntax is checked by the engine (`httpd -t`); rejected rules are rolled back. See [Custom rules](../guides/custom-rules.md). |

## `sites` (keyed by host)

Hosts are lower-cased; a port and a trailing dot are ignored (Traefik routes `example.com.` like `example.com`).
`*.example.com` matches exactly one label. Hosts that are not listed use the global settings. At most 499 sites.

| Option | Default | Meaning |
|---|---|---|
| `mode` | `inherit` | `inherit`, `monitor`, `block` or `off` (no WAF for this host). |
| `paranoia` | `0` | 1-4, `0` = inherit. |
| `inbound_threshold` | `0` | `0` = inherit. |
| `aliases` | `[]` | More hosts of the same site. |
| `limits` | `{}` | The site's own request body limits and its path limits, see [`limits`](#limits-request-body-limits). |

## `access_rules` (list, at most 199)

IP rules per site and/or path. Block rules run first, then "only these IPs"; the global `ip_allow` list always wins.
Paths are matched URL-decoded, normalised (`//`, `/./`, `/../`) and case-insensitively.

**IP addresses and ranges** (`ip_allow`, `ip_block`, access rules): an IPv4 or IPv6 address or a CIDR with a prefix
length (`203.0.113.0/24`, `2001:db8::/32`), ASCII only. Not accepted: an IPv6 zone (`fe80::1%eth0`), a netmask
instead of a prefix length or a prefix with a leading zero (`/024`). Values are stored in canonical form (host bits
cleared, IPv6 compressed and lower-case: `2001:DB8:0::1/128` becomes `2001:db8::1`). Entries that let IPs in
(`ip_allow`, `action: only`) may be no wider than a /8 (IPv4) or a /16 (IPv6).

| Field | Default | Meaning |
|---|---|---|
| `name` | `Access rule` | Label in logs (letters, digits, spaces, `_-.()/`). |
| `enabled` | `true` | |
| `site` | `""` | Host (or a configured site); empty = all sites. |
| `path` | `""` | Path; empty = all paths. |
| `match` | `prefix` | `prefix`, `exact` or `regex`. |
| `action` | `block` | `block` these IPs, or allow `only` these IPs. |
| `ips` | – | IPs / CIDRs (at least one). |
| `status` | `403` | HTTP status when denied (400-599, not 511). |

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
| `status` | `403` | HTTP status when blocked (400-599, not 511). |

## `rate_limits` (list, at most 30)

Rate limits per client IP, like AWS WAF rate-based rules (ported from OpenWAF for aaPanel): every rule counts the
requests of each client IP (the real visitor address, `REMOTE_ADDR` after the engine's `mod_remoteip`) in a fixed
window (it starts with the client's first request in any rule of the same `collection`). While an IP is over the limit, its requests get `status` (429) with `Retry-After` (the seconds left), until
the window ends - or, with a `penalty`, for that many seconds from the first request over the limit, and again from
every refused request after it (a ban, for login pages: a client that keeps sending stays banned; it can also be
shorter than the window). Released automatically, the count then starts again. One log event
per IP, rule and episode (repeats are not logged). Each rule keeps one counter per client IP in the engine; at most 30
rules, any names. ModSecurity stores the counters of one IP in three small records (`collection`, at most 10 rules
each, disabled ones included): OpenWAF gives a new rule the least-full record and keeps it, so editing, disabling or
removing other rules never moves a rule's counter or lifts its ban. The CLI, UI, MCP and REST API store it as
`collection` in `openwaf.yml`; for a rule written by hand (no `collection`), `openwaf apply` remembers the record it
used in the backend's state (`rate-removed.json`) and keeps using it - the file is not rewritten. Requests of one
IP that arrive at the same moment are all counted but read the same stored counter: a burst of parallel requests can
pass before it is counted (the next request is then refused). A request in progress when a ban starts can end the
ban of a client that then stays silent at the end of the window - a limit of ModSecurity's persistent collections,
see the [rate limits guide](../guides/rate-limits.md#good-to-know). Rate limits are OpenWAF's own rules: they also enforce in monitor mode,
not on sites switched `off`, allow-listed IPs or URLs. Counters live in the engine (`SecDataDir`, in the container)
and start from zero when the engine restarts. Manage them with `openwaf rate list|add|preset|del` (`del` takes the name, or the number from `rate list` when no rule
has that name).

| Field | Default | Meaning |
|---|---|---|
| `name` | – | Unique (case-insensitive); letters, digits, spaces, `_-.()/`. |
| `enabled` | `true` | |
| `limit` | – | Requests per window and client IP (1-1000000). The request after the limit is answered with `status`. |
| `window` | `60` | Seconds: `10`, `30`, `60`, `120`, `300` or `600`. |
| `site` | `""` | Host (or a configured site); empty = all sites. |
| `path` | `""` | Path; empty = all paths. Matched decoded, normalised and case-insensitively, like access rules. |
| `match` | `prefix` | `prefix`, `exact` or `regex`. |
| `methods` | `[]` | e.g. `[POST]`; empty = all methods. `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`. |
| `count_static` | `false` | Also count static files (GET/HEAD for css, js, images, fonts, media - not a script with a path after it such as `/wp-login.php/x.css` or `/default.aspx./x.css`, nothing with a `;` such as `/api/x;.js` (Java servers route it to `/api/x`), nothing still encoded after decoding). Requests the plugin skips with `skipStaticFiles` never reach the engine and are never counted. |
| `action` | `block` | `block`, or `count` (only log: try a rule out; events are labelled `counted`). |
| `penalty` | `0` | `block` only: once over the limit, the IP stays blocked this many seconds from that request on, and from every refused request after it (0 = until the window ends; at most 3600 - ModSecurity drops an idle per-IP record after an hour). |
| `status` | `429` | HTTP status while blocked (400-599, not 511). |
| `collection` | assigned | Set by OpenWAF, not by you: the engine record (`resource`, `session` or `user`) that holds this rule's counters. Assigned when the rule is created and kept from then on (also by `rate add --replace`). Leave it out of rules you write by hand: `openwaf apply` assigns one and remembers it in the backend's state (the file is not changed). More than 10 rules with the same `collection` is an error. |

Presets (`openwaf rate preset login|api [--site HOST]`): `login` - POST to login pages
(`^/(?:wp-login\.php|xmlrpc\.php|.*log-?in.*|.*sign-?in.*)`), 20 per 300 s, then a 900 s ban; `api` - `/api/`, 300
per 60 s, static files counted.

## `labels` (per-app settings from Traefik / Docker labels)

What the per-app plugin options (`mode`, `paranoia`, `excludeRules`, `failOpen`, `skipStaticFiles`, see
[plugin options](plugin-options.md)) may do. Enforced by the generated engine rules - the plugin
only forwards the settings. Precedence: global settings and `sites` in this file < app labels < these locks.
`openwaf sites` shows, per discovered host and router, what is applied and what is ignored and why.

Per-app settings reach the engine only from the plugin: every engine request must carry the [engine
key](../guides/engine-key.md). Settings that **relax** protection (`mode: monitor|off`, exclusions, setting a lower paranoia
level, `failOpen` / `skipStaticFiles` from settings instances) apply only with `stricter_only: false`; settings that
only **tighten** it (`mode: block`, a higher paranoia level) apply whenever labels are `allowed`. `openwaf status` and
the UI overview warn when discovered apps have settings that are ignored because their inspecting middleware has no
`engineKeyFile`.

| Option | Default | Meaning |
|---|---|---|
| `allowed` | `true` | `false`: label settings are ignored. |
| `stricter_only` | `true` | Apps may only tighten protection: `mode: block` and a higher `paranoia` apply; `monitor`, `off`, exclusions and (from a settings-only instance) `failOpen` / `skipStaticFiles` are ignored. Set `false` on a server where you trust everybody who can set labels. |
| `exclude_rules` | `[]` | Rule ids, ranges or tags (`942100`, `942100-942199`, `tag:attack-sqli`) apps may exclude with `excludeRules` (only with `stricter_only: false`). Entries are matched exactly; ModSecurity cannot take rule ids from a request, so only listed ones work. At most 499. |

A site switched `off` in this file stays off (that rule runs before the label rules). Label `mode: off` switches the
CRS off for that app; OpenWAF's own rules (IP lists, access rules, countries, anonymous networks, rate limits) still
apply - like monitor mode.

## `limits` (request body limits)

How much of a request body the engine accepts. Bodies are inspected fully up to these limits; a larger one is
refused (fail closed), in monitor mode only logged. Guide: [Body size and field limits](../guides/body-limits.md).

| Option | Default | Meaning |
|---|---|---|
| `body_bytes` | `131072` (128 KiB) | Non-file body data in bytes: a JSON, form, XML or text body, or the parts of a multipart body that are not files. 1024-1048576. Larger: `413`, log category "Body limit". |
| `args` | `1000` | Fields: query-string arguments plus body arguments (form fields, JSON keys). 1-5000. More: `400`, log category "Too many fields". |

The same two options per site (`sites.<host>.limits`, `0` = the global limit), plus path limits. A wildcard site's
limits apply to the hosts it matches except those configured as sites of their own (they have their own limits or
the global ones).

```yaml
limits: {body_bytes: 65536, args: 500}          # global: lower than the defaults
sites:
  app.example.com:
    limits:
      args: 200                                  # this site: fewer fields
      paths:
        - {path: /wp-admin/post.php, match: exact, body_bytes: 131072, args: 1000, comment: editor saves}
        - {path: /contact, body_bytes: 8192}
```

Per path (`sites.<host>.limits.paths`, at most 199 in all sites):

| Field | Default | Meaning |
|---|---|---|
| `path` | – | The path. |
| `match` | `prefix` | `prefix` (the path itself or below it: `/api` matches `/api` and `/api/x`, not `/apix`), `exact` or `regex` (anchored at both ends). |
| `body_bytes` | `0` | `0` = the site's limit. |
| `args` | `0` | `0` = the site's limit. At least one of the two is set. |
| `comment` | `""` | Why (one line). |

A path limit **above** the site's applies only when the request's raw path is exactly the configured path: no
encoded characters (`%`), backslashes, `;` path parameters, empty segments (`//`) or dot segments (`/./`, `/../`),
case-sensitive. Sent to the engine as they are, `/UPLOAD`, `/%75pload`, `//upload` or `/x/../upload` get the site's
limit. Behind Traefik v3 (its default path sanitising) `//`, dot segments (`/x/../`) and encoded unreserved characters
(`%75`) are normalised by Traefik **before** the WAF, and your app receives the same normalised path - so
`//upload`, `/x/../upload` and `/%75pload` arrive as `/upload` and get its raised limit. That is not a bypass: the
app handles exactly the path the limit was raised for. A different case, `;` parameters, a backslash and other
encoded characters reach the WAF as sent and get the site's limit. A path limit **below** the
site's applies to every spelling of the path (decoded, normalised, case-insensitive) and matches more broadly:
`prefix` = every path starting with it (`/tiny` also lowers `/tinything`), `exact` = also with a trailing slash or
`;` parameters, `regex` = found anywhere in the path. When
several path limits
match, a lower one wins over a raised one, the smallest lower one over the others, the largest raised one over
smaller ones. Path limits never apply to another site (a wildcard site's never to an exact host configured on its
own).

**Engine ceilings.** The engine's own limits (`SecRequestBodyNoFilesLimit`, `SecArgumentsLimit`) are set by
`openwaf apply` in `openwaf-config.conf` to the highest limit configured anywhere, never below 128 KiB / 1000 fields
(the image's defaults; they override `MODSEC_REQ_BODY_NOFILES_LIMIT` / `MODSEC_ARGUMENTS_LIMIT`, see
[environment variables](environment.md)). A request above a ceiling is refused by the engine itself before any rule
runs (`413`, or `400` from the image's rule 200002 with "SecArgumentsLimit exceeded"). `openwaf status` and
`openwaf limits show` print the effective limits and the ceilings. Raising limits costs engine memory and CPU -
read [the guide](../guides/body-limits.md#cost) before you do.

**Monitor mode** never blocks for size or fields: a request over a limit is logged ("would be blocked") and passed.
A body over the engine ceiling is then not read at all (logged as "Not fully inspected"), except a multipart body
(its non-file part is only known after parsing): one whose non-file part exceeds the ceiling still gets the engine's
`413`. A site switched `off` is not checked.

## `apps` (groups of routes with one configuration)

An app groups routes - a host, or a host and a path prefix - that share one configuration: the engine applies the
app's settings to every route of the app, path by path, the way Traefik routes (anything uncertain gets the host's
strictest).
Guide: [Apps](../guides/apps.md). At most 200 apps, 100 routes per app, 1000 routes in all.

```yaml
apps:
  shop:                       # name: 1-63 lower-case letters, digits, - and _
    routes:                   # anchors: host or host/path (or {host: ..., path: ...})
      - shop.example.com
      - api.example.com/v2
    auto_join: true
```

| Option | Default | Meaning |
|---|---|---|
| `routes` | – | The app's anchors, at least one. `host` or `host/path`, or a mapping with `host` and `path`. A host is one exact host (no `*.`); the path is a Traefik `PathPrefix` (plain string prefix, case-sensitive; `/` = the whole host). A route may be the anchor of one app only, and a whole-host route cannot also be a `sites:` entry (name or alias) with settings - only path limits may stay (`openwaf app set` moves the settings into the app). |
| `auto_join` | `true` | Routes on the same backend join automatically: the same backend URL name, the same Dokploy app (when Dokploy is detected), the same Traefik service - never the same IP. `false`: anchors (and file-middleware `app:` options) only. |
| `mode` | `inherit` | `inherit` (the global mode), `block`, `monitor` or `off`. |
| `paranoia` | `0` | 1-4, `0` = inherit. |
| `inbound_threshold` | `0` | `0` = inherit. |
| `limits` | `{}` | `body_bytes` / `args` (`0` = the global limit). A host's `sites:` path limits apply on top. |

`apps:` is not written to `openwaf.yml` while there are none, so a file saved without apps still loads in
0.1.3.

## `logs`

| Option | Default | Meaning |
|---|---|---|
| `days` | `30` | Delete events older than this. |
| `max_mb` | `1024` | Size cap of the events database (oldest events are deleted). |
| `low_score` | `false` | Also store requests that matched rules below the threshold. |

## Example

A commented example with every section ([`deploy/openwaf.example.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.8/deploy/openwaf.example.yml)):

```yaml
--8<-- "deploy/openwaf.example.yml"
```
