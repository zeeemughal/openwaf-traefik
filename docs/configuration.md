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
[plugin options](#plugin-options-traefik-middleware)) may do. Enforced by the generated engine rules - the plugin
only forwards the settings. Precedence: global settings and `sites` in this file < app labels < these locks.
`openwaf sites` shows, per discovered app, what is applied and what is ignored and why.

Per-app settings reach the engine only from the plugin: every engine request must carry the [engine
key](#engine-key). Settings that **relax** protection (`mode: monitor|off`, exclusions, setting a lower paranoia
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
| `failOpen` | `false` | Engine unreachable, or it refused the engine key: `true` lets requests through (unprotected), `false` answers `errorStatus`. |
| `errorStatus` | `502` | Status when the engine is unreachable or refused the engine key, and `failOpen` is off. |
| `skipStaticFiles` | `false` | Plain GET/HEAD requests for static files (no query string, no body) skip the engine - headers and cookies of such requests are not inspected either. **Only for apps that serve these extensions as files.** An app with a front controller (WordPress, Laravel, a single-page app's catch-all route) or format suffixes (`/users/1.js` in Rails / Spring) runs its code for `/anything.css`, unprotected. Never skipped: a script extension in an earlier segment (`.php`, `.aspx`, `.asmx`, `.ashx`, `.do`, `.action`, `.cfm`, ...; also with trailing dots), `;`, a backslash, an encoded `/` or `\`, a `%` left after decoding. |
| `staticExtensions` | css, js, images, fonts, media | Extensions for `skipStaticFiles`. |
| `mode` | – | Per-app: `block`, `monitor` or `off` (within `labels:`). |
| `paranoia` | – | Per-app CRS paranoia level 1-4 (within `labels:`). |
| `excludeRules` | – | Per-app rule exclusions, comma separated: `942100,tag:attack-sqli` (only refs in `labels.exclude_rules`). |
| `settingsOnly` | `false` | Do not ask the engine: pass this instance's settings to the next inspecting instance. |
| `engineKeyFile` | – | Inspecting instances: path of the engine key file **inside the Traefik container**, e.g. `/etc/dokploy/traefik/dynamic/openwaf/engine-key` (see [Engine key](#engine-key)). Its content is sent to the engine as `X-OpenWAF-Key` with every request; without a valid key the engine refuses every request (`errorStatus` / `failOpen`). Re-read when the file changes (checked every 2 s). Only accepted on file-provider middlewares (`@file`). Not needed on `settingsOnly` instances. |
| `engineKey` | – | **Removed**: an inline key is readable in Traefik's API. The plugin refuses a middleware with this option (Traefik then reports the middleware as broken); use `engineKeyFile`. |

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
false`) - the engine tells the plugin with `X-OpenWAF-Labels-Relax`. The plugin learns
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
| `OPENWAF_LISTS_UPDATE_INTERVAL` | `86400` | `openwaf serve` updates the lists the config uses (countries, Tor, VPN, datacenter, crawlers, relay) every this many seconds; `0` = off. A failed download keeps the list in use, and so does an update that changes a list too much (more than half of its entries added or removed, more than half of its addresses removed, more than a /8 (IPv4) or a /32 (IPv6) of addresses added, or ranges that merge wider than /8 / /16): `openwaf status` and the UI show the refusal; after checking it, `openwaf lists update --accept-large-change NAME` (or **Accept new list…** in the UI) applies it (`--force` only downloads again); the rules are re-applied only when a list changed. `openwaf status` shows the last round and its error. |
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
| `OPENWAF_ENGINE_KEY_FILE` | `$OPENWAF_DATA/engine-key` (`deploy/docker-compose.yml`: `/engine-key/engine-key`) | The engine key file, created by the first `openwaf apply` / `openwaf key` (0600). Traefik reads the same file (`engineKeyFile`): it must be in a directory Traefik mounts too - see [Engine key](#engine-key). |
| `OPENWAF_ENGINE_URL` | `http://openwaf-engine:8080` | The engine as the backend reaches it. After every apply the backend sends a request without the engine key (it must get 511) and one with it (it must not); otherwise the apply is rolled back. `openwaf status` repeats the check (`engine auth: enforced`). |
| `OPENWAF_KEY_ROTATION_GRACE` | `300` | Seconds the previous key stays accepted after `openwaf key --rotate` (at least 10; the plugin re-reads the file every 2 s). The first apply after that drops it; `openwaf serve` applies on its own. |

`deploy/docker-compose.yml` also needs `OPENWAF_KEY_DIR` in `deploy/.env` (no default: `docker compose` refuses to
start without it): the host directory mounted at `/engine-key` - a subdirectory of Traefik's dynamic configuration
directory, see [Engine key](#engine-key).

### Engine (`openwaf-engine` container)

The engine is the official image, configured with its own variables (see `deploy/docker-compose.yml`). One of them
must match your setup:

| Variable | Default in `deploy/docker-compose.yml` | Meaning |
|---|---|---|
| `REMOTEIP_INT_PROXY` | `172.16.0.0/12` | Network range(s) of Traefik, space separated. The engine takes the visitor's address from `X-Real-Ip` only for requests from these addresses. `deploy/detect-network.sh` writes the right value to `deploy/.env` (e.g. `10.0.1.0/24` on Dokploy). |

## Engine key

Every container on Traefik's network can reach the engine (on Dokploy: every app). The engine trusts the visitor
address in `X-Real-Ip` (rate limits, bans, IP lists, countries, logs) and per-app settings in `X-OpenWAF-*` headers -
without authentication, any app could ban any visitor (rate limit with a penalty) or forge log entries under any
address. So:

- **Every plugin -> engine request carries the engine key** (`X-OpenWAF-Key`), and the engine's **key gate** refuses
  every request without a valid key with status **511** and `X-OpenWAF-Engine-Auth: refused`. The gate is not a
  ModSecurity rule: it is the outer layer of `engine/waf-vhosts.conf` - the engine's public ports (8080 and the TLS
  port 8443) with ModSecurity switched off, where Apache compares `sha1()` of the header with the accepted digests
  (`openwaf-gate.conf`) and proxies only authenticated requests to the inner listener on `127.0.0.1:8081`, which holds
  every ModSecurity rule and trusts `X-Real-Ip` only from `127.0.0.1`. So a request without the key **never reaches
  ModSecurity**: no rate counter, ban, list or log rule sees it, no audit log entry is written (verified in e2e with
  an inner rule that logs every request it sees), and **no ModSecurity directive can remove, change or imitate the
  check** - not even hand-written ones (`SecRuleRemoveById 1-2147483647`, rules that relay a 511 from another
  server; e2e section 50). Custom rules (REST, MCP, CLI) are limited to such directives. The rules directory itself
  is Apache configuration, though (the gate file and ModSecurity's includes): whoever can write it directly - the
  backend container, the host's admins - can change the gate, and is trusted with it. The gate holds only the key's SHA-1 digests (a 256-bit random key makes SHA-1 preimages irrelevant);
  the inner rules mask the header in the audit log.
- **The plugin reads the key from a file** (`engineKeyFile`), never from Traefik's configuration, so Traefik's API
  (`/api/rawdata`, `/api/http/middlewares`, the dashboard) never shows it. The file is stat'ed at most every 2 s (no
  file access per request) and re-read when it changes; a missing or broken file keeps the last valid key.
- **Where the file lives:** a subdirectory of the directory Traefik's file provider reads (Traefik already mounts it;
  on Dokploy `/etc/dokploy/traefik/dynamic`), e.g. `<dynamic>/openwaf/engine-key`. Traefik's file provider loads only
  `.yml`, `.yaml` and `.toml` files (also in subdirectories), so `engine-key` is skipped (verified in the e2e suite:
  no error, not in the API). The backend mounts **only that subdirectory** (`OPENWAF_KEY_DIR` -> `/engine-key`), as a
  directory - never the whole dynamic directory (on Dokploy it holds every app's routes), and never as a single-file
  bind mount (it would keep the old file when the key is replaced). Create it owned by the backend's uid 999 and
  listable by Traefik: `sudo mkdir -p <dynamic>/openwaf && sudo chown 999:999 <dynamic>/openwaf && sudo chmod 755
  <dynamic>/openwaf` (Traefik reads subdirectories when it loads the directory: one it cannot list may fail the whole file provider). The key file itself
  is 0600, owned by 999: Traefik running as root (the default image, Dokploy) reads it. `deploy/engine-key.sh` run
  with `sudo` sets exactly that (owner `KEY_OWNER`, default `999:999`); a key file the backend cannot read stops
  `openwaf apply` with a permission message (the e2e suite runs the script as root and checks `999 600`).
- **A missing or wrong key is "engine unavailable"**: the plugin answers `errorStatus` (or lets the request through
  uninspected with `failOpen`) and logs `engine authentication failed` (at most every 10 s per middleware) - never a
  403 for every visitor. After a refusal it looks at the key file again within 250 ms. It takes only the gate's
  answer as a refusal - 511 **and** `X-OpenWAF-Engine-Auth: refused`; the gate removes that header from everything it
  proxies, so a 511 produced inside the engine (a rule relaying another server's answer) is an ordinary block, also
  with `failOpen` (e2e).
- **The key is created** by the backend's first `openwaf apply` (or `openwaf key`), which writes the key file and
  `openwaf-gate.conf`. Until then the gate accepts no key: every request is refused. Without the backend,
  `deploy/engine-key.sh <key dir> <rules dir>` creates the key and writes `openwaf-gate.conf`.
- **Rotation**: `openwaf key --rotate` applies a gate (and rules) that accept the new and the previous key, then
  replaces the key file (the plugin picks it up within 2 s), and the first apply after `OPENWAF_KEY_ROTATION_GRACE`
  (300 s) drops the previous key (`openwaf serve` does that on its own). `openwaf status` shows a rotation in progress
  and warns when the previous key is still accepted after the grace period. Verified in the e2e suite under load: no
  failed request. If the engine rejects the new files, nothing changes; a key file that is not a valid key stops
  `openwaf apply` (it is never overwritten without `--rotate`).
- **Every apply checks it (a safety net, not the primary control).** Once the engine has loaded new files, the
  backend asks it (`OPENWAF_ENGINE_URL`): requests without the key - for a random host name, every configured site
  (up to three) and the canary host, each with a random path and a random `X-Real-Ip`, like a forged request - must
  get the gate's refusal (511 and the header), one with the backend's key must not. The check takes at most 15 s.
  Anything else rolls the apply back (`unverified`), and `openwaf status` shows `engine auth: NOT ENFORCED` with the
  reason (`UNKNOWN` when the engine cannot be reached). It catches what the gate itself cannot know: an old
  `engine/waf-vhosts.conf` without the gate, a missing or hand-edited `openwaf-gate.conf` (e2e: a gate file that
  accepts anything is reported, and `openwaf apply` writes the right one again), a digest that does not match the key
  file. The status check runs at most every 30 s.
- **Custom rules no longer guard authentication.** They are still checked (each line is one directive -
  continuation lines are refused; ids in OpenWAF's block 4100000-4199999, `status:511` and tag / msg selectors that
  match OpenWAF's rules are refused), but that protects OpenWAF's other generated rules, not the gate. Those checks
  are a list of known cases (three review rounds each found one more); a closed grammar for custom rules is planned.
- **Every mode.** The gate is outside ModSecurity, so OpenWAF's monitor mode (global or per site), a site `off` and
  even `MODSEC_RULE_ENGINE=DetectionOnly` do not change it: requests without the key are refused in every mode (e2e:
  global monitor, site monitor, site off).
- **One key** authenticates the plugin and gates per-app settings.
- `openwaf status` (with `OPENWAF_TRAEFIK_API`) warns when the key is visible in Traefik's API, when a middleware
  still has an inline `engineKey`, and when an inspecting middleware has no `engineKeyFile`.

**Limits of this protection** (documented, not solved here):
- The engine's own **access log** (container stdout) shows refused requests with the sending container's address
  as seen by the gate (`mod_remoteip` applies `X-Real-Ip` from Traefik's network range there); the audit log, the
  events database, rate counters and bans never see them.
- The image's health check (`/healthz`) gets the gate's 511 too; it only checks that the request completed, so the
  container stays healthy (no exemption needed).
- Cost of the second layer (measured, see the pull request): about +1 ms at the median for a small GET; 1 MiB
  uploads unchanged within noise; one more worker slot per request in flight.
- **Worker sizing:** every keyed request holds two worker slots of the engine's single Apache (event MPM) pool - one
  in the gate, one in the inner listener - and both wait up to `PROXY_TIMEOUT`. The pinned image runs Apache's
  compiled-in event MPM limits (`MaxRequestWorkers` 400: 16 processes x 25 threads; its `WORKER_CONNECTIONS` variable
  only appears in `conf/extra/httpd-mpm.conf`, which this image does not include), so the engine serves about 200
  requests in flight at once. With more, requests queue in the gate and the plugin answers `errorStatus` (or fails
  open) after `timeoutMillis`. To raise it, mount a config with larger `ServerLimit` / `ThreadsPerChild` /
  `MaxRequestWorkers` (2 x the peak requests in flight) into the engine container.
- Whoever can read the key file (root on the host, the Traefik and backend containers) or the Traefik container's
  memory can authenticate. Any code that can write the key subdirectory (the backend) can also drop a `.yml` file
  there that Traefik loads - the backend is trusted with Traefik's routes in this layout. Where you can add a mount
  to Traefik, a directory outside the dynamic configuration directory avoids that.
- `engineKeyFile` is refused on middlewares from Docker labels (and every provider except `@file`): an app could
  otherwise point `wafUrl` at its own server and receive the key. The check trusts whoever writes Traefik's dynamic
  configuration files: **on Dokploy every app's routes are files in that directory** (`/etc/dokploy/traefik/dynamic`),
  and a Dokploy user who may edit an app's Traefik file could add a file-provider middleware with `engineKeyFile` and
  their own `wafUrl`. Give that permission only to people you would trust with the key. Another container that joins Traefik's network
  with the engine's name as a network alias (Docker DNS) could still receive engine requests - keep untrusted apps
  off the network the engine is on where you can.
- The plugin must send the key: this repository's plugin, or the catalog plugin v0.2.0 or later. Older plugins send
  no key, so the engine refuses all their requests (and they pass the 511 on to visitors).
