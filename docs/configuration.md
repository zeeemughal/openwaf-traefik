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

## `logs`

| Option | Default | Meaning |
|---|---|---|
| `days` | `30` | Delete events older than this. |
| `max_mb` | `1024` | Size cap of the events database (oldest events are deleted). |
| `low_score` | `false` | Also store requests that matched rules below the threshold. |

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
| `OPENWAF_TRAEFIK_API` | – | Traefik API for site discovery, e.g. `http://traefik:8080` (optional, read-only). |
| `OPENWAF_TRAEFIK_API_AUTH` | – | `Authorization` header value for the Traefik API (e.g. `Basic ...`). |
| `OPENWAF_TEST_URL` | `http://<host of OPENWAF_TRAEFIK_API>` | Where the canary (`openwaf test`) sends its fake attack: Traefik's entrypoint. Without it (and without `OPENWAF_TRAEFIK_API`), `--url` is required. |
| `OPENWAF_TEST_HOST` | a discovered / configured site | Host header of the canary. Default: the first site discovered from Traefik (sites in `block` mode and on the `web` entrypoint first), else the first configured site. |
| `OPENWAF_REMOTEIP_INT_PROXY` | – | The engine's `REMOTEIP_INT_PROXY` (space or comma separated), only for `openwaf status`: it warns when all recent events come from inside this range or from one internal address - the engine then logs Traefik instead of the visitors. `deploy/docker-compose.yml` passes the same value to both. |
| `OPENWAF_API` | off | `on` enables the REST API. |
| `OPENWAF_MCP_HTTP` | off | `on` enables the MCP server over streamable HTTP (`/mcp`). |
| `OPENWAF_API_TOKEN` / `OPENWAF_API_TOKEN_FILE` | – | Bearer token (or a file containing it) for the REST API and MCP over HTTP; required for both (REST: at least 16 characters). |
| `OPENWAF_LISTEN_HOST` | `127.0.0.1` | Listen address of the REST API (and default for MCP over HTTP). |
| `OPENWAF_LISTEN_PORT` | `8080` | REST API port. |
| `OPENWAF_MCP_HOST` | `$OPENWAF_LISTEN_HOST` | Listen address of MCP over HTTP. |
| `OPENWAF_MCP_PORT` | `8081` | MCP over HTTP port. |
| `OPENWAF_MCP_ALLOWED_HOSTS` | – | Comma-separated `Host` values accepted by MCP over HTTP (DNS-rebinding protection when not on localhost). |
| `OPENWAF_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

### Engine (`openwaf-engine` container)

The engine is the official image, configured with its own variables (see `deploy/docker-compose.yml`). One of them
must match your setup:

| Variable | Default in `deploy/docker-compose.yml` | Meaning |
|---|---|---|
| `REMOTEIP_INT_PROXY` | `172.16.0.0/12` | Network range(s) of Traefik, space separated. The engine takes the visitor's address from `X-Real-Ip` only for requests from these addresses. `deploy/detect-network.sh` writes the right value to `deploy/.env` (e.g. `10.0.1.0/24` on Dokploy). |
