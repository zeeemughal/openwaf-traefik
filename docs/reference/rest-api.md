# REST endpoints

Only with `OPENWAF_API=on`. Every call except `GET /healthz` needs `Authorization: Bearer <token>`. Bodies are JSON;
unknown query parameters are refused with `400`, invalid or unknown body fields with `422`. How to enable and call it:
[REST API guide](../guides/rest-api.md).

## Read

| Method and path | Returns |
|---|---|
| `GET /healthz` | `{"ok": true}` (no token) |
| `GET /api/status` | Engine, config, rules, logs, lists status, engine key and `engine_auth` (`enforced` / `not enforced` / `unknown`) - like `openwaf status` |
| `GET /api/config` | The effective configuration with all defaults |
| `GET /api/sites` | Configured sites; discovered hosts with their Traefik routers, inspection summary and per-app label settings applied / ignored; the OpenWAF middlewares with their own options ([shape](#get-apisites)) |
| `GET /api/apps` | Apps, every route with its membership (`status` member / conflict / none, `via` anchor / file option / automatic, `why`, `pending`), conflicts, suggested apps, possible members and `plan` (where the settings apply, per host; `ambiguous` hosts get their strictest) - like `openwaf app list` |
| `GET /api/logs?site=&ip=&action=attacks&rule_id=&category=&network=&hours=&limit=` | `{"events": [...]}`. `category`: the event's category, e.g. `SQL injection`; `network`: `tor`, `vpn` or `datacenter` (events from such a network, whatever the attack). Each event has `category` / `rule_id` (the attack when there was one), `network` and `tags` (network, country or IP list rules the request also hit: `tor`, `vpn`, `datacenter`, `country`, `ip-block`, `direct-ip`). `status` is the engine's answer: what the visitor got when `action` is `blocked`; for other actions usually `200` - the request was passed on to the app, whose own answer the engine never sees (a `4xx` there means the request never reached the app, e.g. `408` when the body did not arrive). |
| `GET /api/explain/{key}` | An event (unique id or number) or an IP explained, with exclusion suggestions |
| `GET /api/stats?hours=24` | Event counts over time per label; top rules, IPs, countries, sites, categories, and attacks by network (`top_networks`) (cached 30 s) |
| `GET /api/audit?n=` | `{"entries": [...]}` - the audit trail |
| `GET /api/rate-limits` | `{"rules": [...]}` |
| `GET /api/limits` | Request body limits: global, `ceilings`, every site's effective limits and path limits - like `openwaf limits show` |
| `POST /api/validate` | Validate the current config, or `{"yaml": "..."}` |
| `POST /api/test` | The canary; optional `{"url": "...", "host": "..."}` |
| `POST /api/update/check` | Ask GitHub now for the latest release (the web UI's **Check now**): `{"checked": true, "update": {...}}` with the notice as in `status`. At most one request a minute: within it `checked: false` and `retry_after` (seconds); with `update_check: false` (or an invalid `openwaf.yml`) no request is made (`checked: false`). Nothing is installed: `update.upgrade_command` is the command to run on the host |

Logs and statistics are served from the stored events even while `openwaf.yml` is invalid.

### `GET /api/sites`

```json
{
  "global_mode": "block",
  "configured": {"shop.example.com": {"mode": "block", "paranoia": 2, "...": "..."}},
  "discovery": "ok",
  "discovered": [
    {
      "host": "shop.example.com",
      "auto_domain": false,
      "config_mode": "block",
      "inspected": "partial",
      "uninspected_routers": ["shop-internal@docker"],
      "uninspected_catch_all": [
        {"router": "files@docker", "entrypoint": "web", "reason": "no router on the entrypoint"}
      ],
      "mode": "block",
      "modes": {"block": 2},
      "routers": [
        {"name": "shop-internal@docker", "provider": "docker", "entrypoints": ["internal"], "status": "enabled",
         "middlewares": [], "inspected": false, "inspected_by": "", "mode": "none"},
        {"name": "shop-web@docker", "provider": "docker", "entrypoints": ["web"], "status": "enabled",
         "middlewares": ["openwaf@file"], "inspected": true, "inspected_by": "openwaf@file", "mode": "block",
         "labels": {"inspected_by": "openwaf@file", "settings_from": [], "requested": {}, "applied": {},
                    "ignored": []}}
      ]
    }
  ],
  "unhosted_routers": [
    {"name": "files@docker", "provider": "docker", "rule": "PathPrefix(`/files`)", "kind": "path",
     "entrypoints": ["web"], "status": "enabled", "middlewares": [], "inspected": false, "inspected_by": "",
     "mode": "none", "internal": false}
  ],
  "tcp_routers": [
    {"name": "db@docker", "provider": "docker", "rule": "HostSNI(`*`)", "entrypoints": ["postgres"],
     "status": "enabled"}
  ],
  "middlewares": {
    "openwaf@file": {"provider": "file", "settings_only": false, "waf_url": "http://openwaf-engine:8080",
                     "fail_open": true, "error_status": 502, "timeout_millis": 2000, "max_body_bytes": 10485760,
                     "skip_static_files": false, "engine_key_file": "/etc/dokploy/traefik/dynamic/openwaf/engine-key",
                     "inline_engine_key": false, "settings": {"fail_open": true}, "routers": 2, "ignored": []}
  },
  "labels_policy": {"allowed": true, "stricter_only": true, "exclude_rules": []}
}
```

- One entry per host (lower-case, no port or trailing dot); Traefik reports one router per entrypoint.
- `inspected`: `yes` (every router goes through an inspecting OpenWAF middleware), `partial` (some do not:
  `uninspected_routers` - requests through them are not checked; or `uninspected_catch_all`, see below), `no`,
  `unknown` (the OpenWAF middlewares could not be read from Traefik: `discovery` says why, the hosts are still
  listed). Disabled routers are listed with their `status` but do not count.
- `unhosted_routers`: HTTP routers without a fixed host (`kind`: `HostRegexp`, `path` - PathPrefix / Path only,
  `catch-all` - no rule or `PathPrefix(`/`)`, `other`). Traefik picks a router by rule priority, so such a router
  can take requests for other hosts. For each entrypoint E of an enabled, uninspected one R that can match the
  host (no host constraint, or a HostRegexp matching the host - a regex the backend cannot read counts as matching),
  the host is `partial` and lists `{router, entrypoint, reason}` in `uninspected_catch_all` when
  - it has no enabled router on E: its requests on E fall through to R (e.g. plain HTTP on `web` when the app only
    has a `websecure` router), or
  - none of its routers on E covers every request for the host: only a plain `Host(...)` rule (or
    `Host(a) || Host(b)`) does - `Host(x) && PathPrefix(/api)`, methods, headers or a rule the backend cannot read
    cover only part of it (`covers_host: false`), or
  - every covering router on E could lose to R: Traefik tries routers by `priority` (explicit, else the rule's
    length); R counts when its priority is higher or equal.

  A rule with a branch without a host (`Host(a) || PathPrefix(/x)`) is also listed here: that branch takes requests
  for every host.

  Traefik's own routers (provider `internal`: API, dashboard, ACME challenge, redirections) are listed with
  `internal: true` and never count. Routers report their effective `priority`.
- `tcp_routers`: TCP routers - the plugin sees HTTP only, so they are never inspected.
- `waf_url` is shown without user / password.
- `mode`: the mode of the inspected routers, `mixed` when they differ (`modes` counts routers per mode), `none` when
  nothing inspects. `config_mode`: the mode `openwaf.yml` gives the host.
- `auto_domain`: a generated wildcard-DNS name (`*.sslip.io`, `*.traefik.me`, `*.nip.io`), e.g. Dokploy's.
- A router's `labels`: per-app settings of its own settingsOnly middlewares (Traefik / Docker labels) - `applied`,
  and `ignored` with the reason. The inspecting middleware's own options (`failOpen`, ...) are in `middlewares`, with
  `ignored`: its own `mode` / `paranoia` / `excludeRules` that the `labels:` policy or a missing engine key ignores.

## Change

| Method and path | Body |
|---|---|
| `POST /api/apply` | - (dry run lists the rule files that would change) |
| `PUT /api/sites/{host}` | `{"mode": "monitor", "paranoia": 2, "inbound_threshold": 0}` |
| `DELETE /api/sites/{host}` | - |
| `PUT /api/apps/{name}` | `{"add_routes": ["shop.example.com", "api.example.com/v2"], "remove_routes": [], "auto_join": true, "mode": "block", "paranoia": 2, "inbound_threshold": 5, "body_bytes": 262144, "args": 2000}` (every field optional; creates the app; a whole-host route moves its host's `sites:` settings into the app; `loosens` lists anchor routes that get looser settings) |
| `DELETE /api/apps/{name}` | - |
| `POST /api/apps/suggestions/{id}/configure` | `{"name": "shop"}` (optional): create the suggested app |
| `POST /api/apps/{name}/confirm` | `{"route": "api.example.com/v2"}`: an automatic member becomes an anchor |
| `PUT /api/mode` | `{"mode": "block"}` |
| `POST /api/ip/{allow\|block}` | `{"ip": "203.0.113.7"}` |
| `DELETE /api/ip/{allow\|block}?ip=203.0.113.0/24` | - (the address or CIDR in the query string, never in the path: a `/` there would be `%2F`, which the WAF engine refuses) |
| `POST /api/exclusions` | `{"rules": "942100", "site": "", "path": "", "match": "prefix", "target": "", "comment": ""}` |
| `DELETE /api/exclusions/{n}` | optional: the exclusion you expect at position `n`, e.g. `{"rules": ["942100"]}` |
| `PUT /api/custom-rules` | `{"rules": "SecRule ..."}` |
| `POST /api/rate-limits` | a [rate limit](configuration.md#rate_limits-list-at-most-30) plus `"replace": true/false` |
| `POST /api/rate-limits/presets/{login\|api}` | optional `{"site": "", "name": "", "replace": false}` |
| `DELETE /api/rate-limits?name=Login` | - (the name in the query string: names may contain `/`) |
| `PUT /api/limits` | `{"body_bytes": 65536, "args": 500}` (either) - the global [limits](configuration.md#limits-request-body-limits) |
| `PUT /api/sites/{host}/limits` | `{"body_bytes": 0, "args": 200}` (either; `0` = the global limit) |
| `POST /api/sites/{host}/limits/paths` | `{"path": "/upload", "match": "prefix", "body_bytes": 0, "args": 0, "comment": "", "replace": false}` |
| `DELETE /api/sites/{host}/limits/paths` | `{"path": "/upload", "match": "prefix"}` (`match` optional) |
| `PUT /api/labels` | `{"allowed": true, "stricter_only": true, "exclude_rules": []}` (any of them) |
| `POST /api/lists/update` | optional `{"names": ["geo", "tor"], "force": false, "accept_large_change": false, "beyond_hard_cap": false, "expected_sha256": ""}` (`force` downloads again; `accept_large_change` applies the named lists the safety check held - the held list in `lists/<name>.refused.txt`; an accept takes exactly one list and `expected_sha256` = the SHA-256 of the held list you reviewed (status shows it; nothing is applied if it changed since); `beyond_hard_cap` (only with `accept_large_change`) also when it adds more than four /8s / a /20 (see [Countries and networks](../guides/countries-networks.md#a-held-update))) |

## Dry run and preview binding

- Every change of `openwaf.yml` (and `POST /api/apply`) takes `?dry_run=true`: validated and generated, nothing
  saved, applied, audited or collected, without waiting for the apply lock. The answer has the `diff` of
  `openwaf.yml` (apply: the rule files that would change) and its `config_hash`.
- Send that back as `?expect=<config_hash>` with the real change. It is refused with `409` (`stale_preview: true`)
  if `openwaf.yml` changed since the preview.
- `POST /api/lists/update` has no dry run and takes no `expect` (both refused with `400`).

## Status codes

| Code | Meaning |
|---|---|
| `400` | Invalid input or unknown query parameter |
| `422` | Invalid request body or parameter type (unknown or missing fields) |
| `401` | Missing or wrong token |
| `404` | No such event (explain) |
| `409` | Rejected: stale preview, invalid `openwaf.yml`, or the engine refused the new rules (they were rolled back) |
| `502` | The canary request through Traefik failed |
| `200` | Done; changing calls return `ok`, the `change`, the `apply` result and any `warnings` |

Errors are JSON: `{"ok": false, "error": "...", ...}`.
