# OpenWAF for Traefik – design

Status: plugin + engine done and tested (see `docs/research-step1-2.md`); backend core, CLI, MCP server and REST API
implemented and tested (unit tests + e2e) on branch `backend` – early development, not production ready. Web UI: later.

## Goal
A free WAF for any Traefik v3 (plain Docker/Compose, Swarm, Dokploy, Coolify, Kubernetes later). Same engine and
rule ideas as the sister project [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) – reuse its
Python code (`modsec_waf/openwaf/`: config, generator, collector, stats, geo, anon, countries, validate) wherever
it fits; it is Apache-2.0 and by the same author.

## Architecture
```
Internet -> Traefik --(OpenWAF plugin on the entrypoint)--> openwaf-engine (official owasp/modsecurity-crs:apache)
              |                                               | allowed -> proxies to openwaf-allow (nginx, always 200)
              +--> app (only if the engine allowed it)        | rules dir = CRS plugin dir, watcher reloads on change
                                                              v JSON audit log
                                        openwaf-backend (Python): config -> rules, logs -> SQLite,
                                        lists, CLI, MCP server, REST API (UI later)
```

## Decisions (fixed)
- **One repo**: `plugin/` (Go), `engine/` (config + watcher, no Dockerfile), `backend/` (Python), `ui/` (later),
  `deploy/`, `tests/`, `docs/`.
- **Engine = official images, unchanged, pinned by digest** (`owasp/modsecurity-crs:apache` = ModSecurity 2.9.15 +
  CRS 4.31.0, `nginx:alpine`, `traefik`). Ours is env vars + mounted files only. The **backend** is the one image we
  build ourselves (published to GHCR later).
- OpenWAF rules are mounted as a **CRS plugin**: our directory over `/etc/modsecurity.d/owasp-crs/plugins`
  containing `openwaf-config.conf`, `openwaf-before.conf`, `openwaf-after.conf` – all three must always exist (Apache
  fails on an empty Include wildcard). List files (IP / country / VPN) live in the same mounted dir (subfolder) and
  are referenced with `@ipMatchFromFile`.
- `engine/watcher.sh` (started via entrypoint override) polls rule-file checksums every 2 s, runs `httpd -t` then
  `httpd -k graceful`, and writes `/var/openwaf/status/reload.json`
  `{"result": "started|reloaded|invalid|error", "time": <unix>, "checksum": "<md5>", "message": "..."}`.
  An invalid config leaves the running rules untouched – **the backend must restore the previous files**.
- Updates: users pull images themselves. We keep a tested release for the latest Traefik and the latest engine
  build (daily CI). No updater, **no docker.sock for the backend**.
- `skipStaticFiles` and similar trade-offs are **the user's choice, default off/safe**.
- Interfaces (one core, all equal): **CLI**, **config file (YAML)**, **MCP server** (many users manage Traefik
  through AI assistants and never open a UI), **REST API**, web UI last.

## Engine facts / gotchas (verified)
- Real client IP: Traefik sets `X-Real-Ip` (and drops spoofed `X-Forwarded-For`/`X-Real-Ip` from clients);
  the engine uses `REMOTEIP_HEADER=X-Real-Ip`, `REMOTEIP_INT_PROXY=<docker range>`.
- **Site matching must use the Host header** (`REQUEST_HEADERS:Host`, lowercased, port stripped). The image's vhost
  has `UseCanonicalName on`, so `SERVER_NAME` is the container's ServerName, not the site.
- `MODSEC_RESP_BODY_ACCESS=Off`: the engine only sees the always-200 backend, never the app's response; response
  rules are useless and caused false positives.
- Audit log: `MODSEC_AUDIT_LOG_FORMAT=JSON`, one JSON object per line, top keys `transaction` (remote_address,
  time, transaction_id), `request` (request_line, headers), `response` (status), `audit_data` (messages,
  action.intercepted). Same format the aaPanel collector parses.
- ModSecurity chain rules: side effects (ctl/setvar/setenv) on a chain *starter* run on partial matches – put them on
  the last link (the aaPanel repo has a linter, `tests/modsec_lint.py`).
- Rule id ranges from OpenWAF aaPanel can be reused (41xxxxx).
- Plugin is a Traefik **local plugin** (never downloaded at start: a failed plugin load = 404 on every site).
  Yaegi interpreter: no method values (wrap in closures), stdlib only.

## Backend spec (to build, in this order)
1. **Core** (Python 3.12 package under `backend/`, src layout, pyproject):
   - config model loaded from one YAML file (`openwaf.yml`): engine mode (detect|block), paranoia, inbound
     threshold; per-site settings keyed by host (mode, paranoia, threshold, off); ip_allow / ip_block; access rules
     (site + path + allow-only/block IPs); URL allowlist; countries (mode off|block|allow, list, per-site
     inheritance as in aaPanel `countries.py`, database user-country default | dbip); VPN/datacenter/Tor categories
     (off|monitor|block, crawler and iCloud-relay allowances, paths, exempt sites); direct-IP / no-Host blocking;
     exclusions (rule id, optional site/path); custom rules. Strict validation with clear errors.
   - generator (pure): config -> the three CRS-plugin files + list files. Port from aaPanel `generator.py`, using the
     Host header for sites. Monitor mode = raise CRS inbound threshold; OpenWAF's own rules always enforce.
   - apply: write to a staging dir, swap atomically into the rules dir, wait for `reload.json` with the new checksum
     (timeout ~20 s); on `invalid`/`error`/timeout restore the previous files and report the Apache message.
   - collector: audit log -> SQLite (incremental read, rotation-safe, size cap, labels blocked/monitored), port from
     aaPanel `collector.py` / `stats.py`.
   - lists: country DB (ip-location-db user-country default, DB-IP optional), Tor + X4BNet VPN/datacenter lists,
     Google/Bing crawler and Apple iCloud Private Relay allowances; merged ranges; port from aaPanel `geo.py`/`anon.py`.
   - site discovery: Traefik API `/api/http/routers` -> hosts from `Host(...)` rules (optional, read-only).
2. **CLI** `openwaf`: `status`, `validate`, `apply`, `sites`, `site set <host> --mode monitor|block|off`,
   `ip allow|block add|del <ip/cidr>`, `logs [--tail] [--site] [--ip]`, `explain <unique-id|ip>`,
   `lists update`, `test` (canary attack must be blocked).
3. **MCP server** (official `mcp` Python SDK, stdio + streamable HTTP): tools mirroring the CLI. Read-only tools
   annotated `readOnlyHint`; changing tools annotated `destructiveHint` / not read-only so clients confirm; every
   change written to an audit trail (who/what/when).
4. **REST API** (FastAPI, bearer token) – same operations; UI later.
5. Backend container (python:3.12-slim based) added to `tests/e2e` compose: shares the rules dir and audit log with
   the engine. E2E grows: per-site Monitor vs Block via Host header, IP block, exclusion, logs collected, apply
   rollback on an invalid custom rule, CLI + MCP smoke tests.

## Backend decisions
Made while building the backend (simplest secure option where the spec left a choice):
- **Layers – run only what you need.** (1) Plugin + engine work on their own; rule files in the CRS plugin dir can be
  written by hand (the watcher reloads them). (2) The backend container has **no web UI**; it runs the log collector,
  and the REST API and the network MCP server (streamable HTTP) are **off unless enabled** (`OPENWAF_API=on`,
  `OPENWAF_MCP_HTTP=on`). A CLI-only install opens no ports; MCP over stdio via `docker exec -i ... openwaf mcp` needs
  none. (3) The UI will be a separate optional container calling the REST API (compose profile `ui`), not built yet.
- **Default mode `block`** (YAML `mode: block|monitor`; `detect` is accepted as an alias of `monitor`). The engine
  already blocks without the backend, so installing the backend does not silently weaken protection.
- **Config model**: pydantic models with `extra=forbid`; errors name the field (`sites.app.example.com.mode: ...`).
  YAML 1.1 `off`/`on` are read as the words. Site keys are hosts (lower-cased, `*.example.com` allowed, optional
  `aliases`); a `site:` reference in access rules / URL allowlist / exclusions may be any host. Saving rewrites the YAML
  (comments are not preserved; the CLI/MCP/API edit it, users may also edit it by hand and run `openwaf apply`).
- **Custom rules** are an allowlist of plain rule directives (`SecRule`, `SecAction`, `SecMarker`,
  `SecRuleRemove*`, `SecRuleUpdate*`); `exec:`, `SecRuleScript`, `@inspectFile`, `*FromFile` operators and OpenWAF/
  CRS/engine id ranges are rejected – they can be set over the REST API and MCP. Syntax is checked by `httpd -t`.
- **Generated layout**: `openwaf-config.conf` (global paranoia: blocking *and* detection level – CRS 901500 rejects
  detection < blocking – and inbound threshold), `openwaf-before.conf` (everything else, custom rules last),
  `openwaf-after.conf` (global exclusions, deny status); list files in `openwaf-lists/` referenced by the engine-side
  path. Only referenced lists are written (the watcher hashes every file in the dir). Rate limiting, CRS category
  toggles and response inspection from OpenWAF aaPanel are not ported yet. Country files are merged per country
  (adjacent / overlapping ranges collapsed), like the Tor / VPN / datacenter lists.
- **Monitor mode** raises the CRS inbound threshold only; OpenWAF's own rules (IP lists, access rules, countries,
  anonymous networks in `block`, direct-IP) and the image's own request-body/multipart deny rules (200002–200007)
  still enforce – they protect the parser, not the application.
- **`block_direct_ip: true` by default** (as in OpenWAF aaPanel): requests without a Host header or with an IP
  address as Host are denied, also in monitor mode (scanners); loopback and `/.well-known/` are exempt.
- **Missing list data is an error**: country / anonymous-network rules are refused with "run `openwaf lists update`"
  instead of being skipped (an allow-only country rule without data would lock everyone out; a skipped block rule
  would be a silent gap).
- **Apply**: generate + lint, then swap file by file (temp file next to the target + `os.replace`, lists first, conf
  files last, stale lists removed, conf files never deleted), compute the watcher's checksum from disk with
  engine-side paths, wait for `reload.json` with that checksum (reports with other checksums are ignored), restore the
  previous files on `invalid`/`error`/timeout and wait for the engine to reload them. Changes from the CLI/MCP/API
  edit `openwaf.yml` and apply in one transaction under a lock; a rejected apply restores `openwaf.yml` too.
- **Backend user uid/gid 999** = the engine's `httpd` user: ModSecurity creates the audit log `0640`, and rule files
  must be readable by the engine. No docker.sock; Traefik discovery uses the Traefik API (read-only, optional).
- **Audit trail**: JSON lines in `/data/audit-trail.jsonl` (`time, interface, actor, command, arguments, result`),
  written by the service layer for every change from any interface, including failed changes and rollbacks.
- **Auth**: one bearer token (`OPENWAF_API_TOKEN` or `OPENWAF_API_TOKEN_FILE`) for the REST API and MCP over HTTP,
  compared with `hmac.compare_digest`; both refuse to start without it (REST: min. 16 characters). They listen on
  127.0.0.1 unless `OPENWAF_LISTEN_HOST` is set; MCP DNS-rebinding host allowlist via `OPENWAF_MCP_ALLOWED_HOSTS`.
  REST API docs pages are disabled.
- **MCP SDK**: official `mcp` 2.x (`MCPServer`), pinned `<3`. Read-only tools: `readOnlyHint=true`; changing tools:
  `readOnlyHint=false, destructiveHint=true`. Anticipated failures are returned as tool errors with the reason.
- **Measured with real lists** (2026-12-10, Docker Desktop): `openwaf lists update` (all six sources) 36 s –
  ip-location-db user-country 597k ranges / 253 countries, Tor 760, VPN 12k, datacenter 54k, crawlers 88, iCloud relay
  14k merged entries. Apply with 4 large countries + Tor + VPN + datacenter (432k list lines, 8 MB rules dir):
  `httpd -t` + graceful reload confirmed in 2.5 s; engine memory 121 MB (63 MB without lists).
- **Collector labels**: `blocked` (intercepted), `monitored` (over the threshold or an OpenWAF rule matched, let
  through), `logged` (below the threshold, only with `logs.low_score`). The aaPanel `server`/`counted` labels do not
  apply here.

## Quality bar
Small commits, tests with every feature (pytest + the e2e suite), CI green, no secrets, nothing server-specific in
the repo. Keep Apache/ModSecurity syntax checked (linter). Credit data sources (README "Data sources & credits").
