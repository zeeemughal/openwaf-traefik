# OpenWAF for Traefik – design

Status: early development, not production ready. Plugin, engine configuration and backend (core, CLI, MCP server,
REST API) are implemented and tested (Go unit tests, pytest, end-to-end suite). Web UI: later, as a separate
container. Measurements from the prototype: `docs/research-step1-2.md`.

## Goal
A free WAF for any Traefik v3 (plain Docker/Compose, Swarm, Dokploy, Coolify, Kubernetes later), with the same
engine and rule ideas as the sister project [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel)
(parts of the backend are derived from it, see NOTICE).

## Architecture as built
```
Internet -> Traefik --(OpenWAF plugin on the entrypoint)--> openwaf-engine (official owasp/modsecurity-crs:apache)
              |                                               | allowed -> proxies to openwaf-allow (nginx, always 200)
              +--> app (only if the engine allowed it)        | rules dir = CRS plugin dir, watcher reloads on change
                                                              v JSON audit log, reload.json
                                        openwaf-backend (optional, Python): openwaf.yml -> rules, logs -> SQLite,
                                        lists, CLI, MCP server, REST API (no UI)
```
Layers - run only what you need: (1) plugin + engine work alone, rule files can be written by hand; (2) the
backend container (CLI and log collector; REST API and MCP over HTTP off unless enabled); (3) a UI container later.

### Repository
| Path | What |
|---|---|
| `plugin/` | Traefik local plugin (Go, standard library, Yaegi-compatible): forwards every request to the engine, passes it on only when allowed; body limit, hop-by-hop headers removed, fail open/closed, optional static-file skip. |
| `engine/` | Configuration for the official CRS image: `watcher.sh` (test + graceful reload, `reload.json`), `waf-vhosts.conf`, `allow-nginx.conf`, the initial rule files. |
| `backend/` | Python package `openwaf` + Dockerfile (below). |
| `deploy/` | Example compose next to an existing Traefik, Traefik static/dynamic snippets, example `openwaf.yml`. |
| `tests/e2e/` | End-to-end suite: Traefik + plugin + engine + backend + whoami (`lib.sh`, `10-plugin.sh`, `20-reload.sh`, `30-backend.sh`). |

### Backend modules (`backend/src/openwaf/`)
| Module | Responsibility |
|---|---|
| `config.py` | `openwaf.yml` model (pydantic, unknown keys rejected), validation of everything that reaches ModSecurity (hosts, paths, IPs, rule refs, custom rules), load/save. |
| `choices.py` | One source for modes, log actions, list names, limits and defaults used by CLI, MCP and API. |
| `ruleids.py` | Named rule-id blocks inside 4100000-4199999 and the config limits derived from them. |
| `sites.py`, `countries.py` | Host / wildcard matching, per-site modes; per-site country rules with inheritance. |
| `generator.py` | Pure: `Config` -> `openwaf-config.conf`, `openwaf-before.conf`, `openwaf-after.conf`, `openwaf-lists/*.txt`. |
| `lint.py` | Structural checker for generated rules (the real check is `httpd -t` in the engine). |
| `apply.py` | Swap files into the rules dir, compute the watcher's checksum, wait for `reload.json`, restore exactly on failure. |
| `collector.py` | Audit log -> SQLite (incremental, rotation-safe, size cap), labels, queries. |
| `suggest.py` | Narrow exclusion suggestions from an event (one per matched variable), matched variables of events. |
| `remoteip.py` | Client-address check for `openwaf status` (wrong `REMOTEIP_INT_PROXY`). |
| `mcp_check.py` | `openwaf mcp-check`: the MCP server over stdio, tools, annotations, `status` + `sites`. |
| `lists.py` | Country database and Tor / VPN / datacenter / crawler / relay lists (download, merge, lookup). |
| `discovery.py` | Read-only site discovery from the Traefik API. |
| `audit.py` | Audit trail of changes (JSON lines). |
| `service.py` | The one core: every operation of every interface, transactions, error contract (`OpError`). |
| `cli.py`, `mcp_server.py`, `api.py`, `server.py` | Interfaces: CLI, MCP (stdio / streamable HTTP), REST API, `openwaf serve`. |
| `settings.py` | Environment variables -> `Settings` (all documented in `docs/configuration.md`). |

## Decisions (fixed)
- **One repo** (`plugin/`, `engine/`, `backend/`, `ui/` later, `deploy/`, `tests/`, `docs/`).
- **Engine = official images, unchanged, pinned by digest** (`owasp/modsecurity-crs:apache` = ModSecurity 2.9.15 +
  CRS 4.31.0, `nginx`, `traefik`, `traefik/whoami` for tests; the backend's Python base too). Ours is env vars +
  mounted files only. The **backend** is the one image we build ourselves (published to GHCR later).
- OpenWAF rules are mounted as a **CRS plugin**: our directory over `/etc/modsecurity.d/owasp-crs/plugins`
  containing `openwaf-config.conf`, `openwaf-before.conf`, `openwaf-after.conf` – all three must exist (Apache fails
  on an empty Include wildcard). List files live in `openwaf-lists/` in the same dir, referenced with
  `@ipMatchFromFile`.
- `engine/watcher.sh` (started via entrypoint override) polls the checksum of the rules dir every 2 s, runs `httpd -t`
  then `httpd -k graceful`, and writes `/var/openwaf/status/reload.json`
  `{"result": "started|reloaded|invalid|error", "time": <unix>, "checksum": "<md5>", "message": "..."}`. An invalid
  config leaves the running rules untouched – the backend restores the previous files.
- Updates: users pull images themselves; dependabot proposes digest / dependency updates; daily CI against the
  pinned versions. No updater, **no docker.sock for the backend**.
- `skipStaticFiles` and similar trade-offs are **the user's choice, default off/safe**.
- Interfaces (one core, all equal): **CLI**, **config file (YAML)**, **MCP server**, **REST API**, web UI last.

## Engine facts / gotchas (verified)
- Real client IP: Traefik sets `X-Real-Ip` (and drops spoofed `X-Forwarded-For`/`X-Real-Ip` from clients);
  the engine uses `REMOTEIP_HEADER=X-Real-Ip`, `REMOTEIP_INT_PROXY=<Traefik's network range>`. The range must contain
  Traefik's address, or every event is logged as Traefik (verified on a 10.0.1.0/24 network like Dokploy's overlay with
  the old fixed 172.16.0.0/12): `deploy/detect-network.sh` writes it to `deploy/.env`, `openwaf status` warns when
  all recent events come from one internal address or from inside the trusted range.
- Variable names in the audit log: CRS rules log `Matched Data: ... found within <VARIABLE>: ...`. This ModSecurity
  2.9 build names JSON body fields `ARGS:<key>` (nested `ARGS:query.sql`, no `json.` prefix - recorded in the
  fixtures). Exclusion suggestions take the name from that text, never build it.
- **Site matching must use the Host header**, normalised once (lower-case, no port, no trailing dot - Traefik routes
  `example.com.` like `example.com`) into `TX:openwaf_host`. The image's vhost has `UseCanonicalName on`, so
  `SERVER_NAME` is the container's ServerName, not the site.
- `MODSEC_RESP_BODY_ACCESS=Off`: the engine only sees the always-200 backend, never the app's response; response
  rules are useless and caused false positives.
- Audit log: `MODSEC_AUDIT_LOG_FORMAT=JSON`, one JSON object per line, top keys `transaction` (remote_address,
  time, transaction_id), `request` (request_line, headers), `response` (status), `audit_data` (messages,
  action.intercepted). The collector fixtures are recorded from the e2e stack (`tests/e2e/record-fixtures.sh`).
- ModSecurity chain rules: side effects (ctl/setvar/setenv) on a chain *starter* run on partial matches – put them on
  the last link (`openwaf.lint` checks this).
- OpenWAF's rule ids: 4100000-4199999 (same range as OpenWAF for aaPanel), allocated in named blocks
  (`backend/src/openwaf/ruleids.py`).
- Plugin is a Traefik **local plugin** (never downloaded at start: a failed plugin load = 404 on every site).
  Yaegi interpreter: no method values (wrap in closures), stdlib only.

- Traefik cleans the path before middlewares (`/%61dmin/`, `//admin/`, `/admin/../admin/` arrive as `/admin/`);
  generated path conditions decode and normalise too (`t:urlDecodeUni,t:normalizePath`) in case that changes.
- Apache continues a configuration line only on a single backslash right before the newline; custom-rule
  validation splits lines exactly like that.

## Backend decisions
Made while building the backend (simplest secure option where the spec left a choice):
- **Layers – run only what you need.** (1) Plugin + engine work on their own; rule files in the CRS plugin dir can be
  written by hand (the watcher reloads them). (2) The backend container has **no web UI**; it runs the log collector,
  and the REST API and the network MCP server (streamable HTTP) are **off unless enabled** (`OPENWAF_API=on`,
  `OPENWAF_MCP_HTTP=on`). A CLI-only install opens no ports; MCP over stdio via `docker exec -i ... openwaf mcp` needs
  none. (3) The UI will be a separate optional container calling the REST API (compose profile `ui`), not built yet.
- **Default mode `block`** (YAML `mode: block|monitor`; `detect`, the ModSecurity term, is accepted as `monitor`). The engine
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
- **MCP SDK**: official `mcp` 2.x (`MCPServer`), pinned `<3`. Read-only tools: `read_only_hint=True`; changing tools:
  `read_only_hint=False, destructive_hint=True` (snake_case in the SDK 2.x, `readOnlyHint` / `destructiveHint` on the
  wire; the canonical name sets are `mcp_server.READ_ONLY_TOOLS` / `CHANGING_TOOLS`, checked by `openwaf mcp-check`).
  Anticipated failures are returned as tool errors with the reason (`result.is_error`).
- **Measured with real lists** (2026-12-10, Docker Desktop): `openwaf lists update` (all six sources) 36 s –
  ip-location-db user-country 597k ranges / 253 countries, Tor 760, VPN 12k, datacenter 54k, crawlers 88, iCloud relay
  14k merged entries. Apply with 4 large countries + Tor + VPN + datacenter (432k list lines, 8 MB rules dir):
  `httpd -t` + graceful reload confirmed in 2.5 s; engine memory 121 MB (63 MB without lists).
- **Collector labels**: `blocked` (intercepted), `monitored` (over the threshold or an OpenWAF rule matched, let
  through), `logged` (below the threshold, only with `logs.low_score`). The aaPanel `server`/`counted` labels do not
  apply here.

## Quality bar
Small commits, tests with every feature (pytest with coverage >= 85%, Go tests with -race, the e2e suite), CI green
(ruff, mypy, shellcheck, gofmt), no secrets, nothing server-specific in the repo, documentation addresses only.
Generated ModSecurity syntax is checked by the linter and by `httpd -t` in the e2e suite. Data sources are
credited (README "Data sources & credits", NOTICE). See CONTRIBUTING.md.
