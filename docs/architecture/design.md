# Architecture

How OpenWAF for Traefik is built and why. For the short version see the [home page](../index.md#how-it-works);
for the security boundaries see the [security model](security-model.md).

Status: early development, not production ready. Plugin, engine configuration and backend (core, CLI, MCP server,
REST API) are implemented and tested (Go unit tests, pytest, end-to-end suite). Web UI: a separate optional
container (`ui/`, [Web UI](../guides/web-ui.md)). Measurements from the prototype: [R&D notes](../rd-notes/research-step1-2.md).

## Goal
A free WAF for any Traefik v3 (plain Docker/Compose, Swarm, Dokploy, Coolify, Kubernetes later), with the same
engine and rule ideas as the sister project [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel)
(parts of the backend are derived from it, see [Credits](../credits.md)).

## Architecture as built
```
Internet -> Traefik --(OpenWAF plugin on the entrypoint)--> openwaf-engine (official owasp/modsecurity-crs:apache)
              |                                               | allowed -> proxies to openwaf-allow (nginx, always 200)
              +--> app (only if the engine allowed it)        | rules dir = CRS plugin dir, watcher reloads on change
                                                              v JSON audit log, reload.json
                                        openwaf-backend (optional, Python): openwaf.yml -> rules, logs -> SQLite,
                                        lists, CLI, MCP server, REST API (no UI)
                                                              ^ REST API on a Unix socket shared with the UI only
                                        openwaf-ui (optional): nginx serving the Svelte app, /api/ proxied
```
Layers - run only what you need: (1) plugin + engine work alone, rule files can be written by hand; (2) the
backend container (CLI and log collector; REST API and MCP over HTTP off unless enabled); (3) the UI container.

### Repository
| Path | What |
|---|---|
| `plugin/` | Traefik local plugin (Go, standard library, Yaegi-compatible): forwards every request to the engine, passes it on only when allowed; body limit, hop-by-hop headers removed, fail open/closed, optional static-file skip. |
| `engine/` | Configuration for the official CRS image: `watcher.sh` (test + graceful reload, `reload.json`), `waf-vhosts.conf`, `allow-nginx.conf`, the initial rule files. |
| `backend/` | Python package `openwaf` + Dockerfile (below). |
| `deploy/` | Example compose next to an existing Traefik, Traefik static/dynamic snippets, example `openwaf.yml`. |
| `tests/e2e/` | End-to-end suite: Traefik + plugin + engine + backend + whoami (`lib.sh`, `10-plugin.sh`, `20-reload.sh`, `30-backend.sh`, `40-labels-rate.sh`, `45-rate-concurrency.sh` + `rate_engine.py`, `50-engine-auth.sh`, `60-pcre-limits.sh`, `70-body-limits.sh`). |
| `ui/` | Optional web UI: Svelte 5 + TypeScript + Vite, ECharts; nginx image (static files + `/api/` proxy). [Web UI](../guides/web-ui.md). |
| `tools/` | `yaegi-check/` (the plugin in Traefik's interpreter), `sync-plugin-repo.sh` (tree of the catalog repo `traefik-openwaf`). |

### Backend modules (`backend/src/openwaf/`)
| Module | Responsibility |
|---|---|
| `config.py` | `openwaf.yml` model (pydantic, unknown keys rejected), validation of everything that reaches ModSecurity (hosts, paths, IPs, rule refs, custom rules), load/save. |
| `choices.py` | One source for modes, log actions, list names, limits and defaults used by CLI, MCP and API. |
| `ruleids.py` | Named rule-id blocks inside 4100000-4199999 and the config limits derived from them. |
| `sites.py`, `countries.py` | Host / wildcard matching, per-site modes; per-site country rules with inheritance. |
| `generator.py` | Pure: `Config` -> `openwaf-config.conf`, `openwaf-before.conf`, `openwaf-after.conf`, `openwaf-gate.conf` (the engine key gate's digests), `openwaf-lists/*.txt`. |
| `lint.py` | Structural checker for generated rules (the real check is `httpd -t` in the engine). |
| `apply.py` | Swap files into the rules dir, compute the watcher's checksum, wait for `reload.json`, restore exactly on failure. |
| `collector.py` | Audit log -> SQLite (incremental, rotation-safe, size cap), labels, queries. |
| `suggest.py` | Narrow exclusion suggestions from an event (one per matched variable), matched variables of events. |
| `remoteip.py` | Client-address check for `openwaf status` (wrong `REMOTEIP_INT_PROXY`). |
| `mcp_check.py` | `openwaf mcp-check`: the MCP server over stdio, tools, annotations, `status` + `sites`. |
| `lists.py` | Country database and Tor / VPN / datacenter / crawler / relay lists (download, merge, lookup). |
| `discovery.py` | Read-only site discovery from the Traefik API (routers, OpenWAF middlewares and their options). |
| `labels.py` | Per-app settings of a router's middleware chain: which instance inspects, what is applied / ignored. |
| `enginekey.py` | The engine key that authenticates the plugin's per-app settings to the engine (create, read, SHA-1 digest for the rules). |
| `autoupdate.py` | Automatic list updates in `openwaf serve` (interval + jitter, state for `openwaf status`). |
| `audit.py` | Audit trail of changes (JSON lines). |
| `service.py` | The one core: every operation of every interface, transactions, error contract (`OpError`). |
| `cli.py`, `mcp_server.py`, `api.py`, `server.py` | Interfaces: CLI, MCP (stdio / streamable HTTP), REST API, `openwaf serve`. |
| `settings.py` | Environment variables -> `Settings` (all documented in [Environment variables](../reference/environment.md)). |

## Decisions (fixed)
- **One repo** (`plugin/`, `engine/`, `backend/`, `ui/`, `deploy/`, `tests/`, `docs/`).
- **Engine = official images, unchanged, pinned by digest** (`owasp/modsecurity-crs:apache` = ModSecurity 2.9.17 +
  CRS 4.32.0, `nginx`, `traefik`, `traefik/whoami` for tests; the backend's Python base too). Ours is env vars +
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
  pinned versions. No updater, **no docker.sock for the backend**. The update notice only tells (and names the
  command); `deploy/upgrade.sh` is run by the admin on the host, never by the backend.
- `skipStaticFiles` and similar trade-offs are **the user's choice, default off/safe**.
- Interfaces (one core, all equal): **CLI**, **config file (YAML)**, **MCP server**, **REST API**, web UI last.

## Engine facts / gotchas (verified)
- Real client IP: Traefik sets `X-Real-Ip` (and drops spoofed `X-Forwarded-For`/`X-Real-Ip` from clients);
  the engine uses `REMOTEIP_HEADER=X-Real-Ip`, `REMOTEIP_INT_PROXY=<Traefik's network range>`. The range must contain
  Traefik's address, or every event is logged as Traefik (verified on a 10.0.1.0/24 network like Dokploy's overlay with
  the old fixed 172.16.0.0/12): `deploy/detect-network.sh` writes it to `deploy/.env`, `openwaf status` warns when
  all recent events come from one internal address or from inside the trusted range.
  Behind a CDN or another proxy, the plugin option `trustedProxies` sets `X-Real-Ip` itself (peer trusted ->
  `X-Forwarded-For` from right to left, skipping trusted entries), for the engine and the app; the engine is unchanged.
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
  none. (3) The UI is a separate optional container calling the REST API (compose profile `ui`, see "Web UI" below).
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
  path. Only referenced lists are written (the watcher hashes every file in the dir). CRS category toggles and
  response inspection from OpenWAF aaPanel are not ported (rate limiting is, see below). Country files are merged per country
  (adjacent / overlapping ranges collapsed), like the Tor / VPN / datacenter lists.
- **Monitor mode** raises the CRS inbound threshold only; OpenWAF's own rules (IP lists, access rules, countries,
  anonymous networks in `block`, direct-IP) and the image's multipart deny rules (200003, 200004) still enforce - they
  protect the parser, not the application. Body size and field limits only log in monitor mode (see "Request body
  limits"): the image's 200002 (body parse error) is removed per monitor-mode request and its errors are logged,
  200005 likewise (PCRE limits), 200007 is replaced by OpenWAF's field limit.
- **`block_direct_ip: true` by default** (as in OpenWAF aaPanel): requests without a Host header or with an IP
  address as Host are denied, also in monitor mode (scanners); loopback and plain fetches of `network_exempt_paths` are exempt.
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
  through), `counted` (a rate limit in `count` mode fired), `logged` (below the threshold, only with
  `logs.low_score`). `attacks` = blocked + monitored + counted. The aaPanel `server` label does not apply here.
- **Per-app settings (labels).** The plugin options `mode`, `paranoia`, `excludeRules` go to the engine as
  `X-OpenWAF-Mode/-Paranoia/-Exclude`; every `X-OpenWAF-*` header from a client is deleted from the request (before
  the engine copy is built and before the app sees it). The generated rules apply them after the global and per-site
  settings (labels win) and enforce `labels:` - the plugin is not trusted alone. **Engine key** (review of #10; since the engine-auth change it authenticates every request, see "Engine
  authentication" below): label rules are chained on the key flag `tx.openwaf_auth` as well. Considered: the key in
  `openwaf.yml` (simplest to write, but then every config read - REST `GET /api/config`, dry-run diffs, the audit
  trail - would need redaction) and a plugin-version handshake (cannot authenticate anything). Defaults are the secure choice:
  `allowed: true`, `stricter_only: true` (only `mode=block` and a higher paranoia; set `false` on single-owner servers).
  ModSecurity 2 does not expand macros in `ctl:` (tested: `ctl:ruleRemoveById=%{TX.1}` removes nothing), so app
  exclusions need an admin allowlist (`labels.exclude_rules`), one generated rule per entry. Label `off` switches
  the CRS off for the app; OpenWAF's own rules have run before (like monitor mode). A site `off` in openwaf.yml stays
  off.
- **Engine authentication** (release-gating for v0.1.0; verified problems: any container on Traefik's network - every
  app on Dokploy - could call the engine directly with a forged `X-Real-Ip`, get that address rate-limited / banned
  and store forged events under it; and the inline `engineKey` was readable by every container through Traefik's
  API). Decisions:
  - **The key gate, outside ModSecurity** (review of #22, round 3 - the decision after three rounds in which each
    review found one more way for custom rules to remove or imitate a ModSecurity refusal rule: a quoted id, an id
    split across a continuation line, an id ModSecurity's `atoi` wraps to 4108007 plus a `proxy:` that relays a
    real 511). `engine/waf-vhosts.conf` has two layers in the engine container. **Outer**: the public ports
    (`${PORT}`, `${SSL_PORT}`) with `SecRuleEngine Off`; `RewriteCond expr "! sha1(req('X-OpenWAF-Key')) =~
    /${OPENWAF_KEY_RX}/"` -> `R=511` + `X-OpenWAF-Engine-Auth: refused`; otherwise `ProxyPass` to the inner listener
    (`ProxyAddHeaders off`, `ProxyErrorOverride off`, the header unset on proxied answers). **Inner**:
    `127.0.0.1:8081` (not reachable from the network), every generated and custom rule, `RemoteIPInternalProxy
    127.0.0.1` - X-Real-Ip is trusted only from the gate. The digests are `Define OPENWAF_KEY_RX` in the generated
    `openwaf-gate.conf` (a fourth managed file; its name matches none of the CRS plugin include patterns), included
    after a fail-closed default; the watcher reloads on change like any rule file. Custom rules cannot reach the
    outer layer: they are ModSecurity directives (allowlist; `<...>` sections and every Apache directive refused) in a
    file ModSecurity includes. Measured in the spike with worst-case hand-written inner rules (`SecRuleRemoveById
    1-2147483647`, the `proxy:` relay with a marker header, a rule that audit-logs every request it sees): keyless
    requests got the gate's 511 and wrote 0 audit rows; 20 keyless forged requests under a rate rule were not
    counted. Cost: about +1 ms GET p50, 1 MiB uploads unchanged, one more worker slot per request in flight.
  - **No key = refuse everything** (fail closed): without `openwaf-gate.conf` the gate's default regex matches no
    digest. The backend creates the key and the gate on its first real apply; `deploy/engine-key.sh` does it for an
    engine without the backend. A key file that exists but is invalid stops the apply (a broken file must not take
    every site down). The gate file and the key rule are left out of the preview hash (`config_hash`).
  - **The refusal signal is 511 + `X-OpenWAF-Engine-Auth: refused`**, and the plugin needs both before it treats an
    answer as "engine unavailable" (errorStatus / failOpen, logged as an authentication failure, throttled). The
    gate unsets the header on everything it proxies, so a 511 from inside (a rule relaying another server, even one
    sending the header) is an ordinary block - also with failOpen (e2e). 511 stays reserved in `openwaf.yml`.
  - **Custom rules no longer guard authentication**: their checks (one line per directive, ids, status, literal tag /
    msg selectors) protect OpenWAF's other generated rules; a closed grammar is a follow-up.
  - **Key from a file** (`engineKeyFile`), never from Traefik's dynamic configuration (Traefik's API shows that to
    whoever reaches it). The file lives in a subdirectory of Traefik's dynamic directory, which Traefik already
    mounts (Dokploy mounts only that and `traefik.yml`). Verified in Traefik v3.8.0's source: the file provider
    recurses into subdirectories when loading but only reads `.yml/.yaml/.toml` (so `engine-key` and the backend's
    `.engine-key-*` temp files are skipped), and watches only the top directory (a key change triggers no reload).
    The backend mounts only that subdirectory, as a directory (single-file bind mounts go stale on atomic replace).
    The plugin stats the file at most every 2 s (CAS on an atomic deadline: one request stats, no goroutine -
    Traefik never stops old instances), re-reads it on an mtime / size change, keeps the last valid key on errors,
    and re-checks 250 ms after a refusal. Yaegi runs `os.Stat` / `os.Open` (tools/yaegi-check).
  - **Inline `engineKey` removed**, not deprecated: there is no installed base before v0.1.0, and any inline key is
    exposed in the API - a fallback would keep the leak alive. The option stays in the plugin's Config only to fail
    `New()` with a pointer to `engineKeyFile` (mapstructure ignores unknown keys, so dropping it would silently send
    no key); `openwaf status` warns when it sees the option or the key itself in `/api/rawdata` or
    `/api/http/middlewares`.
  - **`engineKeyFile` only on `@file` middlewares**: Traefik passes the provider-qualified name to `New()`; a
    middleware from Docker labels could otherwise set `wafUrl` to its own server and `engineKeyFile` to the known
    path and receive the key. Residual: a container joining Traefik's network with the engine's name as an alias.
  - **Rotation**: `openwaf key --rotate` applies rules accepting new + previous digest (wait for the reload), writes
    the rotation state (`state/engine-key-rotation.json`, digest + time, never the key), then renames the new key
    file into place; the first apply after `OPENWAF_KEY_ROTATION_GRACE` (default 300 s, min 10) leaves the previous
    digest out and removes the state only once the engine loaded those rules (`openwaf serve` checks every collect
    round). `status` (and `rules_in_sync`) uses the same digest set as the last apply, and reports a rotation in
    progress / an overdue previous key. e2e: 0 failed requests under load across a rotation.
  - **The post-apply check** (review of #22, a safety net behind the gate): after every apply the backend asks the
    engine itself - keyless must get the gate's refusal (511 + header), keyed must not - and rolls back otherwise (`apply.apply_files(verify=...)`, result `unverified`); `status`
    repeats it (cached 30 s). That covers bypasses nobody listed (DetectionOnly, hand-edited files, a wrong digest).
    The check is not predictable (random host under `.invalid`, random path, random `X-Real-Ip`, plus real site
    hosts) and bounded to 15 s; an unreachable engine is `unknown`, not "not enforced". The lint still refuses what
    it can see, without a second parser to keep in step with Apache: continuation lines are refused (Apache joins
    them without a space - round 2 of the review split an id that way), so each checked line is a loaded line;
    arguments are split like `ap_getword_conf`; every id and range of every id argument and of `ctl:ruleRemove*ById`
    is checked; `status` must be 3 plain digits (ModSecurity reads leading digits); by-tag / by-msg selectors must be
    literal text (Python's `re` and PCRE disagree on e.g. `[[:alpha:]]`) and are substring-matched against the
    generated tags / msgs (`generator.custom_rule_conflicts`). Verified in the engine: the auth rules (no tag, no msg) survive `SecRuleRemoveByMsg "."`
    / `ByTag "."`; `ctl:ruleRemoveById` / `ctl:ruleEngine=Off` in later rules cannot undo a phase-1 deny that already
    ran; OpenWAF's monitor mode (threshold) and site `off` (rules after the refusal) keep the refusal.
  - **One key** for authentication and per-app settings. The CLI never prints it (nobody needs it: the plugin
    reads the file); `openwaf labels key` stays as an alias of `openwaf key`.
- **One inspection per chain.** The inspecting instance marks the request in the request context (one plain string
  key; not a header, so a client cannot forge it and the app never sees it); later instances pass it on.
  `settingsOnly` instances put their settings in the context for the next inspecting instance. Traefik *prepends*
  entrypoint middlewares to every router, so with OpenWAF on the entrypoint an app's own instance always comes
  second: it is skipped and logs once that its settings were not applied (one engine call, never two). We considered
  letting the entrypoint instance learn about a later instance and defer to it: that fails open whenever one
  instance serves several chains (Traefik's multi-layer routing shares a parent router's middlewares between child
  routers), so it was rejected. Apps behind an entrypoint middleware are tuned in `openwaf.yml`; `openwaf sites`
  shows the ignored label settings. Follow-up (not built): the backend could generate per-host rules from the label
  settings it reads from the Traefik API, which would make labels work behind an entrypoint middleware too.
- **`failOpen` / `skipStaticFiles` from a settings instance** are decided in the plugin, so engine rules cannot
  lock them directly: the engine announces `X-OpenWAF-Labels-Relax: 1` (env `OPENWAF_LABELS_RELAX`, set by the first
  generated rule, turned into a response header by `engine/waf-vhosts.conf`) when `labels` allows relaxing; the
  plugin honours them only after it saw that answer (default: not honoured). An inspecting instance's own options
  are its own configuration and always apply.
- **Yaegi.** Traefik's interpreter panicked on valid Go the native tests accepted (a comma-ok type assertion on a
  context value below an interpreted `context.WithValue`, a tuple assignment with an untyped `nil`, `url.Values`
  between calls). `tools/yaegi-check` runs the plugin in the Yaegi version Traefik ships (CI and `make test`).
- **Rate limits** (ported from OpenWAF aaPanel; same ids 4104xxx): per IP (`REMOTE_ADDR` after `mod_remoteip`),
  fixed window, block only while over the limit, optional penalty ban, one log event per episode (repeats `nolog`
  + `ctl:auditEngine=Off`; `count` rules have no repeat rule at all, so attacks in the same request are still
  audit-logged). One variable per rule and IP, keyed by a hash of the rule name (stable across edits of other rules):
  the counter, created (relative +0) with the window as its expiry, counting up to limit + 1; the first request
  that finds it over the limit is answered and logged and sets it to a sentinel, 1100000 (above every limit; a `penalty` moves
  its expiry to `penalty` s from then - the ban); requests that find the sentinel are repeats, and with a `penalty`
  each one sets the expiry to `penalty` s from then again (sliding ban). "Over", not "exactly limit + 1":
  ModSecurity merges parallel increments, so the counter can skip values. **What ModSecurity 2 merges:** when a
  request stores a record, it adds its own change to each variable it changed (relative or absolute) and writes
  every other variable back as it loaded it; a variable it did not load is dropped. Hence: the collections are
  opened with `setrsc` / `setsid` / `setuid` (with `initcol:resource=...` ModSecurity records the originals under
  another name and merged nothing - fixed in 0.1.4); opening a collection touches every counter of its rules with
  `+0` and creates the missing ones with their expiry (a rule's window starts with the client's first request in
  any rule of the same collection), so a request always loads a counter together with its expiry and never undoes
  the others' counts; an expiry is only ever set
  (`expirevar`), never changed relatively (merged parallel changes would add up timestamps); the sentinel is
  small enough that many simultaneous first hits (each adds about the sentinel) stay below 2^31 (over 1900 at
  once; the engine runs at most 400 requests at a time). A request in
  progress across the end of a window loaded the old expiry (now or past - an expiry equal to now is already
  expired): a phase-5 rule sets every expiry already due to now + 2 s with `setvar`, a merged change: each such
  request adds 2 s to the next window, however long it ran past; these add up (ModSecurity records the original of
  a variable at a relative `setvar`, here the `+2` after `=%{TIME_EPOCH}`, and stores stored + ours - original;
  measured: 3 requests, 6 s; a request held 8.5 s past its window's end, 2 s). Only an
  expiry already due: a margin
  ("due within 1 s") would move the end of every window forward for a client that sends steadily, so its counter
  would never reset. Left: a request whose phase 5 runs just before its window ends and whose record is stored just
  after writes the old expiry back (a race of microseconds) (`= now` alone is not
  stored - ModSecurity drops a variable whose own expiry has passed; `expirevar` would write the old value back;
  `+ window` would let parallel requests add up windows). Not covered: a request in progress when a ban starts writes back
  the old expiry (the ban of a silent client ends at the window end; a separate ban variable would be dropped the
  same way - hence the sliding ban). Checked at the
  engine by `tests/e2e/rate_engine.py`. `Retry-After` = the counter's expiry minus now (`%{<collection>.__expire_<key>}` - `%{TIME_EPOCH}`). Verified in
  the e2e engine: ModSecurity 2 keeps all variables of one collection key in one SDBM record of ~1 KB and silently
  does not store a larger one ("collection_store: Failed to write to DBM file") - with the old three variables per
  rule, 8 rules on one path already stopped counting. 13 counters fit (IPv6 key, 7-digit values; re-measured for
  0.1.4 with every counter at its ban value and a one-day expiry: 13 fit, 14 do not; 12 with 8- to 10-digit values,
  which merged sentinels can reach - the same for `default_RESOURCE`, `default_SESSION`, `default_USER`), so the rules are
  spread over three collections that can be keyed by the client IP (`resource`, `session` via `setsid`, `user` via
  `setuid`), at most 10 rules each (disabled ones count), at most 30 rules. The 2-3 spare places hold the counters
  of rules removed recently; the backend remembers removed rules for 2 h (`ratestate`, longer than a window or a
  ban lives) and the generated rules delete their counters and `__expire_` variables when a client's collection is
  opened (deleting the counter alone leaves its expiry variable in the record). A collection is opened only when one of its rules
  applies (custom rules must not initialise these collections). A rule's collection (`collection`) is assigned to
  the least-full collection when the rule is created and kept from then on (also by
  `--replace`), so any names fit and enabling a rule never fails. Neither the position (removing a rule moved others
  to another collection, resetting their counters and lifting bans) nor a hash of the name (names falling into a
  full collection were refused, the real cap was ~20) worked (reviews of #13 and #15; e2e: a ban survives removing
  four rules before it, also from a hand-edited config). CLI / MCP / REST changes save it in `openwaf.yml`; a rule
  without one in the file (written by hand) gets the collection it had in the last apply - the `keys` of
  `rate-removed.json`, (collection, key) of every rule applied - else the least-full one (`config.parse`,
  `stored_collections`; every Service load uses it, so status, previews and apply agree). No apply path writes
  `openwaf.yml` (#19: it dropped the file's comments). A lost state file reassigns such rules by file order once. `ip` is left
  to the CRS: with its default collections or a DoS plugin, CRS 901320 opens `ip` too, and when OpenWAF's
  before-file had opened it first, the CRS's initcol would be ignored and its variables would land in OpenWAF's
  record. Custom collection names (`initcol:foo=...`) are
  created but cannot be read back in ModSecurity 2 (tested). Counters live in the image's `SecDataDir`
  (`/tmp/modsecurity/data`, writable by `httpd`; no mount needed) and start from zero when the engine restarts; there
  is no "reset counters" command (the backend cannot reach the engine's data dir; restart the engine). `penalty` is
  capped at 3600 s: ModSecurity drops a per-IP record `SecCollectionTimeout` (3600 s) after its last write, and a
  banned IP causes no writes. Requests the plugin skips (`skipStaticFiles`) are never counted.
  `Retry-After` comes from `setenv:OPENWAF_RETRY` + `Header always set` in `engine/waf-vhosts.conf`; the
  plugin passes it on. The plugin inspects once per chain, so a request is counted once.
- **Request body limits** (owner decisions: inspect fully up to the limit, fail closed; per site and per path;
  monitor mode only logs; a site `off` is not checked). Verified on the pinned engine (spike, then the e2e section
  `70-body-limits.sh`):
  - **One owner for the ceilings.** `SecRequestBodyNoFilesLimit` / `SecArgumentsLimit` in `openwaf-config.conf`
    (included after the image's `modsecurity.conf`, same server context) override the image's env values; the
    generator sets them to the highest configured limit, never below 128 KiB / 1000, capped at 1 MiB / 5000 by
    validation. Nothing raised = the 0.1.0 values exactly. `ctl:requestBodyNoFilesLimit` / `ctl:argumentsLimit` do
    not exist in 2.9.17 (`ctl:requestBodyLimit` does, but counts files and answers with the native 413), so per-site
    limits are rules below the ceilings. `SecRuleRemoveById 200007` there too: it hard-codes `&ARGS @ge
    ${MODSEC_ARGUMENTS_LIMIT}`.
  - **The engine decides what is multipart.** `REQBODY_PROCESSOR` is set in phase 1 (ModSecurity for form /
    multipart, the image's 200000/200001/200006 for XML / JSON, case-insensitive, with parameters). Non-file size =
    `Content-Length` (exact in phase 1 for every body through the plugin, which sends one), minus
    `FILES_COMBINED_SIZE` when the processor is `MULTIPART` (phase 2; over-counts the framing, ~150 B per part).
    `REQUEST_BODY_LENGTH` is not used (before 2.9.17 it stopped at the in-memory limit), `ARGS_COMBINED_SIZE`
    neither. A type the engine does not parse (`multipart/related`, none, unknown) counts whole.
  - **Rules** (ids 4109xxx): phase 1 global -> site -> path limits into `tx.openwaf_body_limit` /
    `tx.openwaf_args_limit`; `Transfer-Encoding` -> 400; `Content-Length` over the limit and not multipart -> 413
    (early, before the body is read). Phase 2 in `openwaf-before.conf` (after the image's 200002, before every CRS
    rule): size over the limit -> 413, `&ARGS` over the limit -> 400 (query + body; `SecArgumentsLimit` counts both
    too), no `Content-Length` with a body -> 400. Each check has a monitor twin that logs "would be blocked"; the
    measured value is the last chain link, so `MATCHED_VAR` in `logdata` is the value.
  - **Above the ceilings** the engine answers itself before phase 2 (also with `ctl:ruleEngine=DetectionOnly`):
    413, or REQBODY_ERROR -> 200002 (400, "SecArgumentsLimit exceeded"); the collector categorises both (no rule
    message / a summary id). Monitor mode: phase-1 `ctl:requestBodyAccess=Off` when `Content-Length` is over the
    ceiling and the body is not multipart (logged "Not fully inspected"; query and headers are still inspected), and
    `ctl:ruleRemoveById=200002` (its errors logged). Multipart is still read in monitor mode: skipping every upload
    over 128 KiB would leave ordinary uploads uninspected; a multipart body whose non-file part exceeds the ceiling
    therefore still gets the native 413 in monitor mode (documented).
  - **Path scoping.** Path limits live under a site, so every path rule is chained on the Host (a wildcard site's
    also on "not a separately configured exact host"). A raise matches strictly: the decoded, normalised
    `REQUEST_FILENAME` (case-sensitive, prefix at a segment boundary, regex anchored at both ends) AND a raw target
    without `%`, `\`, `;`, `//`, dot segments - checked on `REQUEST_URI_RAW` (the gate proxies with `nocanon`) and by
    the gate on the request line it received: `X-OpenWAF-Raw-Path: unclean`, then `clean` when `%{THE_REQUEST}` does
    not match the same regex (verified: `ProxyPass /` matches `//big` like `/big` and forwards `/big`;
    `MergeSlashes Off` does not change that). A verdict word, not the line itself: the first version passed the
    line on, and the CRS rules that inspect request headers then matched the request line's attack twice (e2e
    section 30 caught it). The inner rule needs `clean`, so a missing header raises nothing. A lowering matches loosely (case-folded, normalised, no raw check). Raises are emitted before
    lowerings, so a lowering wins.
  - **Not done here:** per-upload-path "pass uninspected" (later PR), app presets, the UI.
- **Update notice** (`updatecheck.py`): in `openwaf serve`, at most one request a day (plus up to 1 h jitter; the
  first 5-60 min after the start; a restart keeps the rhythm) to `api.github.com/repos/zeeemughal/openwaf-traefik/
  releases/latest` - verified TLS, one 10 s deadline for the whole request - DNS, connect, TLS, headers and body (the request runs in a
  worker the caller stops waiting for at the deadline; 10 s per network operation inside it) -, no redirects, answer
  capped at 64 KB, generic User-Agent, no ETag / If-None-Match (nothing server-chosen is sent back). The schedule
  runs on the monotonic clock; a `checked_at` in the future counts as now, damaged state values as never checked;
  status never fails because of this state. Only a strict `vX.Y.Z` tag is kept (state `data/state/update-check.json`);
  "newer" is decided when the status is read; the link is built from the version. 403 / 429 / offline = "could
  not check". `update_check: false` (or an invalid openwaf.yml: "skipped") = no request; the setting is read again
  every 10 minutes then. Never installs anything.
- **Automatic list updates**: in `openwaf serve`, every `OPENWAF_LISTS_UPDATE_INTERVAL` s (default 24 h) plus a random
  `OPENWAF_LISTS_UPDATE_JITTER` (default 1 h; the first round on a new install within 5 minutes; after a restart
  the rhythm continues from the last round). Only the lists the config uses; a failed list keeps its data; an
  unchanged download is not "updated", so no re-apply. State in `state/lists-auto.json` (`openwaf status`).
- **Plugin catalog repo** (`github.com/zeeemughal/traefik-openwaf`): `tools/sync-plugin-repo.sh` builds its tree from
  `plugin/` (module path and package renamed, README / LICENSE / CI / Go version kept from the catalog). The CI job
  `plugin-catalog` builds it from a public clone and fails on a broken tree (gofmt, vet, tests, old names left);
  differences to the published repo are reported as a warning, not a failure - every plugin change here is ahead of
  the catalog until a maintainer copies it over (the workflow token cannot push to another repo).
- **Backend image**: `.github/workflows/backend-image.yml` builds `backend/Dockerfile` for linux/amd64 + arm64 on
  pull requests in a job with a read-only token (no push), and a separate tag-only job pushes
  `ghcr.io/zeeemughal/openwaf-backend` on `v*` tags with `GITHUB_TOKEN` (`packages: write` only there, so a pull
  request's Dockerfile steps never run next to a write token). Every action in every workflow is pinned by commit SHA
  and no job persists the checkout token.

## Web UI decisions
- **Separate optional container** (`ui/`, compose profile `ui`); the backend image stays UI-less. Svelte 5 +
  TypeScript + Vite, ECharts (tree-shaken, loaded on demand) for the chart; no router or component library. Few
  dependencies, exact versions + lock file, `npm ci` without install scripts (`ui/.npmrc`); dependabot (npm, docker).
- **Same origin**: nginx (`nginx/nginx-unprivileged`, pinned by digest) serves the built files and proxies `/api/`
  (URI passed unchanged, the socket connected per request so the UI starts without the backend, 180 s read timeout
  for list updates). The backend API needs no CORS and no published port. It listens on a Unix socket in a volume
  only the UI container shares (`OPENWAF_LISTEN_SOCKET`), so no container on any network can connect or pose as the
  backend - not by name either, which matters once the UI is on the Traefik network (`docker-compose.ui-public.yml`;
  the UI e2e runs decoys named like the backend there).
- **Login = the API token** (no user database), kept in `sessionStorage` only, sent as a bearer token; 401 signs out.
- **Preview before every change**: REST changes take `?dry_run=true` (`Service(dry_run=True)`): mutate, validate,
  generate and lint, return the `openwaf.yml` diff - nothing saved, applied, audited or collected, without waiting
  for the apply lock. `POST /api/apply?dry_run=true` lists the rule files that would change. **The commit is bound to
  the preview** (review of #11): the preview returns `config_hash` (SHA-256 of `openwaf.yml` as read), the UI sends
  it back as `?expect=`, and the change is refused with 409 (`stale_preview: true`) when `openwaf.yml` changed in between (checked under the
  lock) - so "remove exclusion #0" can never remove a different exclusion than the one shown. Unknown query
  parameters are refused on every route (400, `api.StrictQueryRoute`; a test walks `app.routes`): a misspelt
  `?dryrun=true` never makes the real change. The engine's `httpd -t` only runs on the real change, so the UI also
  shows a rejected apply and its rollback. Destructive or relaxing changes have an in-page confirm (no `alert()` /
  `confirm()`, banned by the linter together with `{@html}` / `innerHTML`).
- **Strict headers on every answer** (shared include, `always`): CSP `default-src 'self'` without `unsafe-inline`
  (Svelte compiles CSS to a file; ECharts draws on a canvas with rich-text tooltips, so no HTML is built from data),
  `frame-ancestors 'none'` + `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP,
  `Cache-Control: no-store` on `/api/`. Trusted Types are not enforced: Svelte 5 builds templates with `innerHTML`
  from compiled (not user) strings.
- **Statistics**: `GET /api/stats?hours=N` (time buckets per label, top rules / IPs / countries / sites /
  categories). Only events are stored, so "allowed" means "not recorded" - the chart shows blocked, monitored,
  counted and logged events, never a count of clean requests.
- **Tests**: vitest + Testing Library (API client, session, router, change dialog, pages, an XSS test rendering
  `<script>` / `<img onerror>` payloads from every log field); Playwright (chromium) against Traefik + plugin +
  engine + backend + the hardened UI container (`tests/e2e/ui-test.sh`), failing on any CSP violation or page error.
  Screenshots in `docs/img/ui/` come from a mocked API with documentation addresses.

## Quality bar
Small commits, tests with every feature (pytest with coverage >= 85%, Go tests with -race, the e2e suite), CI green
(ruff, mypy, shellcheck, gofmt), no secrets, nothing server-specific in the repo, documentation addresses only.
Generated ModSecurity syntax is checked by the linter and by `httpd -t` in the e2e suite. Data sources are
credited ([Credits](../credits.md), [NOTICE](https://github.com/zeeemughal/openwaf-traefik/blob/main/NOTICE)). See [CONTRIBUTING.md](https://github.com/zeeemughal/openwaf-traefik/blob/main/CONTRIBUTING.md).
