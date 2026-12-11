# OpenWAF for Traefik

**Status: early development – not ready for production yet.**

A free, open-source web application firewall for [Traefik](https://traefik.io) v3 – plain Docker / Compose,
Docker Swarm, Dokploy and other Traefik-based platforms. It runs the **official OWASP ModSecurity Core Rule Set
image** unchanged and protects every site on a Traefik entrypoint with one middleware.

Sister project: [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) (same engine and rules).

## How it works

```
Internet -> Traefik --(OpenWAF plugin on the entrypoint)--> OpenWAF engine (official owasp/modsecurity-crs image)
              |                                                  answers "allowed" or blocks (403)
              +--> your app (only if allowed)
```

- **Plugin** (`plugin/`, Go, standard library only): sends each request – method, URL, headers, body – to the
  engine and passes it on only if the engine allows it. Every request is inspected; WebSocket handshakes too (no
  header can skip inspection). Hop-by-hop headers are not forwarded, request bodies have a size limit, and you choose
  what happens if the engine is unreachable (`failOpen`). Every engine request carries the **engine key**, read
  from a file (`engineKeyFile`), so the engine takes requests only from the plugin. Optional: skip plain static files
  (`skipStaticFiles`, off by default). **Per-app settings** next to your routing labels (mode, paranoia, rule exclusions), within the
  limits the admin sets in `openwaf.yml` - see below.
- **Engine** (`engine/`): configuration for the official `owasp/modsecurity-crs:apache` image (ModSecurity 2.9 +
  OWASP CRS 4), pinned to tested versions. OpenWAF rules are loaded as a CRS plugin; a small watcher tests and
  reloads the configuration gracefully when rules change, and keeps the old rules if the new ones are invalid.
- **Backend** (`backend/`, optional): one core with a CLI, a config file (`openwaf.yml`), an **MCP server for AI
  assistants** and a REST API – per-site modes by host, IP / country / Tor / VPN / datacenter lists (updated daily),
  access rules, **rate limits**, exclusions, custom rules, logs in SQLite.
- **Web UI** (`ui/`, optional): a separate container for the backend's REST API – status and charts, logs with
  explanations and one-click (previewed) exclusions, sites, IP lists, rate limits, settings, audit log.

### Layers – run only what you need
1. **Plugin + engine** work on their own. Rule files in the engine's CRS plugin directory (`openwaf-config.conf`,
   `openwaf-before.conf`, `openwaf-after.conf`) can be written by hand; the watcher tests and reloads them.
2. **Backend container** (no web UI): generates those files from `openwaf.yml`, collects logs, CLI. The REST API and
   the network MCP server are **off unless enabled** – a CLI-only install opens no ports.
3. **Web UI** (optional, compose profile `ui`): a separate container that serves the UI and talks to the REST API
   on an internal network – see [Web UI](#web-ui).

## Measured (local prototype, see docs/research-step1-2.md)
- Plugin + extra hop: ~0 ms. ModSecurity/CRS work: ~1.6 ms per request.
- Blocks SQLi / XSS / path traversal in URLs, form bodies and JSON; real client IP via `X-Real-Ip`.

## Try it (development)
Requirements: Docker with Compose, curl, jq; Python 3.12 for the backend tests; Node.js (`ui/.nvmrc`) for the UI.
```
make setup && make test    # backend + plugin unit tests
tests/e2e/test.sh          # starts Traefik + plugin + engine + backend + test app, runs all checks, stops it
KEEP=1 tests/e2e/test.sh   # keep it running: http://app.localhost:8000/
SECTIONS="10 30" tests/e2e/test.sh   # only some sections (10 plugin, 20 reload, 30 backend, 40 labels + rate limits,
                                     # 50 engine authentication)
```
Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) · security reports: [SECURITY.md](SECURITY.md) ·
changes: [CHANGELOG.md](CHANGELOG.md) · design: [docs/DESIGN.md](docs/DESIGN.md).

`deploy/` contains an early example of running the engine next to an existing Traefik
(`deploy/detect-network.sh` finds Traefik's network range for the real client IP). **Dokploy:** step-by-step guide in
[docs/dokploy.md](docs/dokploy.md). The e2e compose file (`tests/e2e/docker-compose.yml`) shows the backend next to
the engine.

## Backend
The backend container shares three things with the engine – and needs nothing else (no docker.sock):

| Backend path | Engine path | |
|---|---|---|
| `/rules` | `/etc/modsecurity.d/owasp-crs/plugins` | generated rules + `openwaf-lists/` (read-write) |
| `/status` | `/var/openwaf/status` | `reload.json` from the watcher (read-only) |
| `/var/log/modsec` | `/var/log/modsec` | ModSecurity JSON audit log |
| `/data` | – | `openwaf.yml`, `events.db`, downloaded lists, `audit-trail.jsonl` |
| `/engine-key` | – | the engine key file; on the host a subdirectory of Traefik's dynamic configuration directory (`OPENWAF_KEY_DIR`), which Traefik reads (`engineKeyFile`) |

It runs as uid/gid 999 (the engine's Apache user). `openwaf serve` (the default command) collects logs and updates the
lists the config uses once a day (`OPENWAF_LISTS_UPDATE_INTERVAL`). Optional:

| Env | Effect |
|---|---|
| `OPENWAF_API=on` | REST API on `OPENWAF_LISTEN_HOST:OPENWAF_LISTEN_PORT` (default `127.0.0.1:8080`) |
| `OPENWAF_MCP_HTTP=on` | MCP over streamable HTTP at `/mcp` on port `OPENWAF_MCP_PORT` (default 8081) |
| `OPENWAF_API_TOKEN` / `OPENWAF_API_TOKEN_FILE` | bearer token, required for both |
| `OPENWAF_TRAEFIK_API` | e.g. `http://traefik:8080` – read-only site discovery from `/api/http/routers` |
| `OPENWAF_TEST_URL`, `OPENWAF_TEST_HOST` | target for the canary `openwaf test` (default: Traefik's host from `OPENWAF_TRAEFIK_API` on port 80, and a discovered or configured site) |
| `OPENWAF_REMOTEIP_INT_PROXY` | the engine's `REMOTEIP_INT_PROXY`: `openwaf status` warns if the logs show the proxy instead of the visitors |

### Config (`/data/openwaf.yml`)
```yaml
mode: block                 # block | monitor (log only); OpenWAF's own rules (IP lists etc.) always enforce
paranoia: 1
inbound_threshold: 5
sites:                      # keyed by host (the Host header)
  shop.example.com: {mode: block, paranoia: 2, aliases: [www.shop.example.com]}
  new.example.com:  {mode: monitor}
  legacy.example.com: {mode: "off"}
ip_block: [203.0.113.0/24]
ip_allow: [198.51.100.7]
access_rules:
  - {name: Admin from office, site: shop.example.com, path: /admin/, action: only, ips: [192.0.2.0/24]}
url_allow: [{path: /healthz, match: exact}]
exclusions:
  - {rules: [942100], site: shop.example.com, path: /search, target: "ARGS:q"}
countries: {mode: block, list: [XX], database: user}          # needs `openwaf lists update`
anon: {tor: block, vpn: monitor, datacenter: "off", allow_crawlers: true, allow_relay: true}
rate_limits:                # per client IP; 429 + Retry-After while over the limit
  - {name: Login brute force, path: /login, methods: [POST], limit: 20, window: 300, penalty: 900}
labels: {allowed: true, stricter_only: true, exclude_rules: []}   # what per-app label settings may do
```
`openwaf validate` checks it (strict, with clear errors); `openwaf config` prints it with all defaults.
Every option and environment variable: [docs/configuration.md](docs/configuration.md); a commented example:
[deploy/openwaf.example.yml](deploy/openwaf.example.yml).

### CLI
Run inside the backend container, e.g. `docker exec openwaf-backend openwaf status`. `--json` gives
machine-readable output; every change is applied at once (`--no-apply` only saves `openwaf.yml`).
```
openwaf status                       # engine reload status, config summary, rules in sync, log counts
openwaf validate [FILE|-]            # check openwaf.yml (or another file) and the generated rules
openwaf apply                        # generate the rules and load them into the engine
openwaf config                       # the effective config with all defaults
openwaf sites                        # configured sites + hosts discovered from Traefik and their mode
openwaf key [--rotate]               # the engine key file Traefik reads (engineKeyFile); never printed
openwaf site set <host> [--mode monitor|block|off|inherit] [--paranoia 0-4] [--threshold N]
openwaf site remove <host>           # the host follows the global settings again
openwaf mode set monitor|block       # global mode
openwaf ip allow|block add|del <ip/cidr>
openwaf exclusion list
openwaf exclusion add --rule 942100[,...] [--site H] [--path P] [--match prefix|exact|regex] [--target ARGS:x] [--comment C]
openwaf exclusion del <n>
openwaf custom-rules show
openwaf custom-rules set FILE|-
openwaf rate list                    # rate limits per client IP
openwaf rate add --name N --limit L [--window 10|30|60|120|300|600] [--site H] [--path P] [--match M]
                 [--methods POST,...] [--count-static] [--action block|count] [--penalty S] [--status 429] [--replace]
openwaf rate preset login|api [--site H] # login brute force (with a ban) / API budget
openwaf rate del <name|n>
openwaf labels show                  # what per-app settings from Traefik / Docker labels may do
openwaf labels key [--new]           # the same as `openwaf key [--rotate]` (old name)
openwaf labels set [--allowed on|off] [--stricter-only on|off] [--exclude-rules 942100,tag:attack-sqli]
openwaf logs [--tail] [--site H] [--ip IP] [--rule ID] [--action attacks|blocked|monitored|counted|logged|all] [--hours N] [--limit N]
openwaf explain <unique-id|event number|ip>   # for a blocked request: the narrowest exclusion, ready to run
openwaf lists update [geo tor vpn datacenter crawlers relay] [--force] [--accept-large-change]
openwaf lists status                 # state, sources and credits of the downloaded lists
openwaf test [--url http://traefik --host shop.example.com]    # canary: a fake attack must be blocked
                                     # (defaults: settings, else Traefik's host + a discovered/configured site)
openwaf audit [-n N]                 # who changed what, when (CLI, MCP, REST API)
openwaf collect                      # read new audit log entries into the database now
openwaf mcp [--transport stdio|http] # MCP server (stdio by default)
openwaf mcp-check                    # start the MCP server over stdio, check tools + annotations, call status/sites
openwaf serve [--api] [--mcp-http]   # the container's process: log collector, daily list updates
                                     # (+ optional REST API / MCP over HTTP)
```
`logs --action attacks` (the default) shows blocked, monitored and counted (rate limits in `count` mode) requests. `exclusion add --target` takes the variable
exactly as ModSecurity names it - `explain` prints it; a JSON body field is `ARGS:<key>`, not `ARGS:json.<key>` - and
warns (without failing) when that target never matched in the last 7 days of events for the site / path. If the engine rejects new rules
(`httpd -t`), the previous rules **and** `openwaf.yml` are restored and the Apache message is shown (exit code 1).

### Per-app settings (Traefik / Docker labels)
Put WAF settings next to your routing labels. A settings-only instance in front of an inspecting one gives one engine
call with the app's settings:
```
traefik.http.middlewares.waf-myapp.plugin.openwaf.settingsOnly=true
traefik.http.middlewares.waf-myapp.plugin.openwaf.mode=monitor
traefik.http.middlewares.waf-myapp.plugin.openwaf.paranoia=2
traefik.http.middlewares.waf-myapp.plugin.openwaf.excludeRules=942100,tag:attack-sqli
traefik.http.routers.myapp.middlewares=waf-myapp,openwaf@file
```
The inspecting middleware (`openwaf@file`) sends the engine key with every request (see
[Engine key](#engine-key)), so the engine never takes `X-OpenWAF-*` headers from anybody else. The engine rules decide what an app may change (`labels:` in `openwaf.yml`; by default only stricter:
`mode=block`, a higher paranoia level). Headers like `X-OpenWAF-Mode` sent by clients are removed. A request is inspected once:
with the OpenWAF middleware **on the entrypoint**, Traefik runs it before the router's middlewares, so an app's own
instance is skipped (logged; `openwaf sites` shows it) - tune those apps in `openwaf.yml` (`sites:`). Details:
[docs/configuration.md](docs/configuration.md#plugin-options-traefik-middleware).

### Engine key
Every container on Traefik's network can reach the engine, and the engine trusts the visitor address in `X-Real-Ip`
(rate limits, bans, IP lists, logs) and the per-app settings in `X-OpenWAF-*` headers. So the plugin sends a secret
**engine key** with every engine request, and the engine's **key gate refuses every request without it** (status
511) - an Apache layer in front of ModSecurity, so a request without the key never reaches any rule: nothing is
counted, banned or logged, and no rule (not even a custom one) can switch the check off. Another app on the network
cannot ban your visitors or forge log entries.

- The backend creates the key on the first `openwaf apply` (or `openwaf key`) in `/engine-key/engine-key`: mount a
  **subdirectory of Traefik's dynamic configuration directory** there (`OPENWAF_KEY_DIR` in `deploy/.env`, e.g.
  `/etc/dokploy/traefik/dynamic/openwaf` on Dokploy) - only that subdirectory, never the whole directory, and as a
  directory (a single-file bind mount goes stale when the key is replaced). The gate (`openwaf-gate.conf`) holds only
  the key's SHA-1.
- The middleware reads it: `engineKeyFile: <the same file, as Traefik sees it>`. The key is never in Traefik's
  configuration, so Traefik's API (`/api/rawdata`, `/api/http/middlewares`, the dashboard) never shows it. The
  inline option `engineKey` was removed (the plugin refuses it); `openwaf status` warns if the key shows up in the API.
  `engineKeyFile` is accepted only on file-provider middlewares (`@file`): an app's Docker labels could otherwise send
  the key to a server of their own.
- A missing or wrong key is "engine unavailable": `errorStatus` (or the request passes uninspected with `failOpen`),
  logged by the plugin as an authentication failure - never a 403 for every visitor.
- `openwaf key --rotate`: the engine accepts the new and the previous key, the new file replaces the old one (the
  plugin re-reads it within seconds), the previous key is dropped after `OPENWAF_KEY_ROTATION_GRACE` (300 s) - no
  request fails.
- Engine without the backend: `deploy/engine-key.sh <key dir> <rules dir>` creates the key and writes
  `openwaf-gate.conf`. Until then the engine refuses every request.

Needs this repository's plugin (or the catalog plugin v0.2.0): older plugins send no key, so every request is refused.
Details and the limits of this protection: [docs/configuration.md](docs/configuration.md#engine-key).

### Rate limits
AWS WAF style, per client IP and rule, fixed window: over the limit the IP gets 429 with `Retry-After` until the
window ends (or a `penalty` ban), one log event per episode, `count` mode to try a rule. Presets for login pages and
APIs: `openwaf rate preset login --site shop.example.com`.

### MCP server (AI assistants)
Tools mirror the CLI. Read-only tools are marked `readOnlyHint`; changing tools are marked `destructiveHint`, so clients
ask before calling them (on the wire; the Python SDK 2.x spells them `read_only_hint` / `destructive_hint`). Every change is written to the audit trail. Over stdio (no port), e.g. Claude Desktop /
Claude Code / Cursor (`mcpServers` in `claude_desktop_config.json`, `.mcp.json` or `.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "openwaf": {
      "command": "docker",
      "args": ["exec", "-i", "openwaf-backend", "openwaf", "mcp"]
    }
  }
}
```
Check it on any install with `docker exec openwaf-backend openwaf mcp-check` (starts `openwaf mcp` over stdio, lists
the tools, verifies the annotations, calls `status` and `sites`; changes nothing). Your own client with the official
Python SDK (`mcp` 2.x, snake_case attributes):
```python
import anyio
from mcp import Client, StdioServerParameters

async def main():
    server = StdioServerParameters(command="docker", args=["exec", "-i", "openwaf-backend", "openwaf", "mcp"])
    async with Client(server) as client:
        tools = (await client.list_tools()).tools
        print({t.name: t.annotations.read_only_hint for t in tools})
        result = await client.call_tool("status", {})
        print("error" if result.is_error else result.structured_content["engine"])

anyio.run(main)
```
Over the network (only if enabled with `OPENWAF_MCP_HTTP=on`; keep it on an internal network or behind TLS):
```json
{
  "mcpServers": {
    "openwaf": {
      "type": "http",
      "url": "http://openwaf-backend:8081/mcp",
      "headers": { "Authorization": "Bearer <OPENWAF_API_TOKEN>" }
    }
  }
}
```

### REST API
Only with `OPENWAF_API=on`. `Authorization: Bearer <token>` on every call except `GET /healthz`:
`GET /api/status|config|sites|logs|audit|explain/{key}|stats`, `POST /api/validate|apply|test|lists/update`,
`PUT|DELETE /api/sites/{host}`, `PUT /api/mode`, `POST /api/ip/{allow|block}`, `DELETE /api/ip/{allow|block}/{ip}`,
`POST /api/exclusions`, `DELETE /api/exclusions/{n}`, `PUT /api/custom-rules`, `GET|POST /api/rate-limits`,
`POST /api/rate-limits/presets/{login|api}`, `DELETE /api/rate-limits/{name}`, `PUT /api/labels`.
Every change of `openwaf.yml` (and `POST /api/apply`) takes `?dry_run=true`: validated and generated, nothing saved,
applied or audited (`POST /api/lists/update?dry_run=true` is refused with 400) - the answer has the `diff` of `openwaf.yml` (apply: the rule files that would change) and its `config_hash`; send that back as `?expect=<config_hash>` with the real change and it is refused with 409 (`stale_preview: true`) if `openwaf.yml` changed since the preview. Query parameters a route does not know are refused with 400. `GET /api/stats?hours=24`
returns event counts over time per label and the top rules, IPs, countries, sites and categories of the attacks.

### Development
```
make setup && make lint && make test       # or: cd backend && pip install -e '.[dev]' && pytest
```

## Web UI
An optional container (`openwaf-ui`, compose profile `ui`): sign in with the API token, see what the WAF stopped,
explain an event and add the suggested exclusion, manage sites, IP lists, exclusions, rate limits, custom rules and
settings. Every change is previewed (validated, `openwaf.yml` diff) before you confirm it. The REST API listens only
on the network between the UI and the backend; the UI is published on `127.0.0.1` (use an SSH tunnel, or Traefik
with an IP allowlist and a login). Setup, security model and remote access: **[docs/ui.md](docs/ui.md)**.

![Overview](docs/img/ui/overview.png)

```
docker compose --profile backend --profile ui up -d    # in deploy/, after the steps in docs/ui.md (released images)
# from this source tree instead: docker compose -f docker-compose.yml -f docker-compose.build.yml ... up -d --build
make test-ui && make e2e-ui                                    # vitest; Playwright against the real stack
```

## Security
Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

The plugin was written after finding that the existing ModSecurity forwarder plugins skip inspection for any request
with an `Upgrade: websocket` header (reported:
[madebymode#25](https://github.com/madebymode/traefik-modsecurity-plugin/issues/25),
[acouvreur#30](https://github.com/acouvreur/traefik-modsecurity-plugin/issues/30)). The e2e tests include this case.

## Data sources & credits
Lists are downloaded by each installation (`openwaf lists update`), never bundled:
- Country database (default): [ip-location-db](https://github.com/sapics/ip-location-db) `user-country`, public domain (PDDL).
- Country database (optional): [IP Geolocation by DB-IP](https://db-ip.com), IP to Country Lite, CC BY 4.0.
- Tor exit nodes: [Tor Project](https://check.torproject.org/torbulkexitlist).
- VPN and datacenter ranges: [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) (MIT).
- Crawler allowances: Google and Bing published crawler IP ranges; Apple iCloud Private Relay egress ranges.
- Rules: [OWASP Core Rule Set](https://coreruleset.org) in the official `owasp/modsecurity-crs` image.

## License
Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Not affiliated with Traefik Labs or OWASP.
