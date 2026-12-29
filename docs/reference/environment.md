# Environment variables

## Set backend variables

Put them into `deploy/.env` (next to `deploy/docker-compose.yml`): the compose file passes every backend variable on
from there. A variable that is not set, or set to an empty value, means the default below.

```sh title="deploy/.env"
OPENWAF_KEY_DIR=/etc/dokploy/traefik/dynamic/openwaf
OPENWAF_TEST_URL=http://traefik
OPENWAF_TEST_HOST=shop.example.com
OPENWAF_LISTS_UPDATE_INTERVAL=43200
```

Then re-create the containers: `docker compose --profile backend up -d` (add `--profile ui` if you use the web UI).

## Compose variables (`deploy/.env`)

Used by `deploy/docker-compose.yml` itself, not by the backend:

| Variable | Default | Meaning |
|---|---|---|
| `OPENWAF_KEY_DIR` | – (**required**) | The host directory mounted into the backend at `/engine-key`: a subdirectory of Traefik's dynamic configuration directory, owned by 999, mode 755 (e.g. `/etc/dokploy/traefik/dynamic/openwaf`). `docker compose` refuses to start without it. See [Engine key](../guides/engine-key.md). |
| `TRAEFIK_NETWORK` | `traefik` | The Docker network Traefik uses; written by `detect-network.sh`. |
| `REMOTEIP_INT_PROXY` | `172.16.0.0/12` | Traefik's network range(s); written by `detect-network.sh`. Passed to the engine and, as `OPENWAF_REMOTEIP_INT_PROXY`, to the backend. |
| `OPENWAF_UI_PORT` | `8090` | Port of the web UI on `127.0.0.1` (and of MCP over HTTP through it). |
| `OPENWAF_UI_DOMAIN` | – | With `docker-compose.ui-public.yml`: the web UI's domain (required there); also passed to the backend ([Publish the dashboard on a domain](../guides/web-ui.md#publish-the-dashboard-on-a-domain)). |
| `OPENWAF_UI_ALLOW_IPS` | every address | With `docker-compose.ui-public.yml`: the clients Traefik lets through to the UI (comma-separated addresses / CIDRs). |
| `OPENWAF_UI_CERTRESOLVER` | `letsencrypt` | With `docker-compose.ui-public.yml`: Traefik's certificate resolver. |
| `OPENWAF_UI_ENTRYPOINT` / `OPENWAF_UI_HTTP_ENTRYPOINT` | `websecure` / `web` | With `docker-compose.ui-public.yml`: Traefik's HTTPS / HTTP entrypoints. |
| `OPENWAF_UI_MIDDLEWARES` | – | With `docker-compose.ui-public.yml`: more middlewares on the UI's HTTPS router (e.g. a login). |

## Backend (`openwaf-backend` container)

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
| `OPENWAF_LISTS_UPDATE_INTERVAL` | `86400` | `openwaf serve` updates the lists the config uses (countries, Tor, VPN, datacenter, crawlers, relay) every this many seconds; `0` = off; values below `3600` are raised to `3600`. A failed download keeps the list in use (so do ranges that merge wider than /8 / /16), and an update that changes a list far more than normal churn is held (more than half of its entries added or removed, more than half of its addresses removed, more new address space than half of the list's or a /8 / /23 or more, two /8s / a /22 or more within 30 days, or a /8 / /23 or more of a change held in the last 30 days): the list in use stays and the next round checks again - a normal download applies by itself; `openwaf status` and the UI show why; after checking it, `openwaf lists update NAME --accept-large-change --sha256 HEX` (or **Accept new list…** in the UI) applies exactly the held list you reviewed - nothing if a later round held a newer one ([how](../guides/countries-networks.md#a-held-update)); `--force` only downloads again; the rules are re-applied when a list changed, and when a held list that a category in monitor mode uses changes or its hold ends. `openwaf status` shows the last round and its error. |
| `OPENWAF_LISTS_UPDATE_JITTER` | `3600` | Random extra seconds added to each interval (spreads the downloads; the first round on a new install comes within 5 minutes). |
| `OPENWAF_TRAEFIK_API` | – | Traefik API for site discovery, e.g. `http://traefik:8080` (optional, read-only). |
| `OPENWAF_TRAEFIK_API_AUTH` | – | `Authorization` header value for the Traefik API (e.g. `Basic ...`). |
| `OPENWAF_TEST_URL` | `http://<host of OPENWAF_TRAEFIK_API>` | Where the canary (`openwaf test`) sends its fake attack: Traefik's entrypoint. Without it (and without `OPENWAF_TRAEFIK_API`), `--url` is required. |
| `OPENWAF_TEST_HOST` | a discovered / configured site | Host header of the canary. Default: the first site discovered from Traefik (sites in `block` mode and on the `web` entrypoint first), else the first configured site. |
| `OPENWAF_REMOTEIP_INT_PROXY` | – | The engine's `REMOTEIP_INT_PROXY` (space or comma separated), only for `openwaf status`: it warns when all recent events come from inside this range or from one internal address - the engine then logs Traefik instead of the visitors. `deploy/docker-compose.yml` passes the same value to both. |
| `OPENWAF_API` | off | `on` enables the REST API. |
| `OPENWAF_MCP_HTTP` | off | `on` enables the MCP server over streamable HTTP (`/mcp`). Use `deploy/docker-compose.mcp.yml` rather than setting it by hand: [MCP over HTTP](../guides/mcp.md#over-http-through-the-web-ui-tunnel). |
| `OPENWAF_API_TOKEN` / `OPENWAF_API_TOKEN_FILE` | – | Bearer token (or a file containing it) for the REST API and MCP over HTTP; required for both, at least 16 characters. Prefer the file (it is not in the container's environment). |
| `OPENWAF_LISTEN_SOCKET` | – (`deploy/docker-compose.yml`: `/run/openwaf/api.sock`) | The REST API on this Unix socket instead of TCP (0666; the directory decides who connects - in `deploy/` a volume shared with the web UI only). Set it empty in `.env` (`OPENWAF_LISTEN_SOCKET=`) for TCP. |
| `OPENWAF_MCP_SOCKET` | – (`docker-compose.mcp.yml`: `/run/openwaf/mcp.sock`) | MCP over HTTP on this Unix socket instead of TCP. |
| `OPENWAF_UI_DOMAIN` | – | The web UI's public domain ([Publish the dashboard on a domain](../guides/web-ui.md#publish-the-dashboard-on-a-domain); set by `docker-compose.ui-public.yml` from `.env`): the generated rules let the dashboard's signed-in API requests on it through - only with the real API token, compared by its SHA-1 digest (request body not inspected, `PUT` / `DELETE`, 1 MiB). Run `openwaf apply` after changing it or the token. |
| `OPENWAF_LISTEN_HOST` | `127.0.0.1` | Listen address of the REST API (and default for MCP over HTTP) when it listens on TCP (no `OPENWAF_LISTEN_SOCKET`): an IP address or a host name. |
| `OPENWAF_LISTEN_PORT` | `8080` | REST API port. |
| `OPENWAF_API_ACTOR_HEADER` | – | Request header with the user name a forward-auth proxy in front of the web UI sets (e.g. `Remote-User`): the audit trail records `user@address` instead of the UI container's address. Only a label, not authentication - set it only when that proxy always sets (overwrites) the header. |
| `OPENWAF_MCP_HOST` | `$OPENWAF_LISTEN_HOST` | Listen address of MCP over HTTP. |
| `OPENWAF_MCP_PORT` | `8081` | MCP over HTTP port. |
| `OPENWAF_MCP_ALLOWED_HOSTS` | – | Comma-separated `Host` values accepted by MCP over HTTP (DNS-rebinding protection when not on localhost). |
| `OPENWAF_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `OPENWAF_ENGINE_KEY_FILE` | `$OPENWAF_DATA/engine-key` (`deploy/docker-compose.yml`: `/engine-key/engine-key`) | The engine key file, created by the first `openwaf apply` / `openwaf key` (0600). Traefik reads the same file (`engineKeyFile`): it must be in a directory Traefik mounts too - see [Engine key](../guides/engine-key.md). |
| `OPENWAF_ENGINE_KEY_GID` | – (0600) | Numeric group id (1-2147483647) for the engine key file: the backend gives the file this group and mode 0640, so a Traefik running as a non-root user in that group can read it. `deploy/docker-compose.yml` adds the backend to the group. See [Traefik as a non-root user](../guides/engine-key.md#traefik-as-a-non-root-user). |
| `OPENWAF_ENGINE_URL` | `http://openwaf-engine:8080` | The engine as the backend reaches it. After every apply the backend sends a request without the engine key (it must get 511) and one with it (it must not); otherwise the apply is rolled back. `openwaf status` repeats the check (`engine auth: enforced`). |
| `OPENWAF_KEY_ROTATION_GRACE` | `300` | Seconds the previous key stays accepted after `openwaf key --rotate` (at least 10; the plugin re-reads the file every 2 s). The first apply after that drops it; `openwaf serve` applies on its own. |

## Engine (`openwaf-engine` container)

The engine is the official image, configured with its own variables (see `deploy/docker-compose.yml`). One of them
must match your setup:

| Variable | Default in `deploy/docker-compose.yml` | Meaning |
|---|---|---|
| `REMOTEIP_INT_PROXY` | `172.16.0.0/12` | Network range(s) of Traefik, space separated. The engine takes the visitor's address from `X-Real-Ip` only for requests from these addresses. `deploy/detect-network.sh` writes the right value to `deploy/.env` (e.g. `10.0.1.0/24` on Dokploy). |

Request body limits of the engine (advanced; the defaults are the image's own). Set them in `deploy/.env`, then
`docker compose --profile backend up -d` re-creates the engine. **With the backend, set the body and field limits in
`openwaf.yml` instead** ([`limits`](configuration.md#limits-request-body-limits), per site and per path): `openwaf
apply` writes the engine's ceilings into the rules (`SecRequestBodyNoFilesLimit` / `SecArgumentsLimit` in
`openwaf-config.conf`), which override `MODSEC_REQ_BODY_NOFILES_LIMIT` and `MODSEC_ARGUMENTS_LIMIT`. Those two only
apply to an engine without the backend.

| Variable | Default | Meaning |
|---|---|---|
| `MODSEC_REQ_BODY_NOFILES_LIMIT` | `131072` (128 KiB) | Engine without the backend: a body without files (JSON, form, text) larger than this gets `413` - also in monitor mode. With the backend: replaced by `limits` in `openwaf.yml`. |
| `MODSEC_REQ_BODY_LIMIT` | `13107200` (12.5 MiB) | Any larger body gets `413`. Keep it above the plugin's `maxBodyBytes` (10 MiB), which decides for uploads. |
| `MODSEC_ARGUMENTS_LIMIT` | `1000` | Engine without the backend: a request with 1000 or more fields gets `400`. With the backend: replaced by `limits` in `openwaf.yml`. |

Regex limits of the engine (advanced). The CRS rules are regular expressions (PCRE2, with JIT). A rule whose regex
needs more matching steps than the limit on one value is **skipped** for that value. OpenWAF then treats the request
as **not fully inspected**:

- in block mode it is blocked with the deny status (`403` by default), log category **Not fully inspected**
  (rule `4100005`; when the skipped rule inspects the request headers, the image's own rule `200005` blocks it
  earlier, with `403` - same category);
- in monitor mode it is only logged (rule `4100006`); OpenWAF switches the image's rule `200005` off for the
  PCRE flags (rule `4100007`).

| Variable | Default | Meaning |
|---|---|---|
| `MODSEC_PCRE_MATCH_LIMIT` | `1000000` (the image: `100000`) | Match limit per regex and value (`SecPcreMatchLimit`). At the image's `100000`, ordinary WordPress posts from about 50 KB were not fully inspected. `1000000` covers every large WordPress, Elementor, menu and WooCommerce body we measured, up to 350 KB. |
| `MODSEC_PCRE_MATCH_LIMIT_RECURSION` | `1000000` | PCRE2's depth limit (`SecPcreMatchLimitRecursion`). Only used when a regex runs without JIT. |

**If you raise the body limit** (`limits.body_bytes`, or `MODSEC_REQ_BODY_NOFILES_LIMIT` without the backend): with
the default match limit, a single text field of about 350 KB or more (a
very large post or Elementor page) can be not fully inspected and get `403` in block mode. A higher match limit lets
them through, but it is expensive. The match limit counts matching steps, not time, and on regex-heavy input the
time per request grows with it. In our tests, one 1 MiB request took more than 60 seconds of engine CPU at
`5000000`, compared to about 0.2 seconds at `1000000`. Keep the default unless you must, and raise it only as far as
your largest legitimate request needs.

The match limit counts matching steps, so it is **not a CPU or time limit**; size the engine's CPU accordingly.
