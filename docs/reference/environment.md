# Environment variables

## Set backend variables

`deploy/docker-compose.yml` passes only a few variables from `deploy/.env` to the backend today:
`OPENWAF_TRAEFIK_API`, `REMOTEIP_INT_PROXY` (as `OPENWAF_REMOTEIP_INT_PROXY`), `OPENWAF_API`, `OPENWAF_LISTEN_HOST`
and `OPENWAF_API_TOKEN_FILE`. **Any other variable in `.env` is ignored.** Set the others in a
`docker-compose.override.yml` next to `deploy/docker-compose.yml` (compose reads it automatically):

```yaml title="deploy/docker-compose.override.yml"
services:
  openwaf-backend:
    environment:
      - OPENWAF_TEST_URL=http://traefik
      - OPENWAF_TEST_HOST=shop.example.com
      - OPENWAF_LISTS_UPDATE_INTERVAL=43200
```

Then re-create the backend: `docker compose --profile backend up -d` (add `--profile ui` if you use the web UI).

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
| `OPENWAF_LISTS_UPDATE_INTERVAL` | `86400` | `openwaf serve` updates the lists the config uses (countries, Tor, VPN, datacenter, crawlers, relay) every this many seconds; `0` = off; values below `3600` are raised to `3600`. A failed download keeps the list in use, and so does an update that changes a list too much (more than half of its entries added or removed, more than half of its addresses removed, more than a /8 (IPv4) or a /32 (IPv6) of addresses added, or ranges that merge wider than /8 / /16): `openwaf status` and the UI show the refusal; after checking it, `openwaf lists update --accept-large-change NAME` (or **Accept new list…** in the UI) applies it (`--force` only downloads again); the rules are re-applied only when a list changed. `openwaf status` shows the last round and its error. |
| `OPENWAF_LISTS_UPDATE_JITTER` | `3600` | Random extra seconds added to each interval (spreads the downloads; the first round on a new install comes within 5 minutes). |
| `OPENWAF_TRAEFIK_API` | – | Traefik API for site discovery, e.g. `http://traefik:8080` (optional, read-only). |
| `OPENWAF_TRAEFIK_API_AUTH` | – | `Authorization` header value for the Traefik API (e.g. `Basic ...`). |
| `OPENWAF_TEST_URL` | `http://<host of OPENWAF_TRAEFIK_API>` | Where the canary (`openwaf test`) sends its fake attack: Traefik's entrypoint. Without it (and without `OPENWAF_TRAEFIK_API`), `--url` is required. |
| `OPENWAF_TEST_HOST` | a discovered / configured site | Host header of the canary. Default: the first site discovered from Traefik (sites in `block` mode and on the `web` entrypoint first), else the first configured site. |
| `OPENWAF_REMOTEIP_INT_PROXY` | – | The engine's `REMOTEIP_INT_PROXY` (space or comma separated), only for `openwaf status`: it warns when all recent events come from inside this range or from one internal address - the engine then logs Traefik instead of the visitors. `deploy/docker-compose.yml` passes the same value to both. |
| `OPENWAF_API` | off | `on` enables the REST API. |
| `OPENWAF_MCP_HTTP` | off | `on` enables the MCP server over streamable HTTP (`/mcp`). |
| `OPENWAF_API_TOKEN` / `OPENWAF_API_TOKEN_FILE` | – | Bearer token (or a file containing it) for the REST API and MCP over HTTP; required for both (REST: at least 16 characters). |
| `OPENWAF_LISTEN_HOST` | `127.0.0.1` | Listen address of the REST API (and default for MCP over HTTP): an IP address or a host name. For the web UI: `openwaf-api`, the backend's name on the UI network only ([Web UI](../guides/web-ui.md)). |
| `OPENWAF_LISTEN_PORT` | `8080` | REST API port. |
| `OPENWAF_API_ACTOR_HEADER` | – | Request header with the user name a forward-auth proxy in front of the web UI sets (e.g. `Remote-User`): the audit trail records `user@address` instead of the UI container's address. Only a label, not authentication - set it only when that proxy always sets (overwrites) the header. |
| `OPENWAF_MCP_HOST` | `$OPENWAF_LISTEN_HOST` | Listen address of MCP over HTTP. |
| `OPENWAF_MCP_PORT` | `8081` | MCP over HTTP port. |
| `OPENWAF_MCP_ALLOWED_HOSTS` | – | Comma-separated `Host` values accepted by MCP over HTTP (DNS-rebinding protection when not on localhost). |
| `OPENWAF_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `OPENWAF_ENGINE_KEY_FILE` | `$OPENWAF_DATA/engine-key` | The engine key for per-app settings (created by `openwaf labels key`; see [`labels`](configuration.md#labels-per-app-settings-from-traefik-docker-labels)). |

## Engine (`openwaf-engine` container)

The engine is the official image, configured with its own variables (see `deploy/docker-compose.yml`). One of them
must match your setup:

| Variable | Default in `deploy/docker-compose.yml` | Meaning |
|---|---|---|
| `REMOTEIP_INT_PROXY` | `172.16.0.0/12` | Network range(s) of Traefik, space separated. The engine takes the visitor's address from `X-Real-Ip` only for requests from these addresses. `deploy/detect-network.sh` writes the right value to `deploy/.env` (e.g. `10.0.1.0/24` on Dokploy). |

