# Ports, networks and files

What `deploy/docker-compose.yml` starts. **Nothing is published on a public address.**

## Containers and ports

| Container | Image | Listens on | Published on the host |
|---|---|---|---|
| `openwaf-engine` | `owasp/modsecurity-crs:apache` (official, pinned by digest) | `8080` (the plugin calls `http://openwaf-engine:8080`) - the key gate; the rules run behind it on `127.0.0.1:8081` inside the container ([Engine key](../guides/engine-key.md#how-it-works-in-plain-words)) | no |
| `openwaf-allow` | `nginx:alpine` (official, pinned) | `80` - answers `200` to every request the engine allows | no |
| `openwaf-backend` (profile `backend`) | `ghcr.io/zeeemughal/openwaf-backend:0.1.0` (or built from `backend/` with `docker-compose.build.yml`) | nothing by default; REST API `8080` with `OPENWAF_API=on`; MCP over HTTP `8081` with `OPENWAF_MCP_HTTP=on` | no |
| `openwaf-ui` (profile `ui`) | `ghcr.io/zeeemughal/openwaf-ui:0.1.0` (nginx, unprivileged; or built from `ui/`) | `8080`; passes `/api/` and `/mcp` on to the backend | `127.0.0.1:8090` (`OPENWAF_UI_PORT`) |

The REST API and MCP over HTTP listen on `127.0.0.1` inside the container unless `OPENWAF_LISTEN_HOST` /
`OPENWAF_MCP_HOST` says otherwise.

## Networks

| Network | Who is on it | Why |
|---|---|---|
| Traefik's network (`TRAEFIK_NETWORK`, e.g. `traefik` or `dokploy-network`; external) | Traefik, engine, allow, backend | Traefik reaches the engine; the backend reads the Traefik API and sends the canary. |
| `<project>_openwaf-ui` (created by compose) | backend (alias `openwaf-api`), UI | The UI reaches the REST API (and MCP over HTTP). With `OPENWAF_LISTEN_HOST=openwaf-api` (and `OPENWAF_MCP_HOST=openwaf-api`) they listen only here. |

`REMOTEIP_INT_PROXY` must contain the subnet of Traefik's network: the engine takes the visitor's address from
`X-Real-Ip` only for requests from these addresses. `deploy/detect-network.sh` writes it to `deploy/.env`.

## Files and volumes

All under `deploy/data/`. The engine and the backend run as uid/gid **999** (the engine's Apache user), so the
directories must belong to 999.

| Host path | Backend path | Engine path | Content |
|---|---|---|---|
| `data/rules` | `/rules` | `/etc/modsecurity.d/owasp-crs/plugins` | Generated rules (`openwaf-config.conf`, `openwaf-before.conf`, `openwaf-after.conf`), the key gate's `openwaf-gate.conf` and `openwaf-lists/` (read-write for the backend). Whoever can write here can change the engine's configuration. |
| `$OPENWAF_KEY_DIR` (a subdirectory of Traefik's dynamic directory) | `/engine-key` | - | `engine-key` (0600, owner 999); Traefik reads it (`engineKeyFile`) |
| `data/status` | `/status` (read-only) | `/var/openwaf/status` | `reload.json` from the engine's watcher |
| `data/logs` | `/var/log/modsec` | `/var/log/modsec` | ModSecurity JSON audit log |
| `data/backend` | `/data` | - | `openwaf.yml`, `events.db`, downloaded lists, `state/`, `audit-trail.jsonl`, `api-token` |

The engine also mounts `engine/waf-vhosts.conf` and `engine/watcher.sh` from the repository (read-only). The backend
needs no Docker socket.

## Traefik

| What | Where |
|---|---|
| Plugin (catalog, default on Dokploy) | `experimental.plugins.openwaf` with `moduleName: github.com/zeeemughal/traefik-openwaf`, `version: v0.2.0` - Traefik downloads it at start |
| Plugin (local, fallback) | `experimental.localPlugins.openwaf` with `moduleName: github.com/zeeemughal/openwaf-traefik/plugin`; the folder `/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin` in the Traefik container |
| Static configuration | one of the two plugin blocks and `entryPoints.<name>.http.middlewares: [openwaf@file]` - see [`deploy/traefik-static.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.0/deploy/traefik-static.yml) |
| Dynamic configuration | the middleware `openwaf` - see [Plugin options](plugin-options.md) |
| Traefik API (optional) | `http://<traefik>:8080` inside the network, for `OPENWAF_TRAEFIK_API`. With `api.insecure` it has no login: every container on that network can read Traefik's whole configuration (never the engine key: it is in a file). Never publish it. |
