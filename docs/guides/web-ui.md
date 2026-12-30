# Web UI

An optional web UI: what the WAF stopped, logs with an explanation of every event, one-click exclusions for false
positives, sites, IP lists, rate limits, custom rules, settings and the audit trail.

It is a **separate container** (`openwaf-ui`, compose profile `ui`). The backend's REST API stays off unless you
enable it, and nothing changes for installs without the UI.

![Overview](../img/ui/overview.png)

## Enable it

Run this in `deploy/` (next to `docker-compose.yml`), with the backend already running:

```sh
# 1. an API token (at least 16 characters), readable by the backend only
openssl rand -hex 32 | sudo tee data/backend/api-token >/dev/null
sudo chown 999:999 data/backend/api-token && sudo chmod 600 data/backend/api-token

# 2. turn the REST API on (a Unix socket only the UI container can reach)
sudo tee -a .env >/dev/null <<'EOF'
OPENWAF_API=on
OPENWAF_API_TOKEN_FILE=/data/api-token
EOF

# 3. start backend + UI (pulls ghcr.io/zeeemughal/openwaf-ui:0.1.8)
docker compose --profile backend --profile ui up -d

# 4. check: the API answers 401 without the token (the page itself, /, is the sign-in form and answers 200)
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8090/api/status    # 401
```

On a laptop with Docker Desktop, run step 1 without `sudo` and skip the `chown` (`chmod 600` is enough: the backend
can still read the file).

To build the UI from this checkout instead: `docker compose -f docker-compose.yml -f docker-compose.build.yml
--profile backend --profile ui up -d --build`. An AI assistant can use the same tunnel:
[MCP over HTTP](mcp.md#over-http-through-the-web-ui-tunnel).

The UI listens on `127.0.0.1:8090` on the server only. From your computer, open an SSH tunnel and browse to
`http://localhost:8090`:

```sh
ssh -N -L 8090:127.0.0.1:8090 user@your-server
```

Sign in with the token (`sudo cat data/backend/api-token`). `OPENWAF_UI_PORT` in `.env` changes the port.
`/mcp` on the UI answers `502` unless MCP over HTTP is on ([MCP guide](mcp.md#over-http-through-the-web-ui-tunnel)) -
expected.

**Rotate the token:** write a new one to `data/backend/api-token` and run `docker compose restart openwaf-backend`.
Open sessions get a 401 and return to the sign-in form. With the dashboard on a domain, also run
`docker exec openwaf-backend openwaf apply` (the WAF recognises the dashboard's requests by the token).

## Pages

| Page | What it shows / does |
|---|---|
| Overview | Global mode, engine reload status, rules in sync, collector, list updates, warnings; events over time (blocked / monitored / counted / logged); top rules, client IPs, countries, sites, attack categories, attacks by network (Tor / VPN / datacenter); **Test protection** (the canary). |
| Sites | Configured sites (mode, paranoia, threshold, aliases): set / remove. Hosts discovered from Traefik, one row per host: whether every router of the host is inspected (a warning names hosts with routers that are not), the effective mode (`mixed` when routers differ), the per-app label settings; the routers on demand (entrypoints, middlewares, inspected by, mode, label settings applied or ignored with the reason). Routers without a fixed host (HostRegexp, path-only, catch-all, a negation such as `!Host(a)`; an uninspected one is named in the warning) and TCP routers (never inspected). A router whose OpenWAF middleware comes through a `chain` middleware counts as inspected. The OpenWAF middlewares in Traefik with their own options (`failOpen`, `errorStatus`, ...). |
| Logs + Explain | Filter by site, IP, label, rule, category (the attack type), network (Tor / VPN / datacenter), time. An event's category is the attack when there was one; network, country and IP list rules it also hit are shown as tags. Explain an event: the request, the rules that matched, the raw request, and the suggested exclusion with **Add exclusion…**. Explain an IP: its lists and recent events, block / allow it. |
| IP lists | Global allow and block lists (IPs and CIDRs). |
| Exclusions | List, add, remove. |
| Countries & networks | Country and Tor / VPN / datacenter settings (read-only for now), the state of every list, **Update lists now** / force download; **Accept new list…** for an update the safety check held (it marks a held list that monitor mode uses). |
| Custom rules | Edit your ModSecurity rules. |
| Rate limits | List, add, edit (replace), remove; the login and API presets. |
| Settings | Global mode, the per-app label policy (allowed, stricter only, rules apps may exclude), validate / test / apply, **Updates** (the last check, **Check now**, and the upgrade command when a newer release exists), check a YAML file, the effective configuration. |
| Audit log | Every change from every interface (CLI, MCP, REST API, this UI) with arguments and result. |

<div class="grid" markdown>

![Sites](../img/ui/sites.png)

![Logs](../img/ui/logs.png)

![Explain an event](../img/ui/explain.png)

![Exclusions](../img/ui/exclusions.png)

![IP lists](../img/ui/ip-lists.png)

![Countries and networks](../img/ui/countries.png)

![Rate limits](../img/ui/rate-limits.png)

![Custom rules](../img/ui/custom-rules.png)

![Settings](../img/ui/settings.png)

![Audit log](../img/ui/audit.png)

![Change preview](../img/ui/change-preview.png)

![Sign in](../img/ui/login.png)

</div>

Not in the UI yet: editing countries / anonymous networks, access rules and the URL allowlist (edit `openwaf.yml`
and apply it in **Settings**), and rotating the engine key (`openwaf key --rotate` on the CLI).

## Every change is previewed

Before anything is saved, the UI asks the backend for a dry run: the change is validated, the rules are generated
and checked, and you see the `openwaf.yml` diff. Only after you confirm is the change saved and applied - exactly the
previewed change. If `openwaf.yml` changed in the meantime (another tab, the CLI, MCP), the backend refuses it (409)
and the dialog offers to preview again.

The engine still checks the new rules (`httpd -t`) on the real change. If it rejects them, the backend restores the
previous rules and `openwaf.yml`, and the UI shows the engine's message. Removals and relaxing changes (allow-list
an IP, monitor mode, labels that may relax protection) have a red confirm button.

## How the UI reaches the backend

The backend's REST API (and MCP over HTTP) listen on **Unix sockets** in a small in-memory volume
(`openwaf-sockets`, mounted at `/run/openwaf`) that only the backend and the UI container mount. There is no network
between them and no port: nothing on the Traefik network can connect to the API, and no container there can pose as
the backend - not even one named `openwaf-backend` or `openwaf-api` (Docker's DNS would hand such a name to the UI
if the UI looked the backend up by name; it does not).

## Publish the dashboard on a domain

Prefer the SSH tunnel. **Never publish the UI port on a public address.** To use the dashboard on a domain like any
Dokploy app, add `docker-compose.ui-public.yml`: the UI joins the Traefik network with Traefik labels - HTTPS with
your certificate resolver, HSTS, a redirect from HTTP, and an optional client IP allowlist. The backend is on the
Traefik network too (it reads Traefik's API and checks the engine), but its API has no TCP listener there: only the
socket.

```sh
# in deploy/: the domain's DNS record points to this server
sudo tee -a .env >/dev/null <<'EOF'
OPENWAF_UI_DOMAIN=waf.example.com
OPENWAF_UI_ALLOW_IPS=203.0.113.7,198.51.100.0/24
COMPOSE_FILE=docker-compose.yml:docker-compose.ui-public.yml
EOF
docker compose --profile backend --profile ui up -d
docker exec openwaf-backend openwaf apply          # the rules for the dashboard's own API requests (below)
```

`COMPOSE_FILE` in `.env` makes every later `docker compose` command in `deploy/` use both files (add
`:docker-compose.build.yml` or `:docker-compose.mcp.yml` the same way). Without `OPENWAF_UI_DOMAIN` the file refuses
to start; without the file nothing changes for the tunnel setup.

| `.env` | Default | Meaning |
|---|---|---|
| `OPENWAF_UI_DOMAIN` | - (required) | The dashboard's domain. |
| `OPENWAF_UI_ALLOW_IPS` | every address | Only these clients (comma-separated addresses / CIDRs; Traefik `ipAllowList`). **Set it.** Behind a CDN or another proxy Traefik sees the proxy's address: list those, or leave it empty and use a login (below). |
| `OPENWAF_UI_CERTRESOLVER` | `letsencrypt` | Traefik's certificate resolver (Dokploy's is `letsencrypt`). |
| `OPENWAF_UI_ENTRYPOINT` / `OPENWAF_UI_HTTP_ENTRYPOINT` | `websecure` / `web` | Traefik's HTTPS and HTTP entrypoints (Dokploy's names). HTTP only redirects to HTTPS. |
| `OPENWAF_UI_MIDDLEWARES` | - | More Traefik middlewares on the HTTPS router, e.g. a cookie-based login: `authelia@docker`. |

**What you give up - read this before you publish it:**

- **On the Traefik network, the token is the only gate.** Every app container on that network (on Dokploy: every
  app) can send requests straight to `openwaf-ui:8080/api/` - past Traefik, the WAF and the IP allowlist. Without
  the API token they get `401` and nothing else, but the token is then all that protects the API. Use a long random
  token (the `openssl rand -hex 32` above; with `OPENWAF_UI_DOMAIN` the backend refuses a token shorter than 32
  characters) and rotate it if in doubt. There is no network-level fix: Traefik and the
  apps share that network, and Traefik's address on it is not fixed.
- **From the internet, the IP allowlist and HTTPS** come first. With an empty `OPENWAF_UI_ALLOW_IPS` anyone can reach
  the sign-in page and try tokens; add a login (`OPENWAF_UI_MIDDLEWARES`) if you cannot list your addresses. Use a
  **cookie-based** login (forward auth, e.g. Authelia, oauth2-proxy): HTTP basic auth does not work in front of the
  UI - the UI sends its own `Authorization: Bearer` header to `/api/`, which replaces the browser's basic
  credentials. Set `OPENWAF_API_ACTOR_HEADER=Remote-User` (the header your login proxy sets) so the audit trail
  records the user.
- **The dashboard sits behind OpenWAF.** Its requests carry ModSecurity rules, exclusions and attack-looking samples,
  and use `PUT` / `DELETE`. With `OPENWAF_UI_DOMAIN` set, the generated rules (`openwaf apply`) let exactly the
  dashboard's signed-in API requests through: on that host, for `/api/...` with `Authorization: Bearer <the API
  token>` - the real token, compared by its SHA-1 digest (the token itself is never written into a rule; the digest
  is in the rule files, so it is only safe for a long random token) - the
  request body is not inspected (only the backend reads it), `PUT` / `DELETE` are allowed and the body limit is the
  UI's own 1 MiB. The request line, query string and headers of those requests, the static app, and every request
  without the real token are inspected like any site's - in block mode too. `openwaf status` shows "rules NOT in
  sync" until you apply after changing the domain **or rotating the token**.
- **MCP stays on the SSH tunnel.** `/mcp` through the domain answers `421` when MCP over HTTP is on (the MCP Host
  check accepts only the tunnel's `127.0.0.1:8090`), and `502` when it is off (nothing to pass it on to).
- **Credentials stay out of the logs.** The engine masks `Authorization` (and `Proxy-Authorization`) in the request
  headers of its audit log for every site, and the backend never stores those headers. A rule that matches inside the
  header value would still quote the matched part in its message (a random hex token matches no CRS rule). Traefik's
  access log records no request headers by default - keep it that way.

How the UI is secured (token handling, headers, container hardening): [Security model](../architecture/security-model.md#web-ui).
For developers: [Development](../architecture/development.md#web-ui).
