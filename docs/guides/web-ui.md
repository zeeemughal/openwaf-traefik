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

# 2. turn the REST API on - listening on the UI network only
sudo tee -a .env >/dev/null <<'EOF'
OPENWAF_API=on
OPENWAF_LISTEN_HOST=openwaf-api
OPENWAF_API_TOKEN_FILE=/data/api-token
EOF

# 3. start backend + UI (pulls ghcr.io/zeeemughal/openwaf-ui:0.1.2)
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
Open sessions get a 401 and return to the sign-in form.

## Pages

| Page | What it shows / does |
|---|---|
| Overview | Global mode, engine reload status, rules in sync, collector, list updates, warnings; events over time (blocked / monitored / counted / logged); top rules, client IPs, countries, sites, categories; **Test protection** (the canary). |
| Sites | Configured sites (mode, paranoia, threshold, aliases): set / remove. Hosts discovered from Traefik, one row per host: whether every router of the host is inspected (a warning names hosts with routers that are not), the effective mode (`mixed` when routers differ), the per-app label settings; the routers on demand (entrypoints, middlewares, inspected by, mode, label settings applied or ignored with the reason). Routers without a fixed host (HostRegexp, path-only, catch-all; an uninspected one is named in the warning) and TCP routers (never inspected). The OpenWAF middlewares in Traefik with their own options (`failOpen`, `errorStatus`, ...). |
| Logs + Explain | Filter by site, IP, label, rule, time. Explain an event: the request, the rules that matched, the raw request, and the suggested exclusion with **Add exclusion…**. Explain an IP: its lists and recent events, block / allow it. |
| IP lists | Global allow and block lists (IPs and CIDRs). |
| Exclusions | List, add, remove. |
| Countries & networks | Country and Tor / VPN / datacenter settings (read-only for now), the state of every list, **Update lists now** / force download; **Accept new list…** for an update the safety check refused. |
| Custom rules | Edit your ModSecurity rules. |
| Rate limits | List, add, edit (replace), remove; the login and API presets. |
| Settings | Global mode, the per-app label policy (allowed, stricter only, rules apps may exclude), validate / test / apply, check a YAML file, the effective configuration. |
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

## Remote access

Prefer the SSH tunnel. **Do not publish the UI port on a public address.** If you need it on a domain, put it behind
Traefik with HTTPS, an IP allowlist **and** a login, e.g. labels on `openwaf-ui` in a `docker-compose.override.yml`:

```yaml
services:
  openwaf-ui:
    networks: [openwaf-ui, traefik]
    labels:
      - traefik.enable=true
      - traefik.docker.network=${TRAEFIK_NETWORK:-traefik}
      - traefik.http.routers.openwaf-ui.rule=Host(`waf.example.com`)
      - traefik.http.routers.openwaf-ui.entrypoints=websecure
      - traefik.http.routers.openwaf-ui.tls=true
      - traefik.http.routers.openwaf-ui.middlewares=openwaf-ui-ips,openwaf-ui-sso,openwaf-ui-hsts
      - traefik.http.middlewares.openwaf-ui-ips.ipallowlist.sourcerange=192.0.2.0/24,198.51.100.7
      # a cookie-based login in front (Authelia, oauth2-proxy, ...); see their docs for the address
      - traefik.http.middlewares.openwaf-ui-sso.forwardauth.address=http://authelia:9091/api/authz/forward-auth
      # HSTS belongs here, where the UI is served over HTTPS (nginx in the container only speaks HTTP)
      - traefik.http.middlewares.openwaf-ui-hsts.headers.stsSeconds=31536000
      - traefik.http.services.openwaf-ui.loadbalancer.server.port=8080
```

- Use a **cookie-based** login (forward auth). HTTP basic auth (`basicauth`) does not work in front of the UI: the UI
  sends its own `Authorization: Bearer` header to `/api/`, which replaces the browser's basic credentials, so Traefik
  would answer every API call with 401.
- Set `OPENWAF_API_ACTOR_HEADER=Remote-User` (the header your login proxy sets; in
  [`.env`](../reference/environment.md#set-backend-variables)) so the audit trail records
  `user@address` instead of the UI container's address.
- Once the UI joins the Traefik network, its `/api/` proxy can be reached by every container on that network. Then
  only the API token protects it (as it would with `OPENWAF_LISTEN_HOST=0.0.0.0`).
- The UI then sits behind OpenWAF itself: custom rules, exclusions and YAML you send look like attacks. Give the UI
  host its own settings (`openwaf site set waf.example.com --mode monitor`, or an exclusion for its `/api/` path).
  The IP allowlist and the login are what protect it.

How the UI is secured (token handling, headers, container hardening): [Security model](../architecture/security-model.md#web-ui).
For developers: [Development](../architecture/development.md#web-ui).
