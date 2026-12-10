# Web UI (optional)

A small web UI for the backend: the protection status and what the WAF stopped, logs with an explanation of every
event (and the narrowest exclusion for a false positive), per-site settings, IP lists, exclusions, rate limits,
custom rules, country / network lists, settings and the audit trail.

It is a **separate, optional container** (`openwaf-ui`, compose profile `ui`). The backend stays UI-less and its REST
API stays off unless you enable it. Nothing changes for installs without the UI.

![Overview](img/ui/overview.png)

| Page | What it shows / does |
|---|---|
| Overview | Global mode, engine reload status, rules in sync, collector, list updates, warnings; events over time (blocked / monitored / counted / logged); top rules, client IPs, countries, sites, categories; "Test protection" (canary). |
| Sites | Configured sites (mode, paranoia, threshold, aliases): set / remove. Sites discovered from Traefik with their effective mode and the per-app label settings: applied, or ignored with the reason. |
| Logs + Explain | Filter by site, IP, label, rule, time. Explain an event: the request, the rules that matched, the raw request, and the suggested exclusion with **Add exclusion…**. Explain an IP: its lists and recent events, block / allow it. |
| IP lists | Global allow and block lists (IPs and CIDRs). |
| Exclusions | List, add, remove. |
| Countries & networks | Country and Tor / VPN / datacenter settings (read-only for now), the state of every list, **Update lists now** / force download; **Accept new list…** for an update the safety check refused. |
| Custom rules | Edit your ModSecurity rules. |
| Rate limits | List, add, edit (replace), remove; the login and API presets. |
| Settings | Global mode, the per-app label policy (allowed, stricter only, rules apps may exclude), validate / test / apply, check a YAML file, the effective configuration. |
| Audit log | Every change from every interface (CLI, MCP, REST API, this UI) with arguments and result. |

**Every change is previewed first**: the UI calls the API with `?dry_run=true` (validated, rules generated and
linted, nothing saved) and shows the `openwaf.yml` diff; only after you confirm in the page is the change saved and
applied - exactly the previewed change: if `openwaf.yml` changed in the meantime (another tab, the CLI, MCP), the
backend refuses it (409) and the dialog offers to preview again. The engine still checks the new rules (`httpd -t`) on the real change and the backend restores the previous
rules and `openwaf.yml` if it rejects them - the UI then shows the engine's message. Removals and relaxing changes
(allow-list an IP, monitor mode, labels that may relax protection) have a red confirm button.

## Enable

In `deploy/` (next to `docker-compose.yml`), with the backend already set up:

```
# 1. an API token (at least 16 characters), readable by the backend only
openssl rand -hex 32 | sudo tee data/backend/api-token >/dev/null
sudo chown 999:999 data/backend/api-token && sudo chmod 600 data/backend/api-token

# 2. turn the REST API on - listening on the UI network only
cat >> .env <<'EOF'
OPENWAF_API=on
OPENWAF_LISTEN_HOST=openwaf-api
OPENWAF_API_TOKEN_FILE=/data/api-token
EOF

# 3. start backend + UI (the released images from GHCR; to build them from this checkout instead, add
#    -f docker-compose.yml -f docker-compose.build.yml and --build)
docker compose --profile backend --profile ui up -d

# 4. from your computer: an SSH tunnel to the UI port (127.0.0.1:8090 on the server), then open http://localhost:8090
ssh -N -L 8090:127.0.0.1:8090 user@your-server
```

Sign in with the token (`sudo cat data/backend/api-token`). `OPENWAF_UI_PORT` in `.env` changes the port.

To rotate the token, write a new one to `data/backend/api-token` and restart the backend
(`docker compose restart openwaf-backend`); open UI sessions get a 401 and return to the sign-in form.

## Security model

- **Separate container, same origin.** `openwaf-ui` is nginx (official `nginxinc/nginx-unprivileged` image, pinned by
  digest) serving the built app and proxying `/api/` to the backend. The browser only talks to the UI's origin:
  the backend needs no CORS and no published port.
- **The API is reachable by the UI only.** The UI is the only other container on the `openwaf-ui` network, and
  `OPENWAF_LISTEN_HOST=openwaf-api` (the backend's name on that network) makes the API listen on that network's
  address only - containers on the Traefik network cannot connect to it (the UI e2e test checks this). Without that
  setting (e.g. `0.0.0.0`) the API would also listen on the Traefik network, still behind the token.
- **Token login, no accounts.** The token is the backend's `OPENWAF_API_TOKEN`; whoever has it has full control of
  the WAF. The UI keeps it in `sessionStorage` (this tab only, gone when the tab closes; never `localStorage` or a
  cookie), sends it as a bearer token, never logs it. A 401 signs out.
- **Headers** (every answer, also `/api/` and errors): `Content-Security-Policy: default-src 'self'; script-src 'self';
  style-src 'self'; ... frame-ancestors 'none'` (no inline scripts or styles; the charts draw on a canvas and work
  under it), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy`/`-Resource-Policy: same-origin`, `Permissions-Policy`; `/api/` answers are
  `Cache-Control: no-store`.
- **Log data is attacker-controlled** (URIs, user agents, hosts, rule messages): it is only ever rendered as text
  (`{@html}` and `innerHTML` are banned by the linter; a unit test and the browser test render `<script>` /
  `<img onerror>` payloads and check they stay text). Chart tooltips render on the canvas, not as HTML.
- **Hardened container**: read-only file system (tmpfs `/tmp`), uid 101, all capabilities dropped,
  `no-new-privileges`, 128 MB memory and 256 processes at most, published on `127.0.0.1` only. Its network is
  project-scoped (`<project>_openwaf-ui`), so two stacks on one host never share it. It cannot be `internal`
  (Docker publishes no ports from internal networks), so the UI container has outbound network access - it needs
  none.
- **Links and confirmations**: every link is built with `href()` (always `#/...`; the linter rejects any other
  `href={...}`), and attacker-controlled text in a confirmation (a path or host from the logs) shows bidi and
  invisible characters as `\u{...}`.
- **Dialogs** are native modal `<dialog>`s: the page behind is inert (Tab stays in the dialog) and Escape closes them.
- **Audit trail**: changes from the UI are recorded with interface `api`; the actor is the UI container's address
  (the backend does not trust forwarded headers). Behind a forward-auth login (Remote access below), set
  `OPENWAF_API_ACTOR_HEADER=Remote-User` (the header your proxy sets) to record `user@address` instead.

## Remote access

Prefer the SSH tunnel above. Do not publish the UI port on a public address. If you need it on a domain, put it
behind Traefik with HTTPS, an IP allowlist **and** a login in front of it, e.g. labels on `openwaf-ui` in a
`docker-compose.override.yml`:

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

Use a **cookie-based** login (forward auth). HTTP basic auth (`basicauth`) does not work in front of the UI: the UI
sends its own `Authorization: Bearer` header to `/api/`, which replaces the browser's basic credentials, so Traefik
would answer every API call with 401.

Once the UI joins the Traefik network, its `/api/` proxy can also be reached by every container on that network -
then only the API token protects it (as it would with `OPENWAF_LISTEN_HOST=0.0.0.0`).

Note that the UI then sits behind OpenWAF itself: custom rules, exclusions and YAML you send look like attacks to
the CRS. Give the UI host its own site settings (`openwaf site set waf.example.com --mode monitor`, or an exclusion
for its `/api/` path) - the IP allowlist and the login above are what protect it.

## Development

```
cd ui
npm ci                                   # exact versions from package-lock.json, no install scripts
OPENWAF_API_URL=http://127.0.0.1:8080 npm run dev    # a backend with OPENWAF_API=on; /api is proxied like in nginx
npm run lint && npm run check && npm test            # eslint + prettier, svelte-check, vitest
make e2e-ui                                          # from the repo root: Playwright against the real stack
make screenshots                                     # docs/img/ui/*.png (mocked API, made-up data)
```

Svelte 5 + TypeScript + Vite, ECharts for the chart; no router or UI library. Layout of `ui/src`:

| Path | What |
|---|---|
| `lib/api/client.ts`, `lib/api/types.ts` | The one typed API client (every endpoint, `dryRun` for changes) and the response types. |
| `lib/session.svelte.ts`, `lib/router.svelte.ts`, `lib/toast.svelte.ts` | Token, hash routes, notices. |
| `lib/resource.svelte.ts`, `lib/change.ts` | Loading data for a page; a change to preview and confirm. |
| `lib/components/` | Small shared components: `ChangeDialog` (preview -> confirm -> apply), `Modal`, `DiffView`, `EventTable`, `TimeChart`, ... |
| `pages/` | One component per page. |
| `tests/` (vitest), `e2e/` (Playwright) | Unit / component tests incl. the XSS test; the browser tests and the screenshot script. |

A new change in a page is a `PendingChange` (`preview` = the API call with `dryRun`, `commit` = the real call)
rendered by `ChangeHost`; never call a changing endpoint without the preview.

Not in the UI yet: editing countries / anonymous networks, access rules and the URL allowlist (edit `openwaf.yml`
and apply it in Settings), a published image.
