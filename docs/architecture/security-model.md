# Security model

OpenWAF for Traefik is in early development and **not ready for production** yet. Security reports are very welcome.

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
**Security → Advisories → Report a vulnerability** on the repository
([direct link](https://github.com/zeeemughal/openwaf-traefik/security/advisories/new)).

Please do not open a public issue or pull request for a vulnerability. Include what is affected (plugin, engine
configuration, backend, UI), the version or commit, how to reproduce it and the impact you see. You will get an
answer as soon as possible. Fixes are released with an advisory that credits you, unless you prefer otherwise.

**In scope:**

- WAF bypasses: requests that reach the application without inspection, per-site rules that do not apply.
- Anything in the backend that could change the engine's configuration beyond plain ModSecurity rules (custom-rule
  validation), authentication of the REST API / MCP over HTTP, the audit trail.
- The plugin's handling of requests (body limits, hop-by-hop headers, fail-open behaviour).
- The web UI (token handling, rendering of attacker-controlled log data).

False positives / negatives of the OWASP Core Rule Set itself belong to the
[CRS project](https://github.com/coreruleset/coreruleset).

## Trust boundaries

```mermaid
flowchart LR
    C([Client - untrusted]) --> T[Traefik]
    T --> P[Plugin]
    P -- "request copy + engine key" --> E[Engine]
    B[Backend] -- "rule files" --> E
    U[Web UI] -- "token, UI network only" --> B
    A([Admin]) -- "docker exec / SSH tunnel" --> B
    A --> U
```

| Boundary | Protection |
|---|---|
| Client → plugin | Every request is inspected, WebSocket handshakes too; no header skips inspection. WebSocket messages after the upgrade (`101`) are not inspected. `X-OpenWAF-*` headers from clients are removed. Hop-by-hop headers are not forwarded. Bodies over `maxBodyBytes` get 413. |
| Plugin → engine | Engine unreachable: `502` by default (`failOpen: false`). Per-app settings that relax protection apply only with the **engine key** (`X-OpenWAF-Key`, checked as a SHA-1 in the rules; masked in the audit log). |
| Backend → engine | Shared files only, no Docker socket. Rules are tested with `httpd -t` before a graceful reload; an invalid set is rolled back. Custom rules are an allowlist of plain directives (no `exec:`, no file operators, no OpenWAF / CRS id ranges). |
| Admin → backend | CLI through `docker exec` (no port). REST API and MCP over HTTP are **off** unless enabled, need a bearer token (compared in constant time), and listen on `127.0.0.1` unless configured. |
| UI → backend | The API listens only on the UI network (`OPENWAF_LISTEN_HOST=openwaf-api`); containers on the Traefik network cannot connect. |

## Design choices

- **Fail closed by default.** If the engine is down, sites answer `502`. `failOpen: true` is your choice.
- **Missing list data is an error.** A country or network rule without its list is refused, never skipped.
- **Default mode `block`.** Installing the backend never silently weakens protection.
- **Monitor mode** relaxes only the OWASP rules; your IP lists, access rules, country and network blocks and rate
  limits still enforce.
- **Per-app labels may only tighten protection** by default (`stricter_only: true`); relaxing ones need the engine key.
- **Official images, pinned by digest.** The engine is the unchanged `owasp/modsecurity-crs` image; OpenWAF adds only
  environment variables and mounted files.
- **Audit trail** of every change from every interface (CLI, MCP, REST, UI), including failed changes and rollbacks.
- **Downloaded lists are checked** (no private ranges, no huge prefixes, no sudden large changes) before use.

## Why a new plugin

The plugin was written after finding that the existing ModSecurity forwarder plugins skip inspection for any request
with an `Upgrade: websocket` header (reported:
[madebymode#25](https://github.com/madebymode/traefik-modsecurity-plugin/issues/25),
[acouvreur#30](https://github.com/acouvreur/traefik-modsecurity-plugin/issues/30)). The end-to-end tests include
this case. Details: [R&D notes](../rd-notes/research-step1-2.md).

## Engine key

The engine must not take per-app settings (`X-OpenWAF-Mode: off`, ...) from whoever reaches it - an older plugin
(the catalog v0.1.0 does not strip these headers) or another proxy could forward a client's own header. So:

- The backend creates a random 256-bit key (`openwaf labels key`, file `$OPENWAF_DATA/engine-key`, mode 0600).
- The inspecting middleware sends it (`engineKey` → `X-OpenWAF-Key`).
- Every label rule that relaxes protection is chained on the key's SHA-1. The rule files never contain the key itself.
- Without the right key, relaxing settings (`mode: monitor|off`, exclusions, a lower paranoia level, `failOpen` /
  `skipStaticFiles` from settings instances) are ignored (fail safe). Tightening ones (`mode: block`, a higher
  paranoia level) apply without a key: whoever sends them only tightens their own request.
- `openwaf labels key --new` stores the new key only after the rules with it were applied.
- The engine masks the header in its audit log; the collector never stores it; no REST / MCP answer or audit entry
  contains it. Only `openwaf labels key` on the CLI prints it.
- **Not covered:** whoever can read Traefik's dynamic configuration or API can read the key, and gets exactly what
  the `labels:` policy allows an app.

## Web UI

- **Separate container, same origin.** `openwaf-ui` is nginx (official `nginxinc/nginx-unprivileged` image, pinned by
  digest) serving the built app and proxying `/api/` to the backend. The browser only talks to the UI's origin: the
  backend needs no CORS and no published port.
- **The API is reachable by the UI only.** The UI is the only other container on the `openwaf-ui` network, and
  `OPENWAF_LISTEN_HOST=openwaf-api` makes the API listen on that network's address only - containers on the Traefik
  network cannot connect (the UI e2e test checks this). With `0.0.0.0` the API would also listen on the Traefik
  network, still behind the token.
- **Token login, no accounts.** The token is the backend's `OPENWAF_API_TOKEN`; whoever has it has full control of
  the WAF. The UI keeps it in `sessionStorage` (this tab only, gone when the tab closes; never `localStorage` or a
  cookie), sends it as a bearer token, never logs it. A 401 signs out.
- **Headers** on every answer (also `/api/`, errors and nginx's own early errors such as 400 / 414):
  `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; ... frame-ancestors 'none'` (no
  inline scripts or styles; the charts draw on a canvas), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` / `-Resource-Policy: same-origin`,
  `Permissions-Policy`; `/api/` answers are `Cache-Control: no-store`.
- **Log data is attacker-controlled** (URIs, user agents, hosts, rule messages). It is only ever rendered as text
  (`{@html}` and `innerHTML` are banned by the linter; a unit test and the browser test render `<script>` /
  `<img onerror>` payloads and check they stay text). Chart tooltips render on the canvas, not as HTML.
- **Links and confirmations:** every link is built with `href()` (always `#/...`; the linter rejects any other
  `href={...}`), and attacker-controlled text in a confirmation (a path or host from the logs) shows bidi and
  invisible characters as `\u{...}`.
- **Every change is previewed and bound to its preview** (`?expect=<config_hash>`, 409 if `openwaf.yml` changed).
- **Dialogs** are native modal `<dialog>`s: the page behind is inert (Tab stays in the dialog), Escape closes them.
- **Hardened container:** read-only file system (tmpfs `/tmp`), uid 101, all capabilities dropped,
  `no-new-privileges`, 128 MB memory and 256 processes at most, published on `127.0.0.1` only. Its network is
  project-scoped (`<project>_openwaf-ui`), so two stacks on one host never share it. It cannot be `internal` (Docker
  publishes no ports from internal networks), so the UI container has outbound network access - it needs none.
- **Audit trail:** changes from the UI are recorded with interface `api`; the actor is the UI container's address
  (the backend does not trust forwarded headers). Behind a forward-auth login, `OPENWAF_API_ACTOR_HEADER=Remote-User`
  records `user@address` instead.

More design decisions: [Architecture](design.md).
