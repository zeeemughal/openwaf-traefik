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
- Engine authentication: requests that reach the engine's rate limits, bans, IP lists or logs without the engine
  key, ways to read the key (Traefik's API, logs, interfaces of the backend). Known limits are listed
  [below](#limits-of-this-protection).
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
    U[Web UI] -- "token, Unix socket (no network)" --> B
    A([Admin]) -- "docker exec / SSH tunnel" --> B
    A --> U
```

| Boundary | Protection |
|---|---|
| Client → plugin | Every request is inspected, WebSocket handshakes too; no header skips inspection. WebSocket messages after the upgrade (`101`) are not inspected. `X-OpenWAF-*` headers from clients are removed. Hop-by-hop headers are not forwarded. Bodies over `maxBodyBytes` get 413. |
| Any container → engine | Every request must carry the **engine key** (`X-OpenWAF-Key`). The engine's key gate - outside ModSecurity - refuses the rest with `511` before any rule, counter or log sees them. See [Engine key](#engine-key). |
| Plugin → engine | Engine unreachable or key refused: `502` by default (`failOpen: false`). |
| Backend → engine | Shared files only, no Docker socket. Rules are tested with `httpd -t` before a graceful reload; an invalid set is rolled back. Every apply checks that the running engine refuses requests without the key (and rolls back if not). Custom rules are an allowlist of plain directives (one per line, no `exec:`, no file operators, no OpenWAF / CRS id ranges, no `status:511`). |
| Admin → backend | CLI through `docker exec` (no port). REST API and MCP over HTTP are **off** unless enabled, need a bearer token (compared in constant time), and listen on `127.0.0.1` unless configured. |
| UI → backend | The API is a Unix socket in a volume only the backend and the UI mount: no network, no port, no name to look up - no container on the Traefik network can connect to it or pose as it. With the dashboard on a domain, app containers on the Traefik network can reach the UI container directly; the token is the gate there ([Web UI](../guides/web-ui.md#publish-the-dashboard-on-a-domain)). |

## Design choices

- **Fail closed by default.** If the engine is down, sites answer `502`. `failOpen: true` is your choice.
- **Missing list data is an error.** A country or network rule without its list is refused, never skipped.
- **Default mode `block`.** Installing the backend never silently weakens protection.
- **Monitor mode** relaxes only the OWASP rules; your IP lists, access rules, country and network blocks and rate
  limits still enforce.
- **Per-app labels may only tighten protection** by default (`stricter_only: true`).
- **No request without the engine key reaches a rule**, in every mode (monitor, a site `off`, even
  `MODSEC_RULE_ENGINE=DetectionOnly`).
- **Official images, pinned by digest.** The engine is the unchanged `owasp/modsecurity-crs` image; OpenWAF adds only
  environment variables and mounted files.
- **Audit trail** of every change from every interface (CLI, MCP, REST, UI), including failed changes and rollbacks.
- **Downloaded lists are checked** (no private ranges, no huge prefixes, no sudden large changes) before use.
- **The update notice only reads** one value from GitHub's answer: a version that must match `vX.Y.Z` exactly
  (64 KB cap, verified TLS, no redirects). The UI and CLI build the release link from it; GitHub's URLs and text
  are never shown. It never downloads or runs anything. `update_check: false` = no request.

## Why a new plugin

The plugin was written after finding that the existing ModSecurity forwarder plugins skip inspection for any request
with an `Upgrade: websocket` header (reported:
[madebymode#25](https://github.com/madebymode/traefik-modsecurity-plugin/issues/25),
[acouvreur#30](https://github.com/acouvreur/traefik-modsecurity-plugin/issues/30)). The end-to-end tests include
this case. Details: [R&D notes](../rd-notes/research-step1-2.md).

## Engine key

Every container on Traefik's network can reach the engine (on Dokploy: every app). The engine trusts the visitor
address in `X-Real-Ip` (rate limits, bans, IP lists, countries, logs) and per-app settings in `X-OpenWAF-*` headers.
Without authentication, any app could get any visitor banned (a rate limit with a penalty) or forge log entries under
any address. How to set it up: [Engine key guide](../guides/engine-key.md).

- **Two layers in the engine.** The engine's public ports (8080, and 8443 for TLS) are the **outer gate**: Apache
  with ModSecurity **off**, which compares `sha1()` of the `X-OpenWAF-Key` header with the accepted digests in
  `openwaf-gate.conf` and proxies only authenticated requests to the **inner listener** on `127.0.0.1:8081`. The inner
  listener holds every ModSecurity rule and trusts `X-Real-Ip` only from `127.0.0.1`. A request without a valid key
  gets `511` with `X-OpenWAF-Engine-Auth: refused` and never reaches ModSecurity: no rate counter, ban, list or log
  rule sees it, no audit log entry is written, and **no ModSecurity directive - not even a custom rule - can remove,
  change or imitate the check**.
- **The key lives in a file**, never in Traefik's configuration (which Traefik's API shows to whoever reaches it).
  The backend writes it (256 bits, random, mode 0600, owner 999) into a subdirectory of Traefik's dynamic
  configuration directory; the plugin reads it (`engineKeyFile`), checks it for changes every 2 s and keeps the last
  valid key if the file breaks. The gate file holds only SHA-1 digests; the inner rules mask the header in the audit
  log; the collector never stores it; no CLI, REST or MCP answer contains it.
- **`engineKeyFile` only on file-provider middlewares.** On a middleware from Docker labels an app could point
  `wafUrl` at its own server and receive the key; the plugin refuses that.
- **A refusal is "engine unavailable", not a block.** The plugin takes only the gate's answer (511 **and** the header)
  as a refusal and then answers `errorStatus` (or fails open) and logs `engine authentication failed`. The gate strips
  that header from everything it proxies, so a 511 produced inside the engine (a rule relaying another server) is an
  ordinary block, also with `failOpen`.
- **Every apply proves it** (a safety net behind the gate): once the engine loaded the new files, the backend sends
  forged requests without the key (random host, the configured sites, the canary host) - they must get the gate's
  refusal - and one with the key, which must not. Otherwise the apply is rolled back, and `openwaf status` reports
  `engine auth: NOT ENFORCED` (or `UNKNOWN` if the engine cannot be reached). This catches an old
  `engine/waf-vhosts.conf` without the gate, a missing or hand-edited gate file, a digest that does not match the key.
- **Rotation without failed requests:** `openwaf key --rotate` first applies a gate that accepts the new and the
  previous key, then replaces the key file; the previous key is dropped after `OPENWAF_KEY_ROTATION_GRACE` (300 s).
- **Custom rules no longer guard authentication.** Their checks (one directive per line, no ids in
  4100000-4199999, no `status:511`, literal tag / msg selectors that do not match OpenWAF's rules) protect OpenWAF's
  other generated rules, not the gate. These checks are a list of known cases; a closed grammar for custom rules is
  planned.

### Who is trusted

- **The rules directory is Apache configuration.** The gate file and ModSecurity's includes live in
  `deploy/data/rules`. Whoever can write it - the backend container, the server's admins - can change the gate, and
  is trusted with it.
- **Whoever can read the key file** (root on the host, the Traefik and backend containers) or the Traefik container's
  memory can authenticate.
- **The backend can write into Traefik's dynamic directory** (its key subdirectory), so it could also drop a `.yml`
  file there that Traefik loads: the backend is trusted with Traefik's routes in this layout. Where you can add a
  mount to Traefik, a directory outside the dynamic configuration directory avoids that.
- **On Dokploy, every app's routes are files in the dynamic directory.** A Dokploy user who may edit an app's Traefik
  file could add a file-provider middleware with `engineKeyFile` and their own `wafUrl`. Give that permission only to
  people you would trust with the key.

### Limits of this protection

- The engine's own Apache **access log** (container stdout) still lists refused requests, with the address the sender
  put into `X-Real-Ip` (`mod_remoteip` applies it from Traefik's network range there). The audit log, the events
  database, rate counters and bans never see them.
- The image's health check (`/healthz`) gets the gate's `511` too; it only checks that the request completed, so the
  container stays healthy.
- Another container that joins Traefik's network with the engine's name as a network alias (Docker DNS) could still
  receive engine requests - keep untrusted apps off the network the engine is on where you can.
- The plugin must send the key: this repository's plugin, or the catalog plugin v0.2.0 or later. Older plugins send
  no key, so the engine refuses all their requests (and they pass the `511` on to visitors).
- Cost: about +1 ms per request, and two engine worker slots per request in flight
  ([Performance](../operations/performance.md#how-many-requests-at-once)).

## Web UI

- **Separate container, same origin.** `openwaf-ui` is nginx (official `nginx/nginx-unprivileged` image, pinned by
  digest) serving the built app and proxying `/api/` to the backend. The browser only talks to the UI's origin: the
  backend needs no CORS and no published port.
- **The API is reachable by the UI only.** It listens on a Unix socket in the `openwaf-sockets` volume, which only
  the backend and the UI container mount; nginx connects to the socket, never to a container name. A name would not
  be safe once the UI is also on the Traefik network (a public domain): Docker's DNS answers from the network that
  sorts first, and a container there named or aliased `openwaf-backend` / `openwaf-api` (or `<name>.<network>`)
  would get the UI's requests and the token. The UI e2e test runs such decoys and checks they receive nothing. With
  `OPENWAF_LISTEN_SOCKET=` and `OPENWAF_LISTEN_HOST=0.0.0.0` the API would listen on the Traefik network, behind the
  token only.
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
