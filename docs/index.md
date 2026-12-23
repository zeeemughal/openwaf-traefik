---
hide:
  - toc
---

# OpenWAF for Traefik

**A free, open-source web application firewall (WAF) for [Traefik](https://traefik.io) v3.**
Add one middleware to Traefik and every site behind it is checked for attacks before the request reaches your app.
It uses the official [OWASP ModSecurity Core Rule Set](https://coreruleset.org) image, unchanged.

Documented and tested with Traefik in Docker Compose and on [Dokploy](https://dokploy.com) (Docker Swarm). Other
Traefik v3 setups that can load a local plugin should work too.
Sister project: [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) (same engine and rules).

!!! warning "Status: early development - version 0.1.5"
    OpenWAF for Traefik is **not ready for production yet**. Try it on a test server first, in monitor mode.
    Request bodies over 128 KiB (or with more than 1000 fields) are refused in block mode at the default limits, so
    **do not put OpenWAF in front of a WordPress site you edit** without raising the
    [limits](guides/body-limits.md) for its editor paths. Read [Known limitations](limitations.md) before you
    install. The [roadmap](roadmap.md) lists what is left before we recommend it for production.

[Get started in 10 minutes](getting-started/index.md){ .md-button .md-button--primary }
[See the guides](guides/index.md){ .md-button }

## How it works

```mermaid
flowchart LR
    V([Visitor]) -- request --> T["Traefik<br/>+ OpenWAF plugin"]
    T -- "1. copy of the request" --> E["OpenWAF engine<br/>(OWASP CRS)"]
    E -- "2. allowed / blocked" --> T
    T -- "3a. allowed" --> A[Your app]
    T -. "3b. blocked: 403" .-> V
```

1. A visitor sends a request to Traefik. The **OpenWAF plugin** (a Traefik middleware) sends a copy - method, URL,
   headers, body - to the **engine**.
2. The engine runs the OWASP Core Rule Set and your own rules, and answers "allowed" or "blocked".
3. Allowed requests go on to your app. Blocked requests get `403 Forbidden` and never reach your app.

Every request is checked, including WebSocket handshakes. After the upgrade, WebSocket **messages** are not
inspected (only the handshake is). If the engine is down, sites answer `502` (safe default) or stay online
unprotected - [your choice](getting-started/turn-off.md). The plugin proves itself to the engine with a secret
[engine key](guides/engine-key.md), so other apps on the same Docker network cannot misuse the engine.

## Features

<div class="grid cards" markdown>

-   :material-shield-check:{ .lg .middle } __OWASP Core Rule Set__

    ---

    SQL injection, XSS, path traversal, RCE, scanners - in URLs, forms and JSON. Monitor or block, per site.

    [:octicons-arrow-right-24: Monitor first, then block](guides/monitor-then-block.md)

-   :material-speedometer:{ .lg .middle } __Rate limits__

    ---

    Per client IP, like AWS WAF: `429` while over the limit, or a ban (`penalty`). Presets for logins and APIs.

    [:octicons-arrow-right-24: Rate limits](guides/rate-limits.md)

-   :material-ip-network:{ .lg .middle } __IP lists and access rules__

    ---

    Block or always allow IPs and ranges; let only your office open `/admin/`.

    [:octicons-arrow-right-24: Block or allow IPs](guides/ip-lists.md)

-   :material-earth:{ .lg .middle } __Countries, Tor, VPN, datacenters__

    ---

    Block or monitor by country or network. Lists update daily and are sanity-checked before use.

    [:octicons-arrow-right-24: Countries and networks](guides/countries-networks.md)

-   :material-file-document-outline:{ .lg .middle } __Body size and field limits__

    ---

    Per site and per path - raise them only where an editor needs it.

    [:octicons-arrow-right-24: Body limits](guides/body-limits.md)

-   :material-docker:{ .lg .middle } __Per-app settings__

    ---

    Mode, paranoia and exclusions next to an app's Docker labels, within the limits you allow (needs a
    router-level middleware; ignored when OpenWAF sits on the entrypoint).

    [:octicons-arrow-right-24: Per-app settings](guides/per-app-labels.md)

-   :material-code-braces:{ .lg .middle } __Custom rules__

    ---

    Your own ModSecurity rules, checked so they cannot switch off OpenWAF's.

    [:octicons-arrow-right-24: Custom rules](guides/custom-rules.md)

-   :material-magnify:{ .lg .middle } __Explain and fix false positives__

    ---

    See why a request was blocked and add the narrowest exclusion in one step.

    [:octicons-arrow-right-24: Fix a false positive](guides/false-positives.md)

-   :material-key-variant:{ .lg .middle } __Engine key__

    ---

    The plugin proves itself to the engine: other containers on the network cannot misuse it.

    [:octicons-arrow-right-24: Engine key](guides/engine-key.md)

-   :material-swap-horizontal:{ .lg .middle } __WebSockets and server-sent events__

    ---

    WebSocket handshakes are inspected; WebSockets and event streams pass through the plugin.

    [:octicons-arrow-right-24: FAQ](faq.md#what-about-websockets)

-   :material-eye-check:{ .lg .middle } __Preview before you change__

    ---

    The web UI and REST API show the validated `openwaf.yml` diff first; rules the engine rejects are rolled back.

    [:octicons-arrow-right-24: Every change is previewed](guides/web-ui.md#every-change-is-previewed)

</div>

## Manage it your way

<div class="grid cards" markdown>

-   :material-monitor-dashboard:{ .lg .middle } __Web UI__

    ---

    Charts, logs with explanations, one-click exclusions, sites, lists, rate limits - every change previewed.

    [:octicons-arrow-right-24: Web UI](guides/web-ui.md)

-   :material-console:{ .lg .middle } __Command line__

    ---

    `openwaf status`, `logs`, `explain`, `site set`, `rate preset login` ... over `docker exec`, no open port.

    [:octicons-arrow-right-24: CLI](guides/cli.md)

-   :material-api:{ .lg .middle } __REST API__

    ---

    For your own tools: token auth, `?dry_run=true` previews bound to the real change.

    [:octicons-arrow-right-24: REST API](guides/rest-api.md)

-   :material-robot-outline:{ .lg .middle } __AI assistants (MCP)__

    ---

    Claude, Cursor and other MCP clients read the logs, explain blocks and propose changes; clients that honour
    the tool hints (most do) ask you before each change.

    [:octicons-arrow-right-24: AI assistants](guides/mcp.md)

</div>

## What it protects against

| Threat | How |
|---|---|
| SQL injection, cross-site scripting (XSS), path traversal, remote code execution, PHP / Java attacks | OWASP Core Rule Set, in URLs, forms and JSON bodies |
| Vulnerability scanners and bots | CRS scanner rules; requests to the bare IP address are refused |
| Brute force on login pages, API abuse | [Rate limits](guides/rate-limits.md) per client IP (`429` + `Retry-After`) |
| Unwanted visitors | [IP block / allow lists](guides/ip-lists.md), [countries, Tor, VPN and datacenter networks](guides/countries-networks.md) |
| Admin pages open to the world | [Access rules](guides/ip-lists.md#only-some-ips-may-open-a-path): only your office may open `/admin/` |

## What you get

| Part | What it does | Needed? |
|---|---|---|
| **Plugin** | A small Traefik middleware (Go, standard library only). Sends each request to the engine. | Yes |
| **Engine** | The official `owasp/modsecurity-crs` image (ModSecurity 2.9 + CRS 4), plus a tiny helper that reloads rules safely. | Yes |
| **Backend** | One container (`ghcr.io/zeeemughal/openwaf-backend:0.1.5`): generates the rules from `openwaf.yml`, collects the logs, updates the lists, holds the engine key; CLI, REST API and MCP server. | Recommended |
| **Web UI** | A separate container (`ghcr.io/zeeemughal/openwaf-ui:0.1.5`). | Optional |

## Screenshots

<div class="grid" markdown>

![Overview: status, events over time and top attackers](img/ui/overview.png)

![Logs: every blocked request with the rule that matched](img/ui/logs.png)

![Explain: why a request was blocked and the narrowest exclusion](img/ui/explain.png)

![Rate limits per client IP](img/ui/rate-limits.png)

</div>

More in the [web UI guide](guides/web-ui.md).

## Next steps

- New here? Start with [Getting started](getting-started/index.md).
- Coming from the aaPanel plugin? Read the [comparison](comparison.md).
- Want to know how it is built? See [Architecture](architecture/design.md) and the [security model](architecture/security-model.md).
- Found a security problem? Please [report it privately](architecture/security-model.md#reporting-a-vulnerability).
