# Known limitations

OpenWAF for Traefik is in early development (current release: 0.1.8). Read this page before you put it in front of
a real site. Items fixed in a release say so.

!!! danger "Do not put OpenWAF in front of a WordPress site you edit"
    At the default settings, editing a WordPress site through OpenWAF fails in block mode: block editor
    (Gutenberg) saves, Elementor, saving large menus and WooCommerce products with many variations send request
    bodies that are too large or have too many fields (see below), and several CRS rules match editor content.
    Since 0.1.2 you can raise the body limits for the editor paths, and monitor mode only logs them; the CRS
    matches remain. Visitors of
    the site are mostly not affected; the people who edit it are. Presets for common apps (WordPress first) are
    planned.

!!! info "Apps: the engine cannot see the entrypoint"
    [App](guides/apps.md) settings follow Traefik's routing path by path. Where OpenWAF cannot be sure which route
    Traefik picks - routers of one host on different entrypoints, explicit priorities, catch-all routers, unclean
    paths, no fresh copy of Traefik's routers - the request gets the host's strictest settings. A new, stricter
    route is enforced within about a minute (the backend re-reads Traefik every 30 s).

## 1. Large request bodies are refused

Request bodies are inspected completely up to a limit; in block mode a larger body or one with too many fields is
refused. The defaults are the engine image's own limits:

| Request | Limit (default) | Answer |
|---|---|---|
| A body **without files** (JSON, a form, plain text) larger than 128 KiB | `limits.body_bytes` (up to 0.1.1: `MODSEC_REQ_BODY_NOFILES_LIMIT=131072`) | `413` |
| A request with **more than 1000 fields** (query arguments, JSON keys, form fields) | `limits.args` (up to 0.1.1: `MODSEC_ARGUMENTS_LIMIT=1000`) | `400` |
| Any body larger than 12.5 MiB | `MODSEC_REQ_BODY_LIMIT=13107200` | `413` |
| Any body larger than the plugin's `maxBodyBytes` (10 MiB) | plugin option `maxBodyBytes` | `413` (from the plugin, before the engine) |

For file uploads (multipart with files) the 128 KiB limit counts only the parts that are not files: a 5 MB upload
works.

**Since 0.1.2** they are set in `openwaf.yml`, globally, per site and per path (up to 1 MiB / 5000 fields), and
**monitor mode only logs them** ("monitor mode: would be blocked") - with one exception: a multipart body whose
non-file part is above the engine's ceiling (the highest configured `body_bytes`) still gets the engine's `413`. See
[Body size and field limits](guides/body-limits.md). **Up to 0.1.1** the limits were the engine's own, also
enforced in monitor mode, and could only be raised for all sites at once in `deploy/.env`. Raise them only on the paths that need it - larger bodies cost
engine memory and time. A site switched `off` (`openwaf site set <host> --mode off`) is not affected by them - but it
is not inspected at all either.

A single text field of about 350 KB or more can exceed the engine's regex limit; the request is then blocked as "Not
fully inspected" - see `MODSEC_PCRE_MATCH_LIMIT` in the [environment variables](reference/environment.md).

## 2. WordPress editing is blocked at the defaults

Because of limit 1, the block editor, Elementor, large menus and WooCommerce products with many variations fail when
you save them. Normal page views, comments and logins work. **Do not put OpenWAF in front of a WordPress site you
edit.** Path limits per site (since 0.1.2) help with the size; several CRS rules also block WordPress editing, and
presets per app (WordPress, then other common apps) are planned.

## 3. Early development: test in monitor mode first

OpenWAF for Traefik is new. Try it on a test server first. On a server with real visitors, start in **monitor**
mode, watch the logs for a few days, fix false positives, and only then block:
[Monitor first, then block](guides/monitor-then-block.md). Keep [Turn it off quickly](getting-started/turn-off.md)
at hand.

## 4. The engine's own Apache log shows refused requests with forged addresses

The engine refuses every request without the [engine key](guides/engine-key.md) before any rule sees it, so refused
requests never reach OpenWAF's logs, rate limits or bans. The engine's own Apache access log, however, still lists them - with
whatever visitor address the sender put into `X-Real-Ip`. It is a file inside the engine container (in `deploy/`):

```sh
docker compose exec openwaf-engine grep ' 511 ' /var/log/apache2/access.log
```
Do not use that log to find out who attacked you; use `openwaf logs`.

## 5. Very large text in one field is blocked as "not fully inspected"

*Fixed in 0.1.1: in 0.1.0 such rules were skipped silently. What follows is how 0.1.1 behaves.*

A CRS rule whose regular expression needs more matching steps than the engine's limit (`MODSEC_PCRE_MATCH_LIMIT`)
is skipped for that field. In 0.1.0 the image's limit (100000) skipped rules 941200, 941350, 942190, 942230, 942240
and 933210 from about 50 KB of ordinary text in one field, so an attack in such a field could go undetected
([issue #30](https://github.com/zeeemughal/openwaf-traefik/issues/30)). Since 0.1.1:

- the default limit is now `1000000`, which covers every large WordPress / Elementor / menu / WooCommerce body we
  measured (up to 350 KB);
- a request on which a rule still had to be skipped is **not fully inspected**. In block mode it is blocked (rule
  `4100005`, log category "Not fully inspected"); in monitor mode it is only logged (`4100006`).

With the default body limit (128 KiB) legitimate requests do not reach the limit. If you raise the body limit (e.g.
to 1 MiB for one path), a single text field of about 350 KB or more can, and is then blocked in block mode. A higher match limit lets such fields through but costs much more engine CPU per request on
regex-heavy input - see the [environment variables](reference/environment.md).

## Also good to know

- **The catalog plugin v0.1.0 does not work with OpenWAF 0.1.0 and later.** It sends no engine key, so the engine refuses all its
  requests. Use the catalog plugin **v0.3.0** (the Dokploy quick start) or this repository's plugin.
- **WebSocket messages are not inspected**, only the handshake that opens the connection.
- **`openwaf.yml` loses its comments** when the CLI, the web UI, MCP or the REST API change it - and
  `openwaf apply` can rewrite it too, to store the counter slot of new [rate limits](guides/rate-limits.md).
- **Behind Cloudflare or another CDN** the visitor address needs `trustedProxies`:
  [Behind a CDN or another proxy](guides/behind-a-proxy.md). The tests cover a trusted proxy, not a real CDN.
- The [roadmap](roadmap.md) lists what is planned.
