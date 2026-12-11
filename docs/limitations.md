# Known limitations in 0.1.0

0.1.0 is the first release of OpenWAF for Traefik. Read this page before you put it in front of a real site.

!!! danger "Do not put 0.1.0 in front of a WordPress site you edit"
    At the default settings, editing a WordPress site through OpenWAF fails: block editor (Gutenberg) saves,
    Elementor, saving large menus and WooCommerce products with many variations send request bodies that are too
    large or have too many fields (see below), and the engine refuses them - **also in monitor mode**. Visitors of
    the site are mostly not affected; the people who edit it are. Presets for common apps (WordPress first) are
    planned.

## 1. Large request bodies are refused, even in monitor mode

The engine (the official ModSecurity image) has limits for request bodies. They are enforced before any rule
runs, so **monitor mode does not relax them**. A site switched `off`
(`openwaf site set <host> --mode off`) is not affected by them - but it is not inspected at all either:

| Request | Limit (default) | Answer |
|---|---|---|
| A body **without files** (JSON, a form, plain text) larger than 128 KiB | `MODSEC_REQ_BODY_NOFILES_LIMIT=131072` | `413` |
| A body with **more than 1000 fields** (JSON keys, form fields) | `MODSEC_ARGUMENTS_LIMIT=1000` | `400` |
| Any body larger than 12.5 MiB | `MODSEC_REQ_BODY_LIMIT=13107200` | `413` |
| Any body larger than the plugin's `maxBodyBytes` (10 MiB) | plugin option `maxBodyBytes` | `413` (from the plugin, before the engine) |

For file uploads (multipart with files) the 128 KiB limit counts only the parts that are not files: a 5 MB upload
works.

You can raise the limits in `deploy/.env` (then `docker compose --profile backend up -d` re-creates the engine):

```sh
MODSEC_REQ_BODY_NOFILES_LIMIT=1048576   # 1 MiB
MODSEC_ARGUMENTS_LIMIT=5000
```

Larger limits cost memory and time per request (a 1 MiB JSON body took about 265 ms in the engine in our tests).
Text fields from about 350 KB exceed the engine's regex limit and are then blocked as "Not fully inspected" - see
`MODSEC_PCRE_MATCH_LIMIT` in the [environment variables](reference/environment.md).
Proper body handling - inspect the first part and let the rest through, like AWS WAF - is planned.

## 2. WordPress editing is blocked at the defaults

Because of limit 1, the block editor, Elementor, large menus and WooCommerce products with many variations fail when
you save them. Normal page views, comments and logins work. **Do not put 0.1.0 in front of a WordPress site you
edit.** Presets per app (WordPress, then other common apps) are planned.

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

## 5. Some rules are skipped for very large text in one field

From about 49 KB of text in a single argument (one form field, JSON value or query parameter), some OWASP CRS rules
(941200, 941350, 942190, 942230, 942240, 933210) exceed ModSecurity's PCRE match limit and are skipped for that
request. An attack hidden after large, regex-heavy content may therefore not be detected by those rules (the other
rules still run). A fix is planned for the next release:
[issue #30](https://github.com/zeeemughal/openwaf-traefik/issues/30).

## Also good to know

- **The catalog plugin v0.1.0 does not work with 0.1.0.** It sends no engine key, so the engine refuses all its
  requests. Use the catalog plugin **v0.2.0** (the Dokploy quick start) or this repository's plugin.
- **WebSocket messages are not inspected**, only the handshake that opens the connection.
- **`openwaf.yml` loses its comments** when the CLI, the web UI, MCP or the REST API change it - and
  `openwaf apply` can rewrite it too, to store the counter slot of new [rate limits](guides/rate-limits.md).
- **Not tested behind Cloudflare** or another CDN yet: see the [FAQ](faq.md#does-it-work-behind-cloudflare).
- The [roadmap](roadmap.md) lists what is planned.
