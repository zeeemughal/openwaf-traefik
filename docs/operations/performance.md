# Performance

!!! note "Measured on a laptop"
    These numbers come from a laptop (Mac, Apple Silicon, Docker Desktop), with `ab -k -c 20` against a tiny test
    app (`traefik/whoami`). They show the **relative** cost of the WAF, not what your server will do. Numbers on real
    server hardware are on the [roadmap](../roadmap.md).

## Summary

| Setup | Requests / s | Mean time per request |
|---|---|---|
| Traefik without WAF | ~5,840 | 3.4 ms |
| Traefik + plugin, engine without ModSecurity | ~5,890 | 3.4 ms |
| **Traefik + OpenWAF (GET)** | **~3,800** | **5.3 ms** |
| Traefik + OpenWAF (POST JSON) | ~2,220 | 9.0 ms |

- **About 2 ms added per request.** Almost all of it is the OWASP rules themselves (~1.6 ms); the plugin and the extra
  hop cost about nothing.
- For comparison, the older forwarder plugin we started from reached ~2,940 req/s (6.8 ms) on the same setup.
- Memory: engine ~65 MB (~120 MB with four large country lists plus Tor, VPN and datacenter lists), Traefik ~50 MB.
- Applying a config with large lists (432,000 list lines): checked and reloaded in 2.5 s with a graceful reload
  ([Architecture](../architecture/design.md#backend-decisions), "Measured with real lists").

## Make it faster

| Option | Effect | Trade-off |
|---|---|---|
| `skipStaticFiles: true` | Plain GET/HEAD for css, js, images and fonts skip the engine: static files at no-WAF speed (~6,290 req/s in the test). | Those requests are not inspected. Off by default. Never skips a request with a query string or body, or tricky paths (`;`, encoded slashes, `/x.php/y.css`) - with this repository's plugin; not with the catalog plugin v0.1.0. Not for front-controller apps (WordPress, Laravel, SPA catch-all routes). |
| Paranoia level 1 | The fewest rules. | Higher levels add rules and time. |
| `url_allow` for health checks | Busy health checks skip the WAF. | Those paths are not inspected. |

HTTP/3 between the plugin and the engine was tested and brings nothing (same host, connections already reused).
Visitors still get HTTP/3 from Traefik.

Details of the measurements: [R&D notes](../rd-notes/research-step1-2.md#speed-work-2026-12-10).
