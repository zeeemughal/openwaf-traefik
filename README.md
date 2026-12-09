# OpenWAF for Traefik

**Status: early development – not ready for production yet.**

A free, open-source web application firewall for [Traefik](https://traefik.io) v3 – plain Docker / Compose,
Docker Swarm, Dokploy and other Traefik-based platforms. It runs the **official OWASP ModSecurity Core Rule Set
image** unchanged and protects every site on a Traefik entrypoint with one middleware.

Sister project: [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) (same engine and rules).

## How it works

```
Internet -> Traefik --(OpenWAF plugin on the entrypoint)--> OpenWAF engine (official owasp/modsecurity-crs image)
              |                                                  answers "allowed" or blocks (403)
              +--> your app (only if allowed)
```

- **Plugin** (`plugin/`, Go, standard library only): sends each request – method, URL, headers, body – to the
  engine and passes it on only if the engine allows it. Every request is inspected; WebSocket handshakes too (no
  header can skip inspection). Hop-by-hop headers are not forwarded, request bodies have a size limit, and you choose
  what happens if the engine is unreachable (`failOpen`). Optional: skip plain static files (`skipStaticFiles`,
  off by default).
- **Engine** (`engine/`): configuration for the official `owasp/modsecurity-crs:apache` image (ModSecurity 2.9 +
  OWASP CRS 4), pinned to tested versions. OpenWAF rules are loaded as a CRS plugin; a small watcher tests and
  reloads the configuration gracefully when rules change, and keeps the old rules if the new ones are invalid.
- **Backend** (planned): one core with a CLI, a config file, an **MCP server for AI assistants**, a REST API and,
  later, a web UI – logs, per-site modes, IP / country / VPN lists, rate limits, exclusions.

## Measured (local prototype, see docs/research-step1-2.md)
- Plugin + extra hop: ~0 ms. ModSecurity/CRS work: ~1.6 ms per request.
- Blocks SQLi / XSS / path traversal in URLs, form bodies and JSON; real client IP via `X-Real-Ip`.

## Try it (development)
Requirements: Docker with Compose, curl, python3.
```
tests/e2e/test.sh          # starts Traefik + plugin + engine + test app, runs 27 checks, stops it
KEEP=1 tests/e2e/test.sh   # keep it running: http://app.localhost:8000/
```
Plugin unit tests: `cd plugin && go test ./...`.

`deploy/` contains an early example of running the engine next to an existing Traefik.

## Security
The plugin was written after finding that the existing ModSecurity forwarder plugins skip inspection for any request
with an `Upgrade: websocket` header (reported:
[madebymode#25](https://github.com/madebymode/traefik-modsecurity-plugin/issues/25),
[acouvreur#30](https://github.com/acouvreur/traefik-modsecurity-plugin/issues/30)). The e2e tests include this case.

## License
Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Not affiliated with Traefik Labs or OWASP.
