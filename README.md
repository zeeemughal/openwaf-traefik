# OpenWAF for Traefik

**Status: early development – not ready for production yet.** Version 0.1.3. Read the
[known limitations](https://zeeemughal.github.io/openwaf-traefik/limitations/) first: request bodies over 128 KiB
are refused in block mode at the default limits, so do not put OpenWAF in front of a WordPress site you edit without
raising the limits for its editor paths.

A free, open-source web application firewall for [Traefik](https://traefik.io) v3 – plain Docker / Compose,
Docker Swarm, Dokploy and other Traefik-based platforms. One middleware sends every request to the **official OWASP
ModSecurity Core Rule Set image** (unchanged) and passes it on only if it is clean.

**Documentation: https://zeeemughal.github.io/openwaf-traefik/**

```
Visitor -> Traefik -> OpenWAF plugin -> OpenWAF engine (OWASP CRS) -> allowed? -> your app
                                                                     -> blocked: 403
```

- Blocks SQL injection, XSS, path traversal, scanners and more, in URLs, forms and JSON bodies.
- IP and access rules, countries, Tor / VPN / datacenter lists, rate limits (AWS WAF style).
- Logs with an explanation of every block and the narrowest exclusion for a false positive.
- Manage it with a CLI, an optional web UI, an MCP server for AI assistants, or a REST API.

![Overview](docs/img/ui/overview.png)

## Get started

- [Quick start - Dokploy](https://zeeemughal.github.io/openwaf-traefik/getting-started/dokploy/)
- [Quick start - plain Traefik (Docker Compose)](https://zeeemughal.github.io/openwaf-traefik/getting-started/traefik/)
- [Verify it works](https://zeeemughal.github.io/openwaf-traefik/getting-started/verify/) ·
  [Turn it off quickly](https://zeeemughal.github.io/openwaf-traefik/getting-started/turn-off/)

What you install: the engine (the official `owasp/modsecurity-crs` image, pinned), the backend and the optional web
UI (`ghcr.io/zeeemughal/openwaf-backend:0.1.3`, `ghcr.io/zeeemughal/openwaf-ui:0.1.3`; `deploy/docker-compose.build.yml`
builds them from source instead), and the Traefik plugin - the catalog plugin
`github.com/zeeemughal/traefik-openwaf` **v0.2.0** (v0.1.0 sends no engine key and does not work with 0.1.0 and later) or this
repository's `plugin/`.

The same pages are in [`docs/`](docs/) in this repository.

## Development

```
make setup && make test    # backend + plugin unit tests
tests/e2e/test.sh          # the whole stack in Docker, all end-to-end checks
```

See [Development](https://zeeemughal.github.io/openwaf-traefik/architecture/development/) and
[CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md).
Sister project: [OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) (same engine and rules).

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Data sources and credits:
[Credits](https://zeeemughal.github.io/openwaf-traefik/credits/). Not affiliated with Traefik Labs or OWASP.
