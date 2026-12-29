# FAQ

## Is it ready for production?

No. It is in early development. Try it on a test server, then in monitor mode on a real one. Read the
[known limitations](limitations.md) first (WordPress editing is blocked at the defaults). The
[roadmap](roadmap.md) lists what is left.

## Does it slow my sites down?

About 2 ms per request on a laptop test, almost all of it the OWASP rules themselves. See [Performance](operations/performance.md).

## What happens when the engine container stops?

By default every site behind the middleware answers `502` (fail closed). With `failOpen: true` requests pass
unprotected instead. See [Turn it off quickly](getting-started/turn-off.md).

## Do I need the backend? The web UI?

The plugin and the engine work alone: you can write the rule files by hand, and create the engine key with
`deploy/engine-key.sh` ([how](guides/engine-key.md#engine-without-the-backend)). The **backend** gives you the CLI,
logs, lists, rate limits, the engine key and the canary test - recommended. The **web UI** is optional.

## Can another app on the same Docker network misuse the engine?

No. The plugin sends a secret engine key with every request, and the engine refuses every request without it before
any rule, counter or log sees it. See [Engine key](guides/engine-key.md).

## Does it inspect HTTPS traffic?

Yes. Traefik terminates TLS, then the plugin sends the decrypted request to the engine inside your Docker network.
Protect both entrypoints (`web` and `websecure`).

## Does it inspect responses?

No. The engine only sees the request (it answers through a tiny "allow" container), so response rules are switched
off (`MODSEC_RESP_BODY_ACCESS=Off`).

## What about WebSockets?

The handshake is inspected like any request; an attack in it is blocked. After the handshake, WebSocket messages are
not inspected. Unlike older forwarder plugins, an `Upgrade: websocket` header cannot be used to skip inspection.
Server-sent events (`text/event-stream`) stream through the plugin as they are sent (checked in the end-to-end
tests); do not add Traefik's `buffering` middleware to such routes.

## Does it work behind Cloudflare?

Yes. The OWASP rules do not depend on the client address, but the engine takes the visitor address from Traefik's
`X-Real-Ip` header, and behind a CDN that is the CDN's address. Then IP lists, countries, networks and rate limits act
on the CDN, not on the visitor. List the CDN's ranges in the plugin option `trustedProxies` and in the entrypoint's
`forwardedHeaders.trustedIPs`, both at the same time: [Behind a CDN or another proxy](guides/behind-a-proxy.md).
A CDN's ranges are shared by all of its customers, so also make sure only your own traffic reaches the server (a
tunnel, or authenticated origin pulls with your own certificate) - the guide explains why. The end-to-end tests cover
a trusted proxy in front of Traefik; a real CDN is not part of them. Check what the engine sees with
[Verify it works](getting-started/verify.md#5-the-real-visitor-address).

## Can I run more than one engine?

Not yet: today there is one engine container. Running several copies at once is on the [roadmap](roadmap.md) for
later - it mainly helps multi-node Traefik setups. Planned sooner: an engine health check with automatic restart and
a documented engine upgrade path.

## Can I run two installs on one Docker host?

Yes, but **first** give the second one its own compose project name (`COMPOSE_PROJECT_NAME=openwaf-test` in its
`deploy/.env`): both checkouts run compose in `deploy/`, so without it the second install's `docker compose up -d`
takes over the first install's containers and its sites answer `502`. Then give it other container names, its own
UI port, key folder and Traefik network: see
[A second install on the same Docker host](operations/troubleshooting.md#a-second-install-on-the-same-docker-host).

## Kubernetes? Coolify? Swarm?

Docker Compose and Dokploy (Swarm) are documented. Any Traefik v3 that can load a local plugin and reach the engine
should work; Kubernetes is planned for later.

## Why does it block requests to my server's IP address?

`block_direct_ip: true` (the default) refuses requests without a hostname or with an IP address as the host - almost
always scanners. Set it to `false` in `openwaf.yml` if you need it.

## Where is my data? Does it phone home?

Everything stays on your server (`deploy/data/`). The backend makes two kinds of outgoing requests:

- it downloads public IP lists (countries, Tor, VPN, datacenter, crawlers) once a day when your config uses them;
- the [update notice](operations/upgrade.md#update-notice): once a day (and on **Check now**) one HTTPS request to GitHub's API
  (`api.github.com`) for the latest release, with the generic User-Agent `openwaf-update-check` - no install id,
  host name, version or configuration. GitHub sees your server's IP address. `update_check: false` in
  `openwaf.yml` turns it off (no request at all).

No logs, events, configuration or statistics are sent anywhere, and nothing is ever installed automatically.

## Can I edit openwaf.yml by hand?

Yes. Run `openwaf validate` and `openwaf apply` afterwards. Changes from the CLI, UI, MCP or REST API rewrite the file,
so comments are not kept (`openwaf apply` too, when it stores a new rate limit's counter slot). See [how to edit it](guides/index.md#edit-openwafyml-by-hand).

## How is this different from the aaPanel plugin?

Same engine and rules, different web server. See the [comparison](comparison.md).

## Is it affiliated with Traefik Labs or OWASP?

No. It is an independent project. "Traefik" is a trademark of Traefik Labs.
