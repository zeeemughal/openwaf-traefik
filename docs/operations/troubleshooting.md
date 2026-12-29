# Troubleshooting

Start here:

```sh
docker exec openwaf-backend openwaf status
docker exec openwaf-backend openwaf test
docker compose -f openwaf-traefik/deploy/docker-compose.yml ps
```

| Symptom | Most likely cause | Jump to |
|---|---|---|
| **Every site answers 404** | Traefik cannot load the plugin | [404](#every-site-answers-404) |
| **Every site answers 502** | The engine is down, unreachable, or refuses the engine key | [502](#every-site-answers-502) |
| **Every site answers 511** | An old plugin that sends no engine key (catalog v0.1.0) | [511](#every-site-answers-511) |
| Logs show `172.x` / `10.0.x` instead of visitors | Wrong trusted proxy range | [Real IP](#the-logs-show-traefiks-address-not-the-visitors) |
| Logs show a CDN's or proxy's address instead of visitors | `trustedProxies` not set, or the entrypoint does not trust the proxy | [Proxy address](#the-logs-show-the-proxys-address) |
| Sites went 404 after a Dokploy change | Dokploy re-created Traefik | [Dokploy](#dokploy-re-created-traefik) |
| A normal request gets 403 | A false positive | [403](#a-normal-request-gets-403) |
| A form or JSON request gets 413 or 400 | The body size or field limit | [413 / 400](#requests-with-a-body-get-413-or-400) |
| Large uploads get 413 | Body over `maxBodyBytes` | [413](#large-uploads-get-413) |
| `openwaf status` reports a held list update (`update held - ...`) | A downloaded list changed more than normal churn; the list in use is kept and the next download is checked again | [Countries and networks](../guides/countries-networks.md#safety-checks-on-downloads) |
| `openwaf test` fails | Monitor mode, or the wrong target | [Canary](#openwaf-test-fails) |

## Every site answers 404

Traefik could not load the plugin, so every router that uses the middleware is broken. Check:

```sh
docker logs --tail 100 <traefik container> 2>&1 | grep -i plugin
```

Typical message: `Plugins are disabled because an error has occurred ... failed to open the plugin manifest
plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin/.traefik.yml`.

Not a problem: one `ERR middleware "openwaf@file" does not exist` for `routerName=acme-http@internal` at every
Traefik start. Traefik builds its internal ACME challenge router (on the `web` entrypoint, with the entrypoint's
middlewares) from the internal provider before the file provider has loaded `openwaf@file`; once it has, the router
works. We found no Traefik setting that keeps entrypoint middlewares off its internal routers - filter it out: `... | grep -v 'acme-http@internal'`.

**Traefik keeps restarting** (`docker ps` shows `Restarting`, the log shows `Command error` /
`http cannot be a standalone element`): an entrypoint's `http:` holds only an empty `middlewares:`, usually after
`- openwaf@file` was removed by hand. Fix the file as in
[Take the middleware off the entrypoints](../getting-started/turn-off.md#take-the-middleware-off-the-entrypoints).

- **Catalog plugin not downloaded**: Traefik needs outbound access to the plugin catalog when it starts, and
  `moduleName: github.com/zeeemughal/traefik-openwaf` with `version: v0.3.0` under `experimental.plugins.openwaf`.
- **The plugin folder is missing** (local plugin) in the container: on Dokploy, [copy it back](../getting-started/dokploy.md#recovery-all-sites-404).
  On plain Traefik, check the volume path (`.../openwaf-traefik/plugin:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin`).
- **The module name does not match**: `moduleName` must be `github.com/zeeemughal/openwaf-traefik/plugin` for the
  local plugin.
- **Emergency:** take the middleware off the entrypoints
  ([exact edit](../getting-started/turn-off.md#take-the-middleware-off-the-entrypoints)) and restart Traefik. Sites
  are back, **unprotected**.

## Every site answers 502

The plugin cannot reach the engine, or the engine refused the plugin's [engine key](../guides/engine-key.md), and
`failOpen` is `false` (the safe default). First look at Traefik's log:

```sh
docker logs --tail 100 <traefik container> 2>&1 | grep -E 'engine authentication failed|WAF unreachable'
```

- **`engine authentication failed`**: the key. Check `engineKeyFile` (the path inside the Traefik container), that
  Traefik can read it (`docker exec <traefik> test -r <path> && echo ok`), and that `openwaf apply` ran
  (`openwaf status`: `engine key: set`). Details: [Engine key](../guides/engine-key.md#when-the-key-is-wrong-or-missing).
- **`WAF unreachable`**: the engine itself:

```sh
cd openwaf-traefik/deploy
docker compose ps                         # openwaf-engine must be "running"
docker compose logs --tail 50 openwaf-engine
```

- **Engine stopped:** `docker compose up -d`.
- **Engine on another network:** Traefik and `openwaf-engine` must share a network (`TRAEFIK_NETWORK` in `.env`).
  Re-run `./detect-network.sh <network>` and `docker compose up -d`.
- **Engine does not start:** usually missing rule files or permissions. `ls -l data/rules` must show the
  `openwaf-*.conf` files and `openwaf-multipart.lua`, owned by `999`. Fix: `sudo cp -n ../engine/rules/* data/rules/ && sudo chown -R 999:999 data`
  (`-n` keeps the files the backend generated), then `docker compose up -d` and `docker exec openwaf-backend openwaf apply`.
- **Slow engine:** the plugin waits `timeoutMillis` (2 s) and then answers `502`.
- **While the engine is being re-created** (`--force-recreate`, an upgrade) sites answer `502` or `504` for a few
  seconds.

To keep sites online while you fix it: set `failOpen: true` ([how](../getting-started/turn-off.md#engine-down-502-or-unprotected)).

## Every site answers 511

The plugin sends no engine key, so the engine refuses every request and the old plugin passes the `511` on. This is
the catalog plugin **v0.1.0**, or a local plugin copied before OpenWAF 0.1.0. Use the catalog plugin v0.3.0
([how](../getting-started/dokploy.md#6-turn-it-on-static-configuration)) or this repository's plugin (copy it again: [Upgrade](upgrade.md)).

## The logs show Traefik's address, not the visitor's

`openwaf status` warns about it. The engine takes the visitor address from Traefik's `X-Real-Ip` header only for
requests from `REMOTEIP_INT_PROXY`. If Traefik's network is not in that range, every visitor looks like Traefik, and
IP lists, countries and rate limits see Traefik's address.

```sh
cd openwaf-traefik/deploy
./detect-network.sh <Traefik's network>          # e.g. dokploy-network or traefik
docker compose --profile backend up -d           # re-creates the engine with the new range
```

Check again with `openwaf logs --action all --hours 1` after opening a site.

Behind Cloudflare or another CDN, see the next section.

## The logs show the proxy's address

Behind a CDN or another proxy, every visitor looks like the proxy (for example a Cloudflare address) until the plugin
knows which proxies to trust ([Behind a CDN or another proxy](../guides/behind-a-proxy.md)). Check:

- `trustedProxies` on the inspecting middleware lists the proxy's ranges, and every range of a CDN.
- The entrypoint lists the same ranges in `forwardedHeaders.trustedIPs`. Without it Traefik removes `X-Forwarded-For`
  from the proxy, and the plugin can only use the peer.
- The middleware sits on a second entrypoint behind the public one: Traefik's own address must be in both lists too
  ([how](../guides/behind-a-proxy.md#the-middleware-on-a-second-entrypoint)).
- An earlier OpenWAF instance without `trustedProxies` (for example on the entrypoint) already inspected the request:
  a later instance does not change `X-Real-Ip`. Set `trustedProxies` on every inspecting instance.
- The plugin is this repository's plugin of this version or later. Traefik's log shows an error for the middleware if
  an entry in `trustedProxies` is not a valid address or range.

## Dokploy re-created Traefik

Dokploy re-creates `dokploy-traefik` when you change its settings. With the local plugin, the copied plugin is gone
and every site answers 404. Follow [Recovery: all sites 404](../getting-started/dokploy.md#recovery-all-sites-404).
The [catalog plugin v0.3.0](../getting-started/dokploy.md#6-turn-it-on-static-configuration) (the default in the Dokploy quick start) avoids this: Traefik downloads it.

## A normal request gets 403

That is a false positive. Find it with `openwaf logs --action blocked`, run `openwaf explain <id>`, and add the
suggested exclusion: [Fix a false positive](../guides/false-positives.md).

If many requests are blocked at once, switch to monitor mode first: `openwaf mode set monitor`.

## Requests with a body get 413 or 400

A body without files (JSON, a form, text) larger than the body limit (128 KiB by default) gets `413`, a request with
more fields than the field limit (1000) `400` - log category "Body limit" / "Too many fields", and `openwaf explain`
shows the size and the limit. Saving in the WordPress block editor or Elementor is a typical case. Raise the limit
only for the path that needs it, only as far as the logged size, and read the cost first
([Body size and field limits](../guides/body-limits.md)):

```sh
docker exec openwaf-backend openwaf limits path-add <host> <path> --match exact --body-bytes <size>
```

In monitor mode these requests are only logged. **0.1.1 and earlier** refused them in monitor mode too, and its limits are the
engine's: `MODSEC_REQ_BODY_NOFILES_LIMIT` and `MODSEC_ARGUMENTS_LIMIT` in `deploy/.env`, then re-create the engine with
`docker compose --profile backend up -d` ([Known limitations](../limitations.md)).

## Large uploads get 413

The plugin refuses bodies over `maxBodyBytes` (10 MB by default) without asking the engine. Raise it in the
middleware, e.g. `maxBodyBytes: 52428800` (50 MB). The engine has its own limit, `MODSEC_REQ_BODY_LIMIT` (the image's
default is 13107200 bytes, 12.5 MB): raise it too, in `deploy/.env`, then re-create the engine:

```sh
echo 'MODSEC_REQ_BODY_LIMIT=52428800' | sudo tee -a .env
docker compose --profile backend up -d
```

## `openwaf test` fails

- **`attack NOT blocked (HTTP 200)`**: the target site is in `monitor` or `off` mode, or the WAF is not in its path
  (for example the middleware is only on `websecure` and the test goes to port 80). Use `--host` with a site in
  block mode, and check the entrypoints.
- **`canary request to ... failed`**: Traefik was not reachable at that address. Set the target:
  `openwaf test --url http://<traefik container> --host <site>`, or set `OPENWAF_TEST_URL` / `OPENWAF_TEST_HOST`
  in `deploy/.env` ([how](../reference/environment.md#set-backend-variables)).
- **`no target host`**: set `OPENWAF_TRAEFIK_API` (site discovery), or pass `--host`.

## A second install on the same Docker host

!!! danger "First give the second install its own compose project name"
    Every checkout runs compose in a folder named `deploy/`, so both installs get the same compose project name
    (`deploy`). Then `docker compose up -d` in the second checkout **takes over the first install's containers**:
    it re-creates the first engine and backend with the second install's files, and the first install's sites
    answer `502`. Before any `docker compose` command in the second checkout, put a unique project name into its
    `deploy/.env`:

    ```sh
    echo 'COMPOSE_PROJECT_NAME=openwaf-test' | sudo tee -a .env    # in the second checkout's deploy/
    ```

    Already happened? Run `docker compose --profile backend up -d` (with the profiles and `-f` files you use) in
    the **first** install's `deploy/` to get its containers back, then set the name in the second one.

`deploy/docker-compose.yml` also names two containers itself: `openwaf-backend` and `openwaf-ui`. A second install
cannot start them (`container name ... is already in use`), and `docker exec openwaf-backend ...` would reach the
other install. Give the second install other names in a `docker-compose.override.yml` next to its
`docker-compose.yml`, and use those names in `docker exec`:

```yaml title="deploy/docker-compose.override.yml (second install)"
services:
  openwaf-backend:
    container_name: test-openwaf-backend
  openwaf-ui:
    container_name: test-openwaf-ui
```

In its `deploy/.env`, also give it its own UI port (`OPENWAF_UI_PORT=8091`), its own key folder (`OPENWAF_KEY_DIR`)
and **its own Traefik network** (`TRAEFIK_NETWORK`, a second Traefik): two engines on one network share the name
`openwaf-engine`, so a Traefik could reach the wrong one (which refuses its key: `502`).

## Other messages

| Message | Fix |
|---|---|
| `run openwaf lists update` | Country or network rules need their lists: `openwaf lists update`. |
| `the target ... never matched` (on `exclusion add`) | The field name is probably wrong. Copy it from `openwaf explain`. |
| `Permission denied` in the backend log | `sudo chown -R 999:999 openwaf-traefik/deploy/data` |
| `engine key: MISSING` | Run `docker exec openwaf-backend openwaf apply`. Until then the engine refuses every request. |
| `engine auth: NOT ENFORCED` / `UNKNOWN` | [Engine key: check it](../guides/engine-key.md#check-it). |
| `docker compose`: `set OPENWAF_KEY_DIR in .env` | Add the key folder: [Engine key](../guides/engine-key.md#set-it-up). |
| `Permission denied` on the key file during `openwaf apply` | The key folder and file must belong to 999: `sudo chown -R 999:999 <key folder>`. |
| Traefik reports the `openwaf` middleware as broken after an upgrade | It still has the removed `engineKey` option: use `engineKeyFile` ([Upgrade](upgrade.md#upgrading-an-install-from-before-010)). |
| Label settings shown as `ignored` in `openwaf sites` | OpenWAF is on the entrypoint, or the inspecting middleware has no `engineKeyFile`: [Per-app settings](../guides/per-app-labels.md). |
| Web UI: every call 401 | Wrong token, or the token was rotated: sign in again. Behind basic auth? Use a cookie-based login ([Web UI](../guides/web-ui.md#publish-the-dashboard-on-a-domain)). |
| Web UI: every API call 502 | The backend is not running, or its API is off (`OPENWAF_API=on`), or it listens on TCP (`OPENWAF_LISTEN_SOCKET` empty in `.env`): the UI reaches it only through the socket in the `openwaf-sockets` volume. |
| Dashboard on a domain: `403` on saving rules or removing an entry | `OPENWAF_UI_DOMAIN` is not set for the backend, or the rules were not applied after setting it (`openwaf status`: rules NOT in sync): `docker exec openwaf-backend openwaf apply`. |
| Exit code 1 and an Apache message after a change | The engine refused the new rules. Nothing changed: the previous rules and `openwaf.yml` are back. Usually a custom rule; check it with `openwaf validate`. |

Still stuck? [Open an issue](https://github.com/zeeemughal/openwaf-traefik/issues/new/choose) with the output of
`openwaf status` (remove host names you do not want to share).
