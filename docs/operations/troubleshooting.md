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
| **Every site answers 502** | The engine is down or unreachable | [502](#every-site-answers-502) |
| Logs show `172.x` / `10.0.x` instead of visitors | Wrong trusted proxy range | [Real IP](#the-logs-show-traefiks-address-not-the-visitors) |
| Sites went 404 after a Dokploy change | Dokploy re-created Traefik | [Dokploy](#dokploy-re-created-traefik) |
| A normal request gets 403 | A false positive | [403](#a-normal-request-gets-403) |
| Large uploads get 413 | Body over `maxBodyBytes` | [413](#large-uploads-get-413) |
| `openwaf status` reports a refused list update | A downloaded list changed a lot | [Countries and networks](../guides/countries-networks.md#safety-checks-on-downloads) |
| `openwaf test` fails | Monitor mode, or the wrong target | [Canary](#openwaf-test-fails) |

## Every site answers 404

Traefik could not load the plugin, so every router that uses the middleware is broken. Check:

```sh
docker logs --tail 100 <traefik container> 2>&1 | grep -i plugin
```

Typical message: `Plugins are disabled because an error has occurred ... failed to open the plugin manifest
plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin/.traefik.yml`.

- **The plugin folder is missing** in the container: on Dokploy, [copy it back](../getting-started/dokploy.md#recovery-all-sites-404).
  On plain Traefik, check the volume path (`.../openwaf-traefik/plugin:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin`).
- **The module name does not match**: `moduleName` must be `github.com/zeeemughal/openwaf-traefik/plugin` for the
  local plugin.
- **Emergency:** remove `openwaf@file` from the entrypoints and restart Traefik. Sites are back, **unprotected**.

## Every site answers 502

The plugin cannot reach the engine and `failOpen` is `false` (the safe default).

```sh
cd openwaf-traefik/deploy
docker compose ps                         # openwaf-engine must be "running"
docker compose logs --tail 50 openwaf-engine
```

- **Engine stopped:** `docker compose up -d`.
- **Engine on another network:** Traefik and `openwaf-engine` must share a network (`TRAEFIK_NETWORK` in `.env`).
  Re-run `./detect-network.sh <network>` and `docker compose up -d`.
- **Engine does not start:** usually missing rule files or permissions. `ls -l data/rules` must show the three
  `openwaf-*.conf` files owned by `999`. Fix: `sudo cp -n ../engine/rules/*.conf data/rules/ && sudo chown -R 999:999 data`
  (`-n` keeps the files the backend generated), then `docker compose up -d` and `docker exec openwaf-backend openwaf apply`.
- **Slow engine:** the plugin waits `timeoutMillis` (2 s) and then answers `502`.

To keep sites online while you fix it: set `failOpen: true` ([how](../getting-started/turn-off.md#engine-down-502-or-unprotected)).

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

Behind Cloudflare or another CDN, `X-Real-Ip` is usually the CDN's address. This setup is not tested yet: see the
[FAQ](../faq.md#does-it-work-behind-cloudflare).

## Dokploy re-created Traefik

Dokploy re-creates `dokploy-traefik` when you change its settings. The copied plugin is gone and every site answers
404. Follow [Recovery: all sites 404](../getting-started/dokploy.md#recovery-all-sites-404). A newer catalog
plugin release will avoid this ([why not v0.1.0](../getting-started/dokploy.md#later-catalog-plugin)).

## A normal request gets 403

That is a false positive. Find it with `openwaf logs --action blocked`, run `openwaf explain <id>`, and add the
suggested exclusion: [Fix a false positive](../guides/false-positives.md).

If many requests are blocked at once, switch to monitor mode first: `openwaf mode set monitor`.

## Large uploads get 413

The plugin refuses bodies over `maxBodyBytes` (10 MB by default) without asking the engine. Raise it in the
middleware, e.g. `maxBodyBytes: 52428800` (50 MB). The engine has its own limit, `MODSEC_REQ_BODY_LIMIT` (the image's
default is 13107200 bytes, 12.5 MB): raise it too, in a `docker-compose.override.yml` next to
`deploy/docker-compose.yml`:

```yaml
services:
  openwaf-engine:
    environment:
      - MODSEC_REQ_BODY_LIMIT=52428800
```

Then `docker compose --profile backend up -d` re-creates the engine.

## `openwaf test` fails

- **`attack NOT blocked (HTTP 200)`**: the target site is in `monitor` or `off` mode, or the WAF is not in its path
  (for example the middleware is only on `websecure` and the test goes to port 80). Use `--host` with a site in
  block mode, and check the entrypoints.
- **`canary request to ... failed`**: Traefik was not reachable at that address. Set the target:
  `openwaf test --url http://<traefik container> --host <site>`, or set `OPENWAF_TEST_URL` / `OPENWAF_TEST_HOST`
  ([how](../reference/environment.md#set-backend-variables)).
- **`no target host`**: set `OPENWAF_TRAEFIK_API` (site discovery), or pass `--host`.

## Other messages

| Message | Fix |
|---|---|
| `run openwaf lists update` | Country or network rules need their lists: `openwaf lists update`. |
| `the target ... never matched` (on `exclusion add`) | The field name is probably wrong. Copy it from `openwaf explain`. |
| `Permission denied` in the backend log | `sudo chown -R 999:999 openwaf-traefik/deploy/data` |
| `no engine key - per-app settings are ignored` | Only matters if you use Docker label settings that relax protection: [engine key](../guides/per-app-labels.md#1-create-the-engine-key). |
| Label settings shown as `ignored` in `openwaf sites` | OpenWAF is on the entrypoint, or `engineKey` is missing / wrong: [Per-app settings](../guides/per-app-labels.md). |
| Web UI: every call 401 | Wrong token, or the token was rotated: sign in again. Behind basic auth? Use a cookie-based login ([Web UI](../guides/web-ui.md#remote-access)). |
| Exit code 1 and an Apache message after a change | The engine refused the new rules. Nothing changed: the previous rules and `openwaf.yml` are back. Usually a custom rule; check it with `openwaf validate`. |

Still stuck? [Open an issue](https://github.com/zeeemughal/openwaf-traefik/issues/new/choose) with the output of
`openwaf status` (remove host names you do not want to share).
