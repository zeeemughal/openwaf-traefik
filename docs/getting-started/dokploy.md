# Quick start - Dokploy

Dokploy runs Traefik v3 as the container `dokploy-traefik` on the Docker Swarm network `dokploy-network`
(subnet e.g. `10.0.1.0/24`). Apps are routed on the entrypoints `web` (HTTP) and `websecure` (HTTPS). The Traefik
API listens on port 8080 inside that network. Dokploy mounts two things into Traefik: its static configuration
`traefik.yml` and the directory for dynamic configuration.

Run everything below on the Dokploy server, as a user that may run `docker`.

!!! danger "Read this first: a re-created Traefik container means 404 on every site"
    Until the catalog plugin is listed, the plugin is copied **into** the Traefik container (step 4). When Dokploy
    re-creates `dokploy-traefik` (for example when you change its web-server settings), the copy is gone. Traefik
    then cannot load the plugin, and **every router answers 404 - all your sites are down.**
    Keep the [recovery commands](#recovery-all-sites-404) at hand, and switch to the
    [catalog plugin](#preferred-catalog-plugin) once it is listed.

## 1. Get the files and detect the network

```sh
git clone https://github.com/zeeemughal/openwaf-traefik.git && cd openwaf-traefik/deploy
./detect-network.sh dokploy-network
echo 'OPENWAF_TRAEFIK_API=http://dokploy-traefik:8080' >> .env
```

`detect-network.sh` reads the subnet of `dokploy-network` and writes `TRAEFIK_NETWORK=dokploy-network` and
`REMOTEIP_INT_PROXY="10.0.1.0/24"` (your subnet) to `deploy/.env`. The engine trusts the visitor address in
`X-Real-Ip` only from these addresses.

??? info "Why this matters"
    With the default (`172.16.0.0/12`) every visitor on Dokploy would be logged as Traefik's own address, and IP
    lists would see that address too. `openwaf status` warns when the logs look like this.

The last line lets the backend find your sites (read-only) and send the test attack in step 6.

## 2. Start the engine and the backend

```sh
mkdir -p data/rules data/logs data/status data/backend
cp ../engine/rules/*.conf data/rules/          # the engine needs these three files to start
sudo chown -R 999:999 data                     # the user of the engine (Apache) and of the backend
docker compose --profile backend up -d --build
docker compose ps                              # openwaf-engine, openwaf-allow, openwaf-backend: running
```

The containers join `dokploy-network`, so Traefik reaches the engine as `openwaf-engine:8080`.
Nothing is published on the host.

## 3. Add the middleware (dynamic configuration)

Find the host directory Dokploy mounts as Traefik's dynamic configuration (the mount that is not `traefik.yml`):

```sh
docker inspect dokploy-traefik --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'
```

Copy [`deploy/dynamic/openwaf.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/dynamic/openwaf.yml)
there (use the `Source` path printed above):

```sh
sudo cp dynamic/openwaf.yml /etc/dokploy/traefik/dynamic/openwaf.yml
```

This only defines the middleware. Nothing uses it yet. `failOpen: false` (the default) answers `502` while the engine
is down; `true` keeps the sites online, unprotected.

## 4. Copy the plugin into the Traefik container

```sh
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker exec dokploy-traefik ls /plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin   # openwaf.go ...
```

Do this **before** step 5: once `traefik.yml` uses the middleware, a missing plugin means 404 on every site.

## 5. Turn it on (static configuration)

Edit `/etc/dokploy/traefik/traefik.yml` on the host and merge in
[`deploy/traefik-static.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/traefik-static.yml):

```yaml
experimental:
  localPlugins:
    openwaf:
      moduleName: github.com/zeeemughal/openwaf-traefik/plugin
entryPoints:
  web:
    # address etc. stay as they are
    http:
      middlewares:
        - openwaf@file
  websecure:
    # address, http.tls etc. stay as they are
    http:
      middlewares:
        - openwaf@file
```

Add the middleware to **both** `web` and `websecure`: Dokploy apps can be HTTP-only (no certificate), and an app with
HTTPS still has an HTTP router (the redirect). If `entryPoints.<name>.http` already has other keys, add `middlewares`
next to them. Then restart Traefik once:

```sh
docker restart dokploy-traefik
docker logs --tail 50 dokploy-traefik 2>&1 | grep -i -E 'plugin|error'   # no plugin errors
```

!!! tip "Undo"
    Remove the two `- openwaf@file` lines and restart Traefik. Your sites are back exactly as before.

## 6. Verify

```sh
docker exec openwaf-backend openwaf apply      # generate the rules from openwaf.yml and load them
docker exec openwaf-backend openwaf sites      # your apps, discovered from Traefik, with the mode of each
docker exec openwaf-backend openwaf test       # a fake attack through Traefik must be blocked (403)
docker exec openwaf-backend openwaf status     # engine reloaded, no WARNING about client addresses
```

`openwaf test` needs no arguments here: it sends the request to `http://dokploy-traefik` (the host of
`OPENWAF_TRAEFIK_API`, port 80) with the Host header of a discovered site in block mode. Use `--url` / `--host` (or
`OPENWAF_TEST_URL` / `OPENWAF_TEST_HOST`) for another target.

Open one of your sites in a browser, then run
`docker exec openwaf-backend openwaf logs --action all --hours 1`. The IP column must show **your** address, not one
from `10.0.1.0/24`. More checks: [Verify it works](verify.md).

**Next:** on a site with real visitors, start in monitor mode -
[Monitor first, then block](../guides/monitor-then-block.md). Optional web UI: [Web UI](../guides/web-ui.md).

## Per-app settings (labels) on Dokploy

Here the OpenWAF middleware is on the entrypoints. Traefik runs entrypoint middlewares before an app's own
middlewares, so an app's label settings (`traefik.http.middlewares.<name>.plugin.openwaf.mode=...`) are **not
applied**: the request is inspected once, by the entrypoint middleware. The plugin logs this and `openwaf sites`
shows the settings as ignored.

Tune single apps in `openwaf.yml` instead: `openwaf site set <host> --mode monitor`, exclusions, rate limits.
Label settings work only when an app's router has a settings-only instance in front of an inspecting one, its
entrypoint has no OpenWAF middleware, and (for relaxing settings) the inspecting middleware has the engine key. See
[Per-app settings](../guides/per-app-labels.md).

## Recovery: all sites 404

**Symptom:** after Dokploy re-created Traefik, every site answers 404, and `docker logs dokploy-traefik` shows
`Plugins are disabled because an error has occurred ... failed to open the plugin manifest
plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin/.traefik.yml`.

Copy the plugin back and restart:

```sh
cd openwaf-traefik/deploy
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker restart dokploy-traefik
docker exec openwaf-backend openwaf test
```

**Emergency without the plugin:** remove the two `- openwaf@file` lines from `traefik.yml` and restart Traefik. The
sites are back online, **unprotected**.

## Preferred: catalog plugin

Once `github.com/zeeemughal/traefik-openwaf` (v0.1.0) is listed in the Traefik plugin catalog, use it instead of the
local plugin. Traefik downloads it at start, so a re-created container keeps working (Traefik needs outbound access
to the catalog when it starts). In `traefik.yml`, replace the `localPlugins` block with:

```yaml
experimental:
  plugins:
    openwaf:
      moduleName: github.com/zeeemughal/traefik-openwaf
      version: v0.1.0
```

The entrypoints and the dynamic configuration stay the same (the middleware is still `plugin: openwaf:`). Restart
Traefik and run `openwaf test` again. The copied folder in `/plugins-local` is then no longer needed.

!!! note
    Per-app label settings need a catalog release with `engineKey` (after v0.1.0). With v0.1.0 they are ignored.
