# Quick start - Dokploy

Dokploy runs Traefik v3 as the container `dokploy-traefik` on the Docker Swarm network `dokploy-network`
(subnet e.g. `10.0.1.0/24`). Apps are routed on the entrypoints `web` (HTTP) and `websecure` (HTTPS). Dokploy
mounts two things into Traefik: its static configuration `traefik.yml` and the directory for dynamic configuration.

Run everything below on the Dokploy server, as a user that may run `docker`.

!!! danger "Read this first: a re-created Traefik container means 404 on every site"
    Today the plugin is copied **into** the Traefik container (step 5). When Dokploy
    re-creates `dokploy-traefik` (for example when you change its web-server settings), the copy is gone. Traefik
    then cannot load the plugin, and **every router answers 404 - all your sites are down.**
    Keep the [recovery commands](#recovery-all-sites-404) at hand. A [catalog plugin](#later-catalog-plugin) that
    Traefik downloads itself will fix this once a release with all protections is out.

## 1. Get the files and detect the network

```sh
git clone https://github.com/zeeemughal/openwaf-traefik.git && cd openwaf-traefik/deploy
./detect-network.sh dokploy-network
```

`detect-network.sh` reads the subnet of `dokploy-network` and writes `TRAEFIK_NETWORK=dokploy-network` and
`REMOTEIP_INT_PROXY="10.0.1.0/24"` (your subnet) to `deploy/.env`. The engine trusts the visitor address in
`X-Real-Ip` only from these addresses.

??? info "Why this matters"
    With the default (`172.16.0.0/12`) every visitor on Dokploy would be logged as Traefik's own address, and IP
    lists would see that address too. `openwaf status` warns when the logs look like this.

??? info "Optional: let the backend find your sites (Traefik API)"
    With `OPENWAF_TRAEFIK_API` the backend lists your apps (`openwaf sites`) and picks a site for the test attack by
    itself. It needs Traefik's API on port 8080 inside `dokploy-network`. Check whether your Dokploy has it on:

    ```sh
    grep -n -A2 '^api' /etc/dokploy/traefik/traefik.yml     # insecure: true = the API listens on :8080
    ```

    If it does:

    ```sh
    echo 'OPENWAF_TRAEFIK_API=http://dokploy-traefik:8080' >> .env
    ```

    !!! warning
        The insecure API has no login: **every app on `dokploy-network` can read it**, including your whole
        Traefik configuration and the OpenWAF middleware (with `engineKey`, if you set one). Without the API
        everything still works: give `openwaf test` a target with `--url` and `--host`.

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

## 3. Start in monitor mode (servers with real visitors)

The WAF blocks by default. On a Dokploy server with real visitors, switch to **monitor** mode before Traefik uses
it: attacks are then logged, not blocked, and a false positive cannot lock out a real user.

```sh
docker exec openwaf-backend openwaf apply              # generate the rules and load them
docker exec openwaf-backend openwaf mode set monitor   # log only; skip this on a test server
```

!!! warning "Still enforced in monitor mode: requests to the bare IP address"
    `block_direct_ip` (on by default) refuses requests whose Host is an IP address or missing, also in monitor
    mode. Uptime monitors or health checks that call `http://<server IP>/` get `403`: give them a host name, or see
    [Requests to the bare IP address](../guides/ip-lists.md#requests-to-the-bare-ip-address).

Later, when the logs look clean: [Monitor first, then block](../guides/monitor-then-block.md).

## 4. Add the middleware (dynamic configuration)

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

## 5. Copy the plugin into the Traefik container

```sh
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker exec dokploy-traefik ls /plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin   # openwaf.go ...
```

Do this **before** step 6: once `traefik.yml` uses the middleware, a missing plugin means 404 on every site.

## 6. Turn it on (static configuration)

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
next to them. Then restart Traefik once. This takes all sites offline for a few seconds, and **if the plugin cannot
be loaded, every site answers 404** - keep the undo below at hand:

```sh
docker restart dokploy-traefik
docker logs --tail 50 dokploy-traefik 2>&1 | grep -i -E 'plugin|error'   # no plugin errors
```

!!! tip "Undo"
    Remove the two `- openwaf@file` lines and restart Traefik: your sites are back without the WAF. To remove it
    completely, also delete the `localPlugins` block and the dynamic `openwaf.yml` - a `localPlugins` entry whose
    folder is missing (after Dokploy re-creates Traefik) disables **all** Traefik plugins.

## 7. Verify

The test attack must be blocked, so it needs a site in **block** mode. In monitor mode (step 3), put one app you can
test with (a staging app) in block mode first:

```sh
docker exec openwaf-backend openwaf site set staging.example.com --mode block   # only in monitor mode
docker exec openwaf-backend openwaf test --url http://dokploy-traefik --host staging.example.com
docker exec openwaf-backend openwaf status     # engine reloaded, no WARNING about client addresses
docker exec openwaf-backend openwaf sites      # with OPENWAF_TRAEFIK_API: your apps and the mode of each
```

With `OPENWAF_TRAEFIK_API`, `openwaf test` needs no arguments: it sends the request to `http://dokploy-traefik` (port
80) with the Host header of a discovered site in block mode. To set a default target, see `OPENWAF_TEST_URL` /
`OPENWAF_TEST_HOST` in [environment variables](../reference/environment.md#set-backend-variables).

Open one of your sites in a browser, then run
`docker exec openwaf-backend openwaf logs --action all --hours 1`. The IP column must show **your** address, not one
from `10.0.1.0/24`. More checks: [Verify it works](verify.md).

**Next:** watch the logs, fix false positives, and when the logs look clean, switch to block -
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

**Emergency without the plugin:** remove the two `- openwaf@file` lines **and** the `localPlugins` block from
`traefik.yml` and restart Traefik. The sites are back online, **unprotected**. (With only the middleware lines
removed, Traefik still cannot load the missing plugin and disables all plugins, so other plugin middlewares fail.)

## Later: catalog plugin

The plugin is also published for the Traefik plugin catalog as `github.com/zeeemughal/traefik-openwaf`. Traefik
downloads a catalog plugin at start, so a re-created container keeps working (Traefik needs outbound access to the
catalog when it starts).

!!! warning "Not recommended yet: v0.1.0 lacks protections of the local plugin"
    The only release, **v0.1.0**, is older than the plugin in this repository:

    - it does **not** remove `X-OpenWAF-*` headers sent by clients;
    - it has no `settingsOnly`, `mode`, `paranoia`, `excludeRules` or `engineKey` options (no per-app settings);
    - its `skipStaticFiles` only looks at the extension of the last path segment, so paths like
      `/wp-login.php/x.css`, `/api/x;.js` or encoded paths would skip the WAF. **Do not use `skipStaticFiles` with
      v0.1.0.**

    Use the local plugin until a newer catalog release is out.

When a newer release is out, replace the `localPlugins` block in `traefik.yml` with (use the newer version):

```yaml
experimental:
  plugins:
    openwaf:
      moduleName: github.com/zeeemughal/traefik-openwaf
      version: v0.1.0
```

The entrypoints and the dynamic configuration stay the same (the middleware is still `plugin: openwaf:`). Restart
Traefik and run `openwaf test` again. The copied folder in `/plugins-local` is then no longer needed.
