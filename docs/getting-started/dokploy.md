# Quick start - Dokploy

Dokploy runs Traefik v3 as the container `dokploy-traefik` on the Docker Swarm network `dokploy-network`
(subnet e.g. `10.0.1.0/24`). Apps are routed on the entrypoints `web` (HTTP) and `websecure` (HTTPS). Dokploy
mounts two things into Traefik: its static configuration `traefik.yml` and the directory for dynamic configuration
(`/etc/dokploy/traefik/dynamic`).

Run everything below on the Dokploy server, as a user that may run `docker` (and `sudo`).

!!! danger "Read this first: if Traefik cannot load the plugin, every site answers 404"
    Once the entrypoints use the OpenWAF middleware (step 6), a plugin Traefik cannot load makes **every router
    answer 404 - all your sites are down.** With the catalog plugin (the default below) that happens when Traefik
    cannot download it at start (no outbound access, a wrong version). With the
    [local plugin](#fallback-local-plugin) it happens whenever Dokploy re-creates `dokploy-traefik` (for example when
    you change its web-server settings): the copy inside the container is gone. Keep the
    [recovery commands](#recovery-all-sites-404) at hand.

!!! warning "Before you start"
    Read [Known limitations](../limitations.md). In short: request bodies over 128 KiB are refused in block mode
    at the default limits, so **do not put OpenWAF in front of a WordPress site you edit** without raising the
    [limits](../guides/body-limits.md) for its editor paths.

## 1. Get the files and detect the network

```sh
git clone --branch v0.1.5 https://github.com/zeeemughal/openwaf-traefik.git && cd openwaf-traefik/deploy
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
    echo 'OPENWAF_TRAEFIK_API=http://dokploy-traefik:8080' | sudo tee -a .env
    ```

    !!! warning
        The insecure API has no login: **every app on `dokploy-network` can read it**, including your whole
        Traefik configuration (the engine key is not in it - it stays in a file). Without the API everything still
        works: give `openwaf test` a target with `--url` and `--host`.

## 2. Make a folder for the engine key

Every app on `dokploy-network` can reach the engine, so the engine only answers requests that carry a secret
[engine key](../guides/engine-key.md). The backend writes the key into a folder that Traefik can read too - a
subfolder of Traefik's dynamic configuration directory:

```sh
sudo mkdir -p /etc/dokploy/traefik/dynamic/openwaf
sudo chown 999:999 /etc/dokploy/traefik/dynamic/openwaf   # the backend (uid 999) writes the key file
sudo chmod 755 /etc/dokploy/traefik/dynamic/openwaf       # Traefik must be able to list it
echo 'OPENWAF_KEY_DIR=/etc/dokploy/traefik/dynamic/openwaf' | sudo tee -a .env
```

The backend mounts only this folder, never the directory with every app's routes. Traefik loads only `.yml` /
`.yaml` / `.toml` files, so the key file (`engine-key`) is never read as configuration and never shows in Traefik's
API or the Dokploy dashboard.

!!! note "Who may edit Traefik files in Dokploy"
    Every app's routes are files in this directory. A user who may edit them could add a middleware that sends the
    key to a server of their own: give that permission only to people you would trust with the key.

## 3. Start the engine and the backend

```sh
mkdir -p data/rules data/logs data/status data/backend
cp ../engine/rules/* data/rules/              # the engine needs these files to start
sudo chown -R 999:999 data                     # the user of the engine (Apache) and of the backend
docker compose --profile backend up -d         # pulls ghcr.io/zeeemughal/openwaf-backend:0.1.5
docker compose ps                              # services openwaf-engine, openwaf-allow, openwaf-backend: running
docker exec openwaf-backend openwaf apply      # creates the engine key and loads the rules
ls -l /etc/dokploy/traefik/dynamic/openwaf     # engine-key, owned by 999, mode 0600 (-rw-------)
```

Until this first `openwaf apply`, the engine refuses every request (it has no key yet) - nothing uses it yet.
The containers join `dokploy-network`, so Traefik reaches the engine as `openwaf-engine:8080`. Nothing is published
on the host.

??? info "Build the images from source instead"
    `docker compose -f docker-compose.yml -f docker-compose.build.yml --profile backend up -d --build` builds the
    backend (and with `--profile ui` the web UI) from this checkout instead of pulling the released images.

## 4. Start in monitor mode (servers with real visitors)

The WAF blocks by default. On a Dokploy server with real visitors, switch to **monitor** mode before Traefik uses
it: attacks are then logged, not blocked, and a false positive cannot lock out a real user.

```sh
docker exec openwaf-backend openwaf mode set monitor   # log only; skip this on a test server
```

!!! warning "Still enforced in monitor mode"
    - `block_direct_ip` (on by default) refuses requests whose Host is an IP address or missing. Uptime monitors or
      health checks that call `http://<server IP>/` get `403`: give them a host name, or see
      [Requests to the bare IP address](../guides/ip-lists.md#requests-to-the-bare-ip-address).
    - Body size and field limits are only logged in monitor mode - except a multipart body whose non-file part is
      above the engine's ceiling, which still gets `413` ([Body size and field limits](../guides/body-limits.md)).

Later, when the logs look clean: [Monitor first, then block](../guides/monitor-then-block.md).

## 5. Add the middleware (dynamic configuration)

Check where Dokploy mounts Traefik's dynamic configuration directory (the mount that is not `traefik.yml`):

```sh
docker inspect dokploy-traefik --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'
```

Usually it is `/etc/dokploy/traefik/dynamic -> /etc/dokploy/traefik/dynamic` (the same path inside Traefik). Copy
[`deploy/dynamic/openwaf.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.5/deploy/dynamic/openwaf.yml)
there, point `engineKeyFile` to the key as Traefik sees it, and check that Traefik can read it:

```sh
sudo cp dynamic/openwaf.yml /etc/dokploy/traefik/dynamic/openwaf.yml
sudo sed -i 's|engineKeyFile: .*|engineKeyFile: /etc/dokploy/traefik/dynamic/openwaf/engine-key|' \
  /etc/dokploy/traefik/dynamic/openwaf.yml
docker exec dokploy-traefik test -r /etc/dokploy/traefik/dynamic/openwaf/engine-key && echo "Traefik can read the key"
```

**Do not go on before the last command prints `Traefik can read the key`.** With a wrong path, every site answers
`502` later (the engine refuses requests without the key). If `docker inspect` showed another destination, use that
path in `engineKeyFile` instead.

This only defines the middleware. Nothing uses it yet. `failOpen: false` (the default) answers `502` while the engine
is down or refuses the key; `true` keeps the sites online, unprotected.

## 6. Turn it on (static configuration)

Traefik downloads the plugin from the Traefik plugin catalog (`github.com/zeeemughal/traefik-openwaf`, version
**v0.2.0** - the catalog plugin v0.1.0 sends no engine key and does not work with OpenWAF 0.1.0 and later). Nothing is copied
into the container, so a re-created `dokploy-traefik` keeps working; Traefik needs outbound access to the catalog
when it starts.

Edit `/etc/dokploy/traefik/traefik.yml` on the host and merge in:

```yaml
experimental:
  plugins:
    openwaf:
      moduleName: github.com/zeeemughal/traefik-openwaf
      version: v0.2.0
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
next to them. The middleware in the dynamic `openwaf.yml` (step 5) is `plugin: openwaf:` for both the catalog and the
local plugin. Then restart Traefik once. This takes all sites offline for a few seconds, and **if the plugin cannot
be loaded, every site answers 404** - keep the undo below at hand:

```sh
docker restart dokploy-traefik
docker logs --tail 50 dokploy-traefik 2>&1 | grep -i -E 'plugin|error' | grep -v 'acme-http@internal'   # empty output is good
docker exec dokploy-traefik cat /plugins-storage/archives/state.json      # names traefik-openwaf v0.2.0
```

Coming from the local plugin? See [Switch from the local plugin to the catalog](#switch-from-the-local-plugin-to-the-catalog).

The second `grep` hides the one `ERR` line that is expected at every Traefik start and harmless: `middleware
"openwaf@file" does not exist` for `routerName=acme-http@internal` (Traefik's internal router starts before the file
provider has loaded). Anything else it prints is a problem: see [Recovery](#recovery-all-sites-404).

!!! tip "Undo"
    Take the middleware off both entrypoints - remove `middlewares:` with its `- openwaf@file` line, and `http:` if
    it is then empty ([exact edit](turn-off.md#take-the-middleware-off-the-entrypoints)); an `http:` holding only an empty `middlewares:` makes Traefik crash-loop - and restart Traefik: your
    sites are back without the WAF. To remove it completely, also delete the `plugins` block and the dynamic
    `openwaf.yml`.

## 7. Verify

The test attack must be blocked, so it needs a site in **block** mode. In monitor mode (step 4), put one app you can
test with (a staging app) in block mode first:

```sh
docker exec openwaf-backend openwaf site set staging.example.com --mode block   # only in monitor mode
docker exec openwaf-backend openwaf test --url http://dokploy-traefik --host staging.example.com
docker exec openwaf-backend openwaf status     # engine key: set, engine auth: enforced, no WARNING
docker exec openwaf-backend openwaf sites      # with OPENWAF_TRAEFIK_API: your apps and the mode of each
docker logs dokploy-traefik 2>&1 | grep 'engine authentication failed'   # nothing: the plugin's key is accepted
```

With `OPENWAF_TRAEFIK_API`, `openwaf test` needs no arguments: it sends the request to `http://dokploy-traefik` (port
80) with the Host header of a discovered site in block mode. To set a default target, see `OPENWAF_TEST_URL` /
`OPENWAF_TEST_HOST` in [environment variables](../reference/environment.md#set-backend-variables).

Open one of your sites in a browser, then run
`docker exec openwaf-backend openwaf logs --action all --hours 1`. The IP column must show **your** address, not one
from `10.0.1.0/24`. More checks: [Verify it works](verify.md).

**Next:** watch the logs, fix false positives, and when the logs look clean, switch to block -
[Monitor first, then block](../guides/monitor-then-block.md). Optional web UI: [Web UI](../guides/web-ui.md).

## Rotating the engine key

```sh
docker exec openwaf-backend openwaf key --rotate
```

The engine accepts the new and the previous key, the new key file replaces the old one (the plugin re-reads it
within 2 s, no restart), and the previous key is dropped after 5 minutes (`OPENWAF_KEY_ROTATION_GRACE`). No request
fails. Rotate when the key may have leaked. More: [Engine key](../guides/engine-key.md).

## Per-app settings (labels) on Dokploy

Here the OpenWAF middleware is on the entrypoints. Traefik runs entrypoint middlewares before an app's own
middlewares, so an app's label settings (`traefik.http.middlewares.<name>.plugin.openwaf.mode=...`) are **not
applied**: the request is inspected once, by the entrypoint middleware. The plugin logs this and `openwaf sites`
shows the settings as ignored.

Tune single apps in `openwaf.yml` instead: `openwaf site set <host> --mode monitor`, exclusions, rate limits.
Label settings work only when an app's router has a settings-only instance in front of an inspecting one, its
entrypoint has no OpenWAF middleware, and the inspecting middleware is `openwaf@file` (labels cannot carry
`engineKeyFile`). See [Per-app settings](../guides/per-app-labels.md).

## Fallback: local plugin

If the server cannot reach the plugin catalog, load the plugin from this repository instead. Copy it **into** the
Traefik container before you change `traefik.yml`:

```sh
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker exec dokploy-traefik ls /plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin   # openwaf.go ...
```

In step 6 use this block instead of `experimental.plugins` (see
[`deploy/traefik-static.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.5/deploy/traefik-static.yml)):

```yaml
experimental:
  localPlugins:
    openwaf:
      moduleName: github.com/zeeemughal/openwaf-traefik/plugin
```

!!! warning "The copy is lost when Dokploy re-creates Traefik"
    Dokploy re-creates `dokploy-traefik` for example when you change its web-server settings. The copied folder is
    then gone, Traefik disables **all** plugins, and every site answers 404 - see the recovery below. To remove the
    WAF for good, delete the `localPlugins` block too: an entry whose folder is missing disables every plugin.

## Switch from the local plugin to the catalog

An install that uses the [local plugin](#fallback-local-plugin) moves to the catalog plugin v0.2.0 like this:

1. Check that the server can reach the catalog (Traefik downloads the plugin when it starts).
2. In `/etc/dokploy/traefik/traefik.yml`, **replace** the `localPlugins` block with the `plugins` block of
   [step 6](#6-turn-it-on-static-configuration) - do not keep both. The entrypoints and the dynamic `openwaf.yml`
   stay as they are.
3. Restart and check:

    ```sh
    docker restart dokploy-traefik
    docker logs --tail 50 dokploy-traefik 2>&1 | grep -i -E 'plugin|error' | grep -v 'acme-http@internal'   # empty output is good
    docker exec dokploy-traefik cat /plugins-storage/archives/state.json      # names traefik-openwaf v0.2.0
    docker exec openwaf-backend openwaf test
    ```

4. Remove the copied folder, which is no longer used:
   `docker exec dokploy-traefik rm -rf /plugins-local/src/github.com/zeeemughal/openwaf-traefik`.

## Recovery: all sites 404

**Catalog plugin:** `docker logs dokploy-traefik` shows that the plugin could not be downloaded. Check the server's
outbound access and the `moduleName` / `version` in `traefik.yml`, then `docker restart dokploy-traefik`.

**Local plugin:** after Dokploy re-created Traefik, every site answers 404, and `docker logs dokploy-traefik` shows
`Plugins are disabled because an error has occurred ... failed to open the plugin manifest
plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin/.traefik.yml`. Copy the plugin back and restart:

```sh
cd openwaf-traefik/deploy
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker restart dokploy-traefik
docker exec openwaf-backend openwaf test
```

**Emergency without the plugin:** take the middleware off both entrypoints ([exact edit](turn-off.md#take-the-middleware-off-the-entrypoints) - remove the
emptied `middlewares:` and `http:` keys too) **and** remove the `plugins` (or `localPlugins`) block from `traefik.yml`, then
restart Traefik. The sites are back online, **unprotected**.
