# Installing on Dokploy

**Status: early development – not ready for production yet.** Try it on a test server first.

Dokploy runs Traefik v3 as the container `dokploy-traefik` on the Docker Swarm overlay network `dokploy-network`
(subnet e.g. `10.0.1.0/24`). Apps are routed on the entrypoint `web` (HTTP) and/or `websecure` (HTTPS); the Traefik
API listens on port 8080 inside the network. Dokploy mounts only two things into Traefik: its static configuration
`traefik.yml` and the directory with the dynamic configuration (file provider). Everything below runs on the Dokploy
server, as a user that may run `docker`.

> [!WARNING]
> **Until the catalog plugin is listed, a Traefik container that Dokploy re-creates loses the OpenWAF plugin, and
> then every router answers 404 - all your sites are down.** Dokploy re-creates `dokploy-traefik` for example when
> you change its web-server settings. The local plugin lives inside the container (step 4), not in the two mounts
> that survive a re-created container. Keep the [recovery](#recovery-all-sites-404)
> commands at hand, and switch to the [catalog plugin](#preferred-catalog-plugin) as soon as it is listed.

## 1. Get the files and detect the network

```sh
git clone https://github.com/zeeemughal/openwaf-traefik.git && cd openwaf-traefik/deploy
./detect-network.sh dokploy-network
```

`detect-network.sh` reads the subnet(s) of `dokploy-network` (`docker network inspect`) and writes
`TRAEFIK_NETWORK=dokploy-network` and `REMOTEIP_INT_PROXY="10.0.1.0/24"` (your subnet) to `deploy/.env`.
The engine trusts the visitor address in `X-Real-Ip` only from these addresses. With the default
(`172.16.0.0/12`) every visitor on Dokploy would be logged as Traefik's own address, and IP lists would see that
address too; `openwaf status` warns when the logs look like this.

For site discovery and the canary, add the Traefik API to the same file:

```sh
echo 'OPENWAF_TRAEFIK_API=http://dokploy-traefik:8080' >> .env
```

**Engine key.** Every app on `dokploy-network` can reach the engine, so the engine accepts only requests that carry
the engine key, which the plugin reads from a file. Dokploy mounts Traefik's dynamic configuration directory into
`dokploy-traefik` at the same path (`/etc/dokploy/traefik/dynamic`; check with the `docker inspect` command in step
3). Put the key in a subdirectory of it - the backend mounts only that subdirectory, never the directory with every
app's routes:

```sh
sudo mkdir -p /etc/dokploy/traefik/dynamic/openwaf
sudo chown 999:999 /etc/dokploy/traefik/dynamic/openwaf   # the backend (uid 999) writes the key file
sudo chmod 755 /etc/dokploy/traefik/dynamic/openwaf       # Traefik lists it (its file provider reads subdirectories)
echo 'OPENWAF_KEY_DIR=/etc/dokploy/traefik/dynamic/openwaf' >> .env
```

Who may edit Traefik files in Dokploy matters now: a file-provider middleware with `engineKeyFile` and its own
`wafUrl` would receive the key, and every app's routes are files in this directory - give that permission only to
people you would trust with the key.

Traefik's file provider loads only `.yml` / `.yaml` / `.toml` files, so the key file (`engine-key`) is not read as
configuration and never shows in Traefik's API (or the Dokploy dashboard's Traefik view).

## 2. Start the engine and the backend

```sh
mkdir -p data/rules data/logs data/status data/backend
cp ../engine/rules/*.conf data/rules/          # the engine needs these three files to start
sudo chown -R 999:999 data                     # uid/gid of the engine's Apache user and of the backend
docker compose --profile backend up -d --build
docker compose ps                              # openwaf-engine, openwaf-allow, openwaf-backend: running
docker exec openwaf-backend openwaf apply      # creates the engine key and loads the rules
ls -l /etc/dokploy/traefik/dynamic/openwaf     # engine-key, owned by 999, mode 0600
```

Until this first `openwaf apply`, the engine refuses every request (it has no key yet) - nothing uses it yet.

The containers join `dokploy-network` (from `TRAEFIK_NETWORK`), so Traefik reaches the engine as
`openwaf-engine:8080`. Nothing is published on the host.

Optional web UI: see [docs/ui.md](ui.md) (`--profile ui`; published on `127.0.0.1` only, reach it with an SSH
tunnel).

## 3. Dynamic configuration: the middleware

Copy [`deploy/dynamic/openwaf.yml`](../deploy/dynamic/openwaf.yml) into Traefik's dynamic configuration directory.
Check where Dokploy mounts it (the host path of the directory that is not `traefik.yml`):

```sh
docker inspect dokploy-traefik --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'
sudo cp dynamic/openwaf.yml /etc/dokploy/traefik/dynamic/openwaf.yml   # use the Source path printed above
# engineKeyFile: the key file as Traefik sees it (the Destination printed above + /openwaf/engine-key)
sudo sed -i 's|engineKeyFile: .*|engineKeyFile: /etc/dokploy/traefik/dynamic/openwaf/engine-key|' \
  /etc/dokploy/traefik/dynamic/openwaf.yml
docker exec dokploy-traefik test -r /etc/dokploy/traefik/dynamic/openwaf/engine-key && echo "Traefik can read the key"
```

Do not go on to step 5 before the last command prints `Traefik can read the key`: with a wrong path every site
answers 502 (the engine refuses requests without the key).

Its `engineKeyFile` is the key file as Traefik sees it: `/etc/dokploy/traefik/dynamic/openwaf/engine-key` (the same
path as on the host - if `docker inspect` shows another destination for the dynamic directory, use that one).
Never put the key itself into the dynamic configuration: Traefik's API shows it to every app on the network
(`openwaf status` warns if it finds the key there).

`failOpen: false` (the default) answers 502 while the engine is down or refuses the key; `true` keeps the sites
online, unprotected.

## 4. Copy the plugin into the Traefik container

```sh
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker exec dokploy-traefik ls /plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin   # openwaf.go ...
```

Do this **before** step 5: once `traefik.yml` uses the middleware, a missing plugin means 404 on every site.

## 5. Static configuration: plugin + both entrypoints

Edit `/etc/dokploy/traefik/traefik.yml` on the host and merge in [`deploy/traefik-static.yml`](../deploy/traefik-static.yml):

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

Add the middleware to **both** `web` and `websecure`: Dokploy apps can be HTTP-only (no domain certificate), and an
app with HTTPS still has an HTTP router (the redirect). If `entryPoints.<name>.http` already has other keys, add
`middlewares` next to them. Then restart Traefik once:

```sh
docker restart dokploy-traefik
docker logs --tail 50 dokploy-traefik 2>&1 | grep -i -E 'plugin|error'   # no plugin errors
```

## 6. Verify

```sh
docker exec openwaf-backend openwaf sites      # your apps, discovered from Traefik, with the mode of each
docker exec openwaf-backend openwaf test       # canary: a fake attack through Traefik must be blocked (403)
docker exec openwaf-backend openwaf status     # engine reloaded, engine key: set, no WARNING
docker logs dokploy-traefik 2>&1 | grep 'engine authentication failed'   # nothing: the plugin's key is accepted
docker exec openwaf-backend openwaf mcp-check  # optional: the MCP server for AI assistants works
```

`openwaf test` needs no arguments here: it sends the request to `http://dokploy-traefik` (the host of
`OPENWAF_TRAEFIK_API`, port 80) with the Host header of a discovered site in block mode. Use
`--url` / `--host` (or `OPENWAF_TEST_URL` / `OPENWAF_TEST_HOST`) for another target.
Open one of your sites in a browser and check `openwaf logs --action all --hours 1`: the IP column must show your
address, not one from `10.0.1.0/24`.

Start carefully: `openwaf mode set monitor` logs attacks without blocking them; switch single sites to block with
`openwaf site set <host> --mode block`, or everything with `openwaf mode set block` once the logs look clean.

## Per-app settings (labels) on Dokploy

Here the OpenWAF middleware is on the entrypoints, and Traefik runs entrypoint middlewares before an app's own
middlewares: an app's label settings (`traefik.http.middlewares.<name>.plugin.openwaf.mode=...`) are **not applied**
(the request is inspected once, by the entrypoint middleware; the plugin logs it and `openwaf sites` shows it as
ignored). Tune single apps in `openwaf.yml` instead: `openwaf site set <host> --mode monitor`, exclusions, rate
limits. Label settings work when an app's router has a settings-only instance in front of an inspecting one and its
entrypoint has no OpenWAF middleware; the inspecting middleware must be `openwaf@file` (or another file-provider
middleware with `engineKeyFile`): the plugin refuses `engineKeyFile` on middlewares from Docker labels, so an app
cannot send the key to a server of its own (see [configuration](configuration.md#engine-key)).

## Rotating the engine key

```sh
docker exec openwaf-backend openwaf key --rotate
```

The engine accepts the new and the previous key, the new key file replaces the old one (Traefik's plugin re-reads it
within 2 s, no restart), and the previous key is dropped after 5 minutes (`OPENWAF_KEY_ROTATION_GRACE`) by the
backend. No request fails. Rotate when the key may have leaked (e.g. it was pasted into the dynamic configuration).

## False positives: exclusions (example: a database UI)

Database tools such as dbgate send SQL in their requests - exactly what the SQL injection rules block. Find the
blocked request and let `explain` print the narrowest exclusion:

```sh
docker exec openwaf-backend openwaf logs --site db.example.com --action blocked
docker exec openwaf-backend openwaf explain <unique id from the list>
```

```
if this request was legitimate (a false positive), the narrowest exclusions that let it through:
  openwaf exclusion add --rule tag:attack-sqli --site db.example.com --path /sessions/execute-query --match exact --target ARGS:sql
```

```sh
docker exec openwaf-backend openwaf exclusion add --rule tag:attack-sqli --site db.example.com \
  --path /sessions/execute-query --match exact --target ARGS:sql
```

This switches the SQL injection rules off only for the `sql` field, only on that exact path of that site; every
other field and path stays protected. Take the target name from `explain`: ModSecurity names a JSON body field
`ARGS:<key>` (nested: `ARGS:query.sql`), **not** `ARGS:json.sql`. A wrong name excludes nothing - `exclusion add`
warns when the target never matched in the recent events of that site and path. A database UI is also a good
candidate for an IP access rule (`access_rules`, only your office) instead of, or in addition to, an exclusion.

## Recovery: all sites 404

Symptom: after Dokploy re-created Traefik, every site answers 404, and `docker logs dokploy-traefik` shows
`Plugins are disabled because an error has occurred ... failed to open the plugin manifest
plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin/.traefik.yml`. Copy the plugin back and restart:

```sh
cd openwaf-traefik/deploy
docker exec dokploy-traefik mkdir -p /plugins-local/src/github.com/zeeemughal/openwaf-traefik
docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
docker restart dokploy-traefik
docker exec openwaf-backend openwaf test
```

Emergency without the plugin: remove the two `- openwaf@file` lines from `traefik.yml` and restart Traefik - the
sites are back online, **unprotected**.

## Preferred: catalog plugin

Once `github.com/zeeemughal/traefik-openwaf` v0.2.0 (the first release with `engineKeyFile`) is listed in the Traefik
plugin catalog, use it instead of the local plugin - v0.1.0 sends no engine key, so the engine refuses all its
requests and every site answers 511: Traefik downloads it at start, so a re-created container keeps working (Traefik needs outbound access
to the catalog when it starts). In `traefik.yml`, replace the `localPlugins` block with:

```yaml
experimental:
  plugins:
    openwaf:
      moduleName: github.com/zeeemughal/traefik-openwaf
      version: v0.2.0
```

The entrypoints and the dynamic configuration stay the same (the middleware is still `plugin: openwaf:`). Restart
Traefik and run `openwaf test` again; the copied folder in `/plugins-local` is then no longer needed.
