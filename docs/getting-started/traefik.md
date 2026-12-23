# Quick start - plain Traefik

For Traefik running in Docker Compose. You add three things to your Traefik: the plugin folder, the middleware
file, and one line per entrypoint.

The example uses these folders. Change the paths if yours differ:

```
/opt/openwaf-traefik/   this repository (the engine, backend and plugin)
/opt/traefik/           your Traefik docker-compose.yml
```

Trying it on a laptop? Use folders in your home directory instead - see [Try it on a laptop](#try-it-on-a-laptop).

!!! warning "Before you start"
    Read [Known limitations](../limitations.md). In short: request bodies over 128 KiB are refused in block mode
    at the default limits, so **do not put OpenWAF in front of a WordPress site you edit** without raising the
    [limits](../guides/body-limits.md) for its editor paths.

## 1. Get the files

```sh
sudo git clone --branch v0.1.5 https://github.com/zeeemughal/openwaf-traefik.git /opt/openwaf-traefik
sudo chown -R "$USER" /opt/openwaf-traefik
cd /opt/openwaf-traefik/deploy
```

## 2. Pick the Docker network

The engine must be on the same Docker network as Traefik. If you do not have a shared network yet, create one:

```sh
docker network create traefik      # skip if Traefik already has a network for its apps
./detect-network.sh traefik        # or: ./detect-network.sh <your network>
```

`detect-network.sh` writes the network name and its subnet to `deploy/.env`. The engine needs the subnet to see the
real visitor address (from `X-Real-Ip`), not Traefik's.

??? info "Optional: let the backend find your sites (Traefik API)"
    With `OPENWAF_TRAEFIK_API` the backend lists your sites (`openwaf sites`) and picks a site for the test attack by
    itself. It needs Traefik's API on port 8080 inside the network (`--api.insecure=true`, step 6):

    ```sh
    echo 'OPENWAF_TRAEFIK_API=http://traefik:8080' | sudo tee -a .env   # traefik = the name of your Traefik service
    ```

    !!! warning
        The insecure API has no login. **Every container on that network can read it**, including your whole
        Traefik configuration (the engine key is not in it - it stays in a file). Never publish port 8080.
        Without the API everything still works: give `openwaf test` a target with `--url` and `--host`.

## 3. Make Traefik's dynamic folder and the engine key folder

Every container on Traefik's network can reach the engine, so the engine only answers requests that carry a secret
[engine key](../guides/engine-key.md). The backend writes the key into a subfolder of Traefik's dynamic configuration
directory, where Traefik can read it too:

```sh
sudo mkdir -p /opt/traefik/dynamic/openwaf
sudo chown 999:999 /opt/traefik/dynamic/openwaf   # the backend (uid 999) writes the key file
sudo chmod 755 /opt/traefik/dynamic/openwaf       # Traefik must be able to list it
echo 'OPENWAF_KEY_DIR=/opt/traefik/dynamic/openwaf' | sudo tee -a .env
```

The backend mounts only this subfolder. Traefik loads only `.yml` / `.yaml` / `.toml` files, so the key file
(`engine-key`) is never read as configuration and never shows in Traefik's API.

## 4. Start the engine and the backend

```sh
mkdir -p data/rules data/logs data/status data/backend
cp ../engine/rules/* data/rules/              # the engine needs these files to start
sudo chown -R 999:999 data                     # the user of the engine (Apache) and of the backend
docker compose --profile backend up -d         # pulls ghcr.io/zeeemughal/openwaf-backend:0.1.5
docker compose ps                              # services openwaf-engine, openwaf-allow, openwaf-backend: running
docker exec openwaf-backend openwaf apply      # creates the engine key and loads the rules
ls -l /opt/traefik/dynamic/openwaf             # engine-key, owned by 999, mode 0600 (-rw-------)
```

Until this first `openwaf apply`, the engine refuses every request (it has no key yet) - nothing uses it yet.
Nothing is published on the host. Traefik reaches the engine as `openwaf-engine:8080`.

??? info "Build the images from source instead"
    `docker compose -f docker-compose.yml -f docker-compose.build.yml --profile backend up -d --build` builds the
    backend (and with `--profile ui` the web UI) from this checkout instead of pulling the released images.

## 5. Start in monitor mode (servers with real visitors)

The WAF blocks by default. On a server with real visitors, switch to **monitor** mode before Traefik uses it:
attacks are then logged, not blocked, and a false positive cannot lock out a real user.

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

## 6. Add OpenWAF to Traefik

First give Traefik its own copy of the middleware file (you will edit it later, e.g. for `failOpen`; a copy keeps
`git pull` in the repository clean), and point `engineKeyFile` to the key **as the Traefik container sees it**
(`/opt/traefik/dynamic` is mounted at `/dynamic` below):

```sh
sudo cp /opt/openwaf-traefik/deploy/dynamic/openwaf.yml /opt/traefik/dynamic/openwaf.yml
sudo sed -i 's|engineKeyFile: .*|engineKeyFile: /dynamic/openwaf/engine-key|' /opt/traefik/dynamic/openwaf.yml
```

Then add the marked lines to your Traefik service and keep everything else:

```yaml title="/opt/traefik/docker-compose.yml" hl_lines="7 9 10 15 16"
services:
  traefik:
    image: traefik:v3.8.3
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --providers.file.directory=/dynamic
      - --entrypoints.web.address=:80
      - --entrypoints.web.http.middlewares=openwaf@file
      - --experimental.localplugins.openwaf.modulename=github.com/zeeemughal/openwaf-traefik/plugin
      # - --api.insecure=true     # optional, see "Traefik API" in step 2
    ports: ["80:80"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /opt/traefik/dynamic:/dynamic:ro
      - /opt/openwaf-traefik/plugin:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin:ro
    networks: [traefik]
networks:
  traefik:
    external: true
```

What each part does:

| Line | Why |
|---|---|
| `--providers.file.directory=/dynamic` + the `/opt/traefik/dynamic` volume | Loads the middleware `openwaf` from your copy of [`deploy/dynamic/openwaf.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.5/deploy/dynamic/openwaf.yml). If you already have a dynamic directory, copy the file there instead. |
| `--experimental.localplugins...` + the `plugin` volume | Loads the plugin from disk. Traefik never downloads it, so it works offline. Prefer the plugin catalog? See the tip below. |
| `--entrypoints.web.http.middlewares=openwaf@file` | Turns the WAF on for **every** router on `web`. |
| `networks: [traefik]` | Only if Traefik is not on that network yet. If Traefik is on several networks, you may also need `--providers.docker.network=traefik` so it reaches your apps on the right one. |

!!! tip "HTTPS"
    If you have a `websecure` entrypoint, protect it too:
    `--entrypoints.websecure.http.middlewares=openwaf@file`. HTTP-to-HTTPS redirect routers live on `web`, so keep
    both. Using a `traefik.yml` file instead of flags? Merge in
    [`deploy/traefik-static.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.5/deploy/traefik-static.yml).

!!! tip "Or: the catalog plugin"
    Instead of the `localplugins` flag and the `plugin` volume, Traefik can download the plugin from the plugin
    catalog at start (it needs outbound access then):
    `--experimental.plugins.openwaf.modulename=github.com/zeeemughal/traefik-openwaf` and
    `--experimental.plugins.openwaf.version=v0.2.0`. Use v0.2.0: the catalog plugin v0.1.0 sends no engine key and
    does not work with OpenWAF 0.1.0 and later. The middleware file stays the same. After the restart below, check that
    Traefik downloaded it:

    ```sh
    docker compose exec traefik ls /plugins-storage/archives/github.com/zeeemughal/traefik-openwaf   # v0.2.0.zip
    ```

Re-create Traefik so it picks up the new flags and volumes. This restarts Traefik: a few seconds without traffic,
and **if the plugin cannot be loaded, every site answers 404** - keep the undo below at hand.

```sh
cd /opt/traefik && docker compose up -d
docker compose logs --tail 50 traefik 2>&1 | grep -i -E 'plugin|error' | grep -v 'acme-http@internal'   # empty output is good
docker compose exec traefik test -r /dynamic/openwaf/engine-key && echo "Traefik can read the key"
```

The `grep` printing nothing is the good result: Traefik logs nothing when the plugin loads. The second `grep` hides
the one harmless line Traefik logs at every start with ACME (Let's Encrypt), `ERR middleware "openwaf@file" does
not exist` for `routerName=acme-http@internal` ([why](../operations/troubleshooting.md#every-site-answers-404)). The
real proof is the test attack in step 7.

If the last command does not print `Traefik can read the key`, every site answers `502` (the engine refuses requests
without the key): check the folder's owner and mode (step 3) and the `engineKeyFile` path.

!!! tip "Undo"
    Remove the `--entrypoints.*.http.middlewares=openwaf@file` lines and run `docker compose up -d` again.

## 7. Verify

The test attack must be blocked, so it needs a site in **block** mode.

=== "Block mode (test server)"

    ```sh
    docker exec openwaf-backend openwaf test --url http://traefik --host shop.example.com
    ```

=== "Monitor mode (step 5)"

    Put one site you can test with (a staging site, or the `whoami` app below) in block mode, then test it:

    ```sh
    docker exec openwaf-backend openwaf site set shop.example.com --mode block
    docker exec openwaf-backend openwaf test --url http://traefik --host shop.example.com
    ```

Expected (with your host):

```
PASS: attack blocked - protection is on (http://traefik with Host shop.example.com (from argument, mode block))
```

`--url` is Traefik as the backend reaches it (the service name). With `OPENWAF_TRAEFIK_API` set, both are optional.

```sh
docker exec openwaf-backend openwaf status     # engine key: set, engine auth: enforced, no WARNING
```

More checks: [Verify it works](verify.md).

## Try it on a laptop

Docker Desktop (Mac, Windows) only shares your home folder with containers by default, so `/opt/...` mounts fail
with "mounts denied". Use home folders instead:

```sh
git clone --branch v0.1.5 https://github.com/zeeemughal/openwaf-traefik.git ~/openwaf-traefik
mkdir -p ~/traefik/dynamic/openwaf
cd ~/openwaf-traefik/deploy
```

Then follow steps 2-7 with `~/openwaf-traefik` instead of `/opt/openwaf-traefik` and `~/traefik` instead of
`/opt/traefik` (`OPENWAF_KEY_DIR=$HOME/traefik/dynamic/openwaf` with your real home path; in the compose file:
`${HOME}/openwaf-traefik/plugin:...` and `${HOME}/traefik/dynamic:/dynamic:ro`).
On Docker Desktop (Mac, Windows) skip the `chown` and `sudo` (and use `sed -i ''` on a Mac); `ls -l` then shows
your own user as the owner of `engine-key` - the mode `0600` is what matters. On Linux with Docker Engine keep `sudo chown -R 999:999
data`: the engine and the backend run as uid 999. Add a test app to the Traefik compose file:

```yaml
  whoami:
    image: traefik/whoami:v1.12.0
    labels:
      - traefik.enable=true
      - traefik.http.routers.whoami.rule=Host(`whoami.localhost`)
      - traefik.http.routers.whoami.entrypoints=web
    networks: [traefik]
```

Traefik's Docker provider sees every container on the machine. If another stack already has a router named `whoami`
or the host `whoami.localhost`, Traefik reports the router as "defined multiple times" or sends the request to the
other stack (`504`): use a unique router name and host (for example `waftest` and `waftest.localhost`).

Most systems resolve `*.localhost` to your machine:

```sh
curl -s -o /dev/null -w '%{http_code}\n' "http://whoami.localhost/"                      # 200
curl -s -o /dev/null -w '%{http_code}\n' "http://whoami.localhost/?id=1'%20OR%20'1'='1"  # 403 (block mode)
```

For the canary in step 7 use this host: `openwaf test --url http://traefik --host whoami.localhost`.
