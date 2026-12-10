# Quick start - plain Traefik

For Traefik running in Docker Compose. You add three things to your Traefik: the plugin folder, the middleware
file, and one line per entrypoint.

The example uses these folders. Change the paths if yours differ:

```
/opt/openwaf-traefik/   this repository (the engine, backend and plugin)
/opt/traefik/           your Traefik docker-compose.yml
```

Trying it on a laptop? Use folders in your home directory instead - see [Try it on a laptop](#try-it-on-a-laptop).

## 1. Get the files

```sh
sudo git clone https://github.com/zeeemughal/openwaf-traefik.git /opt/openwaf-traefik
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
    itself. It needs Traefik's API on port 8080 inside the network (`--api.insecure=true`, step 5):

    ```sh
    echo 'OPENWAF_TRAEFIK_API=http://traefik:8080' >> .env   # traefik = the name of your Traefik service
    ```

    !!! warning
        The insecure API has no login. **Every container on that network can read it**, including your whole
        Traefik configuration and the OpenWAF middleware (with `engineKey`, if you set one). Never publish port 8080.
        Without the API everything still works: give `openwaf test` a target with `--url` and `--host`.

## 3. Start the engine and the backend

```sh
mkdir -p data/rules data/logs data/status data/backend
cp ../engine/rules/*.conf data/rules/          # the engine needs these three files to start
sudo chown -R 999:999 data                     # the user of the engine (Apache) and of the backend
docker compose --profile backend up -d --build
docker compose ps                              # openwaf-engine, openwaf-allow, openwaf-backend: running
```

Nothing is published on the host. Traefik reaches the engine as `openwaf-engine:8080`.

## 4. Start in monitor mode (servers with real visitors)

The WAF blocks by default. On a server with real visitors, switch to **monitor** mode before Traefik uses it:
attacks are then logged, not blocked, and a false positive cannot lock out a real user.

```sh
docker exec openwaf-backend openwaf apply              # generate the rules and load them
docker exec openwaf-backend openwaf mode set monitor   # log only; skip this on a test server
```

!!! warning "Still enforced in monitor mode: requests to the bare IP address"
    `block_direct_ip` (on by default) refuses requests whose Host is an IP address or missing, also in monitor
    mode. Uptime monitors or health checks that call `http://<server IP>/` get `403`: give them a host name, or see
    [Requests to the bare IP address](../guides/ip-lists.md#requests-to-the-bare-ip-address).

Later, when the logs look clean: [Monitor first, then block](../guides/monitor-then-block.md).

## 5. Add OpenWAF to Traefik

First give Traefik its own copy of the middleware file (you will edit it later, e.g. for `failOpen`; a copy keeps
`git pull` in the repository clean):

```sh
sudo mkdir -p /opt/traefik/dynamic
sudo cp /opt/openwaf-traefik/deploy/dynamic/openwaf.yml /opt/traefik/dynamic/openwaf.yml
```

Then add the marked lines to your Traefik service and keep everything else:

```yaml title="/opt/traefik/docker-compose.yml" hl_lines="7 9 10 15 16"
services:
  traefik:
    image: traefik:v3.8.0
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
| `--providers.file.directory=/dynamic` + the `/opt/traefik/dynamic` volume | Loads the middleware `openwaf` from your copy of [`deploy/dynamic/openwaf.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/dynamic/openwaf.yml). If you already have a dynamic directory, copy the file there instead. |
| `--experimental.localplugins...` + the `plugin` volume | Loads the plugin from disk. Traefik never downloads it, so it works offline. |
| `--entrypoints.web.http.middlewares=openwaf@file` | Turns the WAF on for **every** router on `web`. |
| `networks: [traefik]` | Only if Traefik is not on that network yet. If Traefik is on several networks, you may also need `--providers.docker.network=traefik` so it reaches your apps on the right one. |

!!! tip "HTTPS"
    If you have a `websecure` entrypoint, protect it too:
    `--entrypoints.websecure.http.middlewares=openwaf@file`. HTTP-to-HTTPS redirect routers live on `web`, so keep
    both. Using a `traefik.yml` file instead of flags? Merge in
    [`deploy/traefik-static.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/traefik-static.yml).

Re-create Traefik so it picks up the new flags and volumes. This restarts Traefik: a few seconds without traffic,
and **if the plugin cannot be loaded, every site answers 404** - keep the undo below at hand.

```sh
cd /opt/traefik && docker compose up -d
docker compose logs --tail 50 traefik 2>&1 | grep -i -E 'plugin|error'   # no plugin errors
```

!!! tip "Undo"
    Remove the `--entrypoints.*.http.middlewares=openwaf@file` lines and run `docker compose up -d` again.

## 6. Verify

The test attack must be blocked, so it needs a site in **block** mode.

=== "Block mode (test server)"

    ```sh
    docker exec openwaf-backend openwaf test --url http://traefik --host shop.example.com
    ```

=== "Monitor mode (step 4)"

    Put one site you can test with (a staging site, or the `whoami` app below) in block mode, then test it:

    ```sh
    docker exec openwaf-backend openwaf site set test.example.com --mode block
    docker exec openwaf-backend openwaf test --url http://traefik --host test.example.com
    ```

Expected:

```
PASS: attack blocked - protection is on (http://traefik with Host test.example.com (from argument))
```

`--url` is Traefik as the backend reaches it (the service name). With `OPENWAF_TRAEFIK_API` set, both are optional.
More checks: [Verify it works](verify.md).

## Try it on a laptop

Docker Desktop (Mac, Windows) only shares your home folder with containers by default, so `/opt/...` mounts fail
with "mounts denied". Use home folders instead:

```sh
git clone https://github.com/zeeemughal/openwaf-traefik.git ~/openwaf-traefik
mkdir -p ~/traefik/dynamic && cp ~/openwaf-traefik/deploy/dynamic/openwaf.yml ~/traefik/dynamic/
cd ~/openwaf-traefik/deploy
```

Then follow steps 2-6 with `~/openwaf-traefik` instead of `/opt/openwaf-traefik` and `~/traefik` instead of
`/opt/traefik` (in the compose file: `${HOME}/openwaf-traefik/plugin:...` and `${HOME}/traefik/dynamic:/dynamic:ro`).
On Docker Desktop (Mac, Windows) skip the `chown` and `sudo`. On Linux with Docker Engine keep `sudo chown -R 999:999
data`: the engine and the backend run as uid 999. Add a test app to the Traefik compose file:

```yaml
  whoami:
    image: traefik/whoami
    labels:
      - traefik.enable=true
      - traefik.http.routers.whoami.rule=Host(`whoami.localhost`)
      - traefik.http.routers.whoami.entrypoints=web
    networks: [traefik]
```

Most systems resolve `*.localhost` to your machine:

```sh
curl -s -o /dev/null -w '%{http_code}\n' "http://whoami.localhost/"                      # 200
curl -s -o /dev/null -w '%{http_code}\n' "http://whoami.localhost/?id=1'%20OR%20'1'='1"  # 403 (block mode)
```
