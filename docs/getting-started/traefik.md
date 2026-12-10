# Quick start - plain Traefik

For Traefik running in Docker Compose. You add three things to your Traefik: the plugin folder, the middleware
file, and one line per entrypoint.

The example uses these folders. Change the paths if yours differ:

```
/opt/openwaf-traefik/   this repository (the engine, backend and plugin)
/opt/traefik/           your Traefik docker-compose.yml
```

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
echo 'OPENWAF_TRAEFIK_API=http://traefik:8080' >> .env   # optional, see below
```

`detect-network.sh` writes the network name and its subnet to `deploy/.env`. The engine needs the subnet to see the
real visitor address (from `X-Real-Ip`), not Traefik's.

`OPENWAF_TRAEFIK_API` lets the backend find your sites (read-only) and send a test attack. It needs Traefik's API on
port 8080 (`--api.insecure=true`; do **not** publish port 8080). `traefik` is the name of your Traefik service.

## 3. Start the engine and the backend

```sh
mkdir -p data/rules data/logs data/status data/backend
cp ../engine/rules/*.conf data/rules/          # the engine needs these three files to start
sudo chown -R 999:999 data                     # the user of the engine (Apache) and of the backend
docker compose --profile backend up -d --build
docker compose ps                              # openwaf-engine, openwaf-allow, openwaf-backend: running
```

Nothing is published on the host. Traefik reaches the engine as `openwaf-engine:8080`.

## 4. Add OpenWAF to Traefik

First give Traefik its own copy of the middleware file (you will edit it later, e.g. for `failOpen`; a copy keeps
`git pull` in the repository clean):

```sh
sudo mkdir -p /opt/traefik/dynamic
sudo cp /opt/openwaf-traefik/deploy/dynamic/openwaf.yml /opt/traefik/dynamic/openwaf.yml
```

Then add the marked lines to your Traefik service and keep everything else:

```yaml title="/opt/traefik/docker-compose.yml" hl_lines="7 9 10 13 14 18 19 20 21 22 23"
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
      # optional: Traefik's API on :8080 inside the Docker network (for site discovery and `openwaf test`).
      # Do not publish port 8080.
      - --api.insecure=true
      - --providers.docker.network=traefik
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

!!! tip "HTTPS"
    If you have a `websecure` entrypoint, protect it too:
    `--entrypoints.websecure.http.middlewares=openwaf@file`. HTTP-to-HTTPS redirect routers live on `web`, so keep
    both. Using a `traefik.yml` file instead of flags? Merge in
    [`deploy/traefik-static.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/main/deploy/traefik-static.yml).

Re-create Traefik so it picks up the new flags and volumes:

```sh
cd /opt/traefik && docker compose up -d
docker compose logs --tail 50 traefik 2>&1 | grep -i -E 'plugin|error'   # no plugin errors
```

!!! tip "Undo"
    Remove the `--entrypoints.*.http.middlewares=openwaf@file` lines and run `docker compose up -d` again.

## 5. Verify

```sh
docker exec openwaf-backend openwaf apply      # generate the rules and load them
docker exec openwaf-backend openwaf test       # a fake attack through Traefik must be blocked
```

Expected:

```
PASS: attack blocked - protection is on (http://traefik with Host shop.example.com (from Traefik, mode block))
```

Without `OPENWAF_TRAEFIK_API`, tell it where to send the test: `openwaf test --url http://traefik --host <one of your
sites>`. More checks: [Verify it works](verify.md).

**Next:** on a site with real visitors, start in monitor mode -
[Monitor first, then block](../guides/monitor-then-block.md).

## Try it on a laptop

Want to see it work before touching a server? Add a test app to the Traefik compose above, then open
`http://whoami.localhost/` (most systems resolve `*.localhost` to your machine):

```yaml
  whoami:
    image: traefik/whoami
    labels:
      - traefik.enable=true
      - traefik.http.routers.whoami.rule=Host(`whoami.localhost`)
      - traefik.http.routers.whoami.entrypoints=web
    networks: [traefik]
```

```sh
curl -s -o /dev/null -w '%{http_code}\n' "http://whoami.localhost/"                      # 200
curl -s -o /dev/null -w '%{http_code}\n' "http://whoami.localhost/?id=1'%20OR%20'1'='1"  # 403
```

On Docker Desktop (Mac, Windows) the `chown` in step 3 is not needed.
