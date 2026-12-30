# Engine key

Every container on Traefik's network can reach the OpenWAF engine (on Dokploy: every app). The engine believes the
visitor address the plugin sends, so without a check any app could get a visitor banned or write fake log entries.
That is why the plugin sends a secret **engine key** with every request, and the engine **refuses every request
without it**.

You set it up once, in the quick start ([Dokploy](../getting-started/dokploy.md),
[plain Traefik](../getting-started/traefik.md)). This page explains what you did and what to do when it goes wrong.

## The three parts

| Part | What it is |
|---|---|
| **The key file** | A file named `engine-key` in a folder of its own **inside Traefik's dynamic configuration directory**, e.g. `/etc/dokploy/traefik/dynamic/openwaf/engine-key` on Dokploy. Owned by uid 999 (the backend), mode `0600` (`0640` with [`OPENWAF_ENGINE_KEY_GID`](#traefik-as-a-non-root-user)). Traefik ignores it as configuration (it loads only `.yml`, `.yaml` and `.toml` files). |
| **`OPENWAF_KEY_DIR`** in `deploy/.env` | That folder on the host. Required: `docker compose` refuses to start the backend without it. The backend mounts only this folder (at `/engine-key`), never the whole dynamic directory. |
| **`engineKeyFile`** in the middleware | The same file **as the Traefik container sees it**. The plugin reads the key from it (and re-reads it within 2 seconds when it changes). |

The backend creates the key on its first `openwaf apply` (or `openwaf key`). The key itself is never printed and
never put into Traefik's configuration: Traefik's API and dashboard would show it to every app.

## Set it up

=== "Dokploy"

    ```sh
    sudo mkdir -p /etc/dokploy/traefik/dynamic/openwaf
    sudo chown 999:999 /etc/dokploy/traefik/dynamic/openwaf   # the backend writes the key
    sudo chmod 755 /etc/dokploy/traefik/dynamic/openwaf       # Traefik must be able to list it
    echo 'OPENWAF_KEY_DIR=/etc/dokploy/traefik/dynamic/openwaf' | sudo tee -a .env
    ```

    Middleware: `engineKeyFile: /etc/dokploy/traefik/dynamic/openwaf/engine-key` (Dokploy mounts the directory at
    the same path).

=== "Plain Traefik"

    With Traefik's dynamic directory at `/opt/traefik/dynamic` on the host, mounted at `/dynamic` in Traefik:

    ```sh
    sudo mkdir -p /opt/traefik/dynamic/openwaf
    sudo chown 999:999 /opt/traefik/dynamic/openwaf
    sudo chmod 755 /opt/traefik/dynamic/openwaf
    echo 'OPENWAF_KEY_DIR=/opt/traefik/dynamic/openwaf' | sudo tee -a .env
    ```

    Middleware: `engineKeyFile: /dynamic/openwaf/engine-key` (the path **inside** the Traefik container).

Then:

```sh
docker compose --profile backend up -d
docker exec openwaf-backend openwaf apply      # creates the key file and loads the rules
```

## Check it

```sh
docker exec <traefik container> test -r <engineKeyFile path> && echo "Traefik can read the key"
docker exec openwaf-backend openwaf status
```

`openwaf status` shows two lines about it:

| Line | Meaning |
|---|---|
| `engine key: set` | The key file exists. `MISSING` = run `openwaf apply`; until then the engine refuses every request. |
| `engine auth: enforced` | The backend checked the running engine: a request without the key was refused, one with the key was not. |
| `engine auth: NOT ENFORCED (see WARNING)` | The engine let a request without the key through, or refused the right key. The `WARNING` line says why - usually an engine still running an old `engine/waf-vhosts.conf` (after a `git pull`, re-create it: `docker compose --profile backend up -d --force-recreate openwaf-engine`). |
| `engine auth: UNKNOWN (engine unreachable)` | The backend cannot reach the engine (`OPENWAF_ENGINE_URL`, default `http://openwaf-engine:8080`). |

Every `openwaf apply` runs the same check and **rolls the change back** if the engine does not enforce the key.

## When the key is wrong or missing

The engine answers `511` with the header `X-OpenWAF-Engine-Auth: refused`. The plugin treats exactly that answer
like an engine that is down - never as a block of every visitor:

- `failOpen: false` (default): visitors get `errorStatus` (`502` by default).
- `failOpen: true`: requests pass **uninspected**.

Traefik's log then shows `engine authentication failed`. Typical causes:

| Cause | Fix |
|---|---|
| `engineKeyFile` points to the wrong path | Use the path inside the Traefik container (`docker inspect <traefik> --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'`). |
| Traefik cannot read the folder or file | `chmod 755` on the folder; the file stays `0600`, owned by 999 (Traefik running as root reads it). Traefik as a non-root user: see [below](#traefik-as-a-non-root-user). |
| No `openwaf apply` yet | `docker exec openwaf-backend openwaf apply`. |
| An old plugin (the catalog plugin **v0.1.0**, or a plugin copied before 0.1.0) | It sends no key. Visitors then see the engine's `511` passed on. Use the catalog plugin v0.3.0 or this repository's plugin. |
| `engineKey: <key>` still in the middleware | The inline option was removed; the plugin refuses the middleware. Replace it with `engineKeyFile`. |

## Traefik as a non-root user

By default only root (and the backend, uid 999) can read the key file. If your Traefik runs as another user (for
example `user: 65532:65532` with `cap_drop: [ALL]`), give the key file a group of its own:

1. Pick a numeric group id that nothing else uses, e.g. `4242`. Everything in that group can read the key. Use a
   dedicated group, not a system group (`adm`, `docker`, ...): every member of that gid on the host can read the key
   too. Check with `getent group 4242` on the host (no output = unused).
2. In `deploy/.env`: `OPENWAF_ENGINE_KEY_GID=4242`. The compose file adds the backend to that group (`group_add`),
   so it can give the key file that group; the file is then mode `0640`.
3. In Traefik's compose file: `group_add: ["4242"]` on the Traefik service, then re-create Traefik
   (`docker compose up -d` in its directory) so it runs in the group.
4. The folder stays `chmod 755`, owned by 999, as above.

```sh
docker compose --profile backend up -d               # the backend with the new setting
docker exec openwaf-backend openwaf key --rotate     # writes the key file again: group 4242, mode 0640
docker exec <traefik container> test -r <engineKeyFile path> && echo "Traefik can read the key"
```

A key file written before the setting keeps `0600` until the next `openwaf key --rotate` (`openwaf status` warns
about it). A value that is not a number from 1 to 2147483647 (no leading zero) is refused: with a name instead of a
number `docker compose up` does not start the backend (`group_add` fails); otherwise the backend's commands and
`openwaf serve` stop with an error. Engine without the backend: `sudo OPENWAF_ENGINE_KEY_GID=4242
deploy/engine-key.sh ...`.

## Rotate the key

Rotate it when it may have leaked (for example it was pasted into a Traefik file):

```sh
docker exec openwaf-backend openwaf key --rotate
```

The engine accepts the new and the previous key for a grace period (`OPENWAF_KEY_ROTATION_GRACE`, default 300
seconds), the new file replaces the old one, the plugin picks it up within 2 seconds, and the backend drops the
previous key after the grace period. No Traefik restart, no failed request. `openwaf status` shows
`rotation in progress` meanwhile. (`openwaf labels key --new` is an older name for the same command.)

## Engine without the backend

Running only the engine (rule files written by hand)? Create the key and the engine's gate file with the script:

```sh
sudo deploy/engine-key.sh /etc/dokploy/traefik/dynamic/openwaf deploy/data/rules
```

It creates `engine-key` (if missing) and writes the key's SHA-1 to `openwaf-gate.conf` in the rules directory. Run
with `sudo`, it sets the owner 999:999 and the modes 755 / 600 (640 and the group with `OPENWAF_ENGINE_KEY_GID`). Until the gate file exists, the engine refuses every
request.

## How it works, in plain words

The engine's Apache has two layers, one in front of the other:

1. **The outer gate** listens on the engine's ports (8080, and 8443 for TLS). ModSecurity is **off** there. It only
   compares the key the request carries with the key's SHA-1 in `openwaf-gate.conf`. Wrong or missing key: `511`,
   and the request ends here.
2. **The inner listener** on `127.0.0.1:8081` inside the container runs every rule - OWASP, IP lists, rate limits,
   logs. Only the gate can reach it.

So a request without the key never reaches a rule: nothing is counted, banned or logged (except in the engine's own
Apache log, see [Known limitations](../limitations.md)), and no rule - not even a custom rule - can switch the
check off. This also holds in monitor mode and for sites switched `off`.

What it does **not** protect against: whoever can write the rules directory (`deploy/data/rules`: the backend
container and the server's admins) can change the gate file, and whoever can read the key file (root, the Traefik
and backend containers, and the group of `OPENWAF_ENGINE_KEY_GID` if set) can use the key. On Dokploy, every app's routes are files in the dynamic directory: a user
who may edit those files could add a middleware that sends the key to a server of their own - give that permission
only to people you would trust with the key. Details: [Security model](../architecture/security-model.md#engine-key).

The gate costs about 1 ms per request and holds a second worker slot while a request is in flight, which limits the
engine to about 200 requests at the same time: [Performance](../operations/performance.md#how-many-requests-at-once).
