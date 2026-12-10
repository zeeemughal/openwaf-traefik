# REST API

The backend has a REST API for your own tools and for the [web UI](web-ui.md). It is **off** unless you enable it.

## Enable it

In `deploy/.env` (then `docker compose --profile backend up -d`):

```sh
OPENWAF_API=on
OPENWAF_API_TOKEN_FILE=/data/api-token     # a file in data/backend/, at least 16 characters, owned by 999
OPENWAF_LISTEN_HOST=openwaf-api            # only the UI network; see below
```

Create the token as in [Web UI → Enable it](web-ui.md#enable-it).

| `OPENWAF_LISTEN_HOST` | Who can connect |
|---|---|
| `127.0.0.1` (default) | Only processes inside the backend container. |
| `openwaf-api` | Only containers on the `openwaf-ui` network (the web UI). |
| `0.0.0.0` | Every container on every network of the backend, including Traefik's. Still needs the token. |

The port is not published on the host. Call it from a container on the right network, or through the web UI's
`/api/` proxy.

## Call it

Every call except `GET /healthz` needs the token:

```sh
TOKEN=$(sudo cat data/backend/api-token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8090/api/status    # through the UI container's proxy
```

## Preview a change, then make it

Every change of `openwaf.yml` takes `?dry_run=true`: it is validated and the rules are generated, but nothing is
saved or applied. The answer has the `diff` of `openwaf.yml` and a `config_hash`. Send that hash back with the real
change; if `openwaf.yml` changed in between, the change is refused with `409` (`stale_preview: true`).

```sh
API=http://127.0.0.1:8090/api
AUTH="Authorization: Bearer $TOKEN"

# 1. preview
curl -s -X POST -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"ip": "203.0.113.7"}' "$API/ip/block?dry_run=true"
# -> {"diff": "...", "config_hash": "3f2a...", ...}

# 2. commit exactly what was previewed
curl -s -X POST -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"ip": "203.0.113.7"}' "$API/ip/block?expect=3f2a..."
```

Query parameters a route does not know are refused with `400`, so a typo like `?dryrun=true` never makes the real
change.

All endpoints: [REST reference](../reference/rest-api.md).
