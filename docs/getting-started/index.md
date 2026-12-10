# Getting started

This takes about 10 minutes. At the end, every site behind your Traefik is checked by the WAF.

!!! warning "Early development"
    Try it on a **test server** first. A mistake in Traefik's configuration can take all sites behind it offline
    (each step below says how to undo it).

## What you need

- A Linux server with **Docker** and **Docker Compose v2** (`docker compose version`).
- **Traefik v3**, running in Docker. On Dokploy it is already there.
- `git`, and a user that may run `docker` (and `sudo` for one `chown`).
- About 150 MB of free memory (the engine uses ~65 MB, ~120 MB with large country lists).

## Pick your setup

| You use... | Follow |
|---|---|
| **Dokploy** | [Quick start - Dokploy](dokploy.md) |
| **Traefik in Docker Compose** (your own `docker-compose.yml`) | [Quick start - plain Traefik](traefik.md) |

Both take the same steps:

1. **Start the engine and the backend** next to Traefik (`deploy/docker-compose.yml`).
2. **Give Traefik the plugin** and turn it on for the entrypoints (`web`, `websecure`).
3. **Check it**: a fake attack must be blocked ([Verify it works](verify.md)).

Then read [Turn it off quickly](turn-off.md) - before you need it.

## After the install

The WAF starts in **block** mode. On a site with real visitors, switch to **monitor** mode first, watch the logs for
a few days and fix false positives: [Monitor first, then block](../guides/monitor-then-block.md).
