# Getting started

This takes about 10 minutes. At the end, every site behind your Traefik is checked by the WAF.

!!! warning "Early development - read the known limitations first"
    Try it on a **test server** first. A mistake in Traefik's configuration can take all sites behind it offline
    (each step below says how to undo it). Request bodies over 128 KiB are refused in block mode at the default
    limits, so **do not put OpenWAF in front of a WordPress site you edit** without raising the limits for its editor
    paths: [Known limitations](../limitations.md).

## What you need

- A Linux server with **Docker** and **Docker Compose v2** (`docker compose version`). Just trying it on a Mac or
  Windows laptop with Docker Desktop? See [Try it on a laptop](traefik.md#try-it-on-a-laptop).
- **Traefik v3**, running in Docker. On Dokploy it is already there.
- `git` (for the compose files, the engine's rule files and the plugin), and a user that may run `docker` and
  `sudo`.
- About 150 MB of free memory (the engine uses ~65 MB, ~120 MB with large country lists).

The guides use `git clone --branch v0.1.5` (folder `openwaf-traefik/`; later upgrades are a `git checkout`). Without
`git`, download `openwaf-traefik-0.1.5.tar.gz` and its `.sha256` from the
[GitHub release](https://github.com/zeeemughal/openwaf-traefik/releases), check it with
`sha256sum -c openwaf-traefik-0.1.5.tar.gz.sha256`, and unpack it: the same install files in a folder
`openwaf-traefik-0.1.5/` (rename it, or use that name in the commands). It is for the released images only - building
them from source needs the clone.

## Pick your setup

| You use... | Follow |
|---|---|
| **Dokploy** | [Quick start - Dokploy](dokploy.md) |
| **Traefik in Docker Compose** (your own `docker-compose.yml`) | [Quick start - plain Traefik](traefik.md) |

Both take the same steps:

1. **Make a folder for the [engine key](../guides/engine-key.md)** inside Traefik's dynamic configuration directory.
2. **Start the engine and the backend** next to Traefik (`deploy/docker-compose.yml`, released images
   `ghcr.io/zeeemughal/openwaf-backend:0.1.5` and `openwaf-ui:0.1.5`), then `openwaf apply` creates the key.
3. **Switch to monitor mode** if the server has real visitors: attacks are logged, not blocked.
4. **Give Traefik the plugin and the middleware** (with `engineKeyFile`), and turn it on for the entrypoints
   (`web`, `websecure`).
5. **Check it**: a fake attack against a site in block mode must be blocked ([Verify it works](verify.md)).

The plugin is the catalog plugin `github.com/zeeemughal/traefik-openwaf` **v0.2.0** (Traefik downloads it; the
default on Dokploy) or this repository's `plugin/` folder (a local plugin; the default for plain Traefik). The catalog
plugin v0.1.0 does not work with OpenWAF 0.1.0 and later (it sends no engine key).

Then read [Turn it off quickly](turn-off.md) - before you need it.

## After the install

With real visitors you are now in **monitor** mode (step 2). Watch the logs for a few days, fix false positives,
then switch to block: [Monitor first, then block](../guides/monitor-then-block.md).
