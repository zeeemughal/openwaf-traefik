# Upgrade

The backend and the web UI are released as images on GHCR (`ghcr.io/zeeemughal/openwaf-backend`,
`ghcr.io/zeeemughal/openwaf-ui`); `deploy/docker-compose.yml` names the version that belongs to your checkout. The
engine is the official ModSecurity image, pinned by digest in the same file. The plugin and the engine's
configuration come from the Git repository. Read the [changelog](../changelog.md) first - it marks breaking changes.

## Steps

```sh
cd openwaf-traefik/deploy
git pull
docker compose --profile backend up -d             # add --profile ui if you use the web UI
docker exec openwaf-backend openwaf apply          # regenerate the rules with the new backend
```

`docker compose up -d` pulls the images of the new version and re-creates the containers whose image or settings
changed (also the engine, when `engine/waf-vhosts.conf` changed). Built from source? Add
`-f docker-compose.yml -f docker-compose.build.yml` and `--build`. Using MCP over HTTP? Add
`-f docker-compose.mcp.yml` too.

`openwaf apply` rewrites the rule files in `data/rules` with the new backend. Running the engine **without** the
backend (rule files written by hand)? Compare your files with `engine/rules/*.conf`, and run
`deploy/engine-key.sh` ([Engine key](../guides/engine-key.md#engine-without-the-backend)).

Then update the plugin in Traefik. Restarting Traefik takes all sites offline for a few seconds, and **if the new
plugin cannot be loaded, every site answers 404**: then [roll back](#roll-back), or remove `openwaf@file` from the
entrypoints ([Turn it off quickly](../getting-started/turn-off.md#remove-the-waf-from-traefik)).

=== "Dokploy"

    The plugin is a copy inside the container. Replace it (removing the old folder first, so files deleted
    upstream do not stay behind) and restart Traefik:

    ```sh
    docker exec dokploy-traefik rm -rf /plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
    docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
    docker restart dokploy-traefik
    ```

=== "Plain Traefik"

    The plugin folder is mounted from the repository, so `git pull` already updated it. Traefik loads plugins only
    at start:

    ```sh
    cd /opt/traefik && docker compose restart traefik
    ```

=== "Catalog plugin"

    Change `version:` in Traefik's static configuration to the release the changelog names, then restart Traefik.

Check:

```sh
docker exec openwaf-backend openwaf status     # engine key: set, engine auth: enforced, no WARNING
docker exec openwaf-backend openwaf test
```

## Upgrading an install from before 0.1.0

0.1.0 adds [engine authentication](../guides/engine-key.md): the engine refuses every request without the engine
key. An older install needs these steps, **in this order**, or every site answers `502` (or `511`):

1. **Make the key folder** in Traefik's dynamic configuration directory and set `OPENWAF_KEY_DIR` in `deploy/.env`
   (Dokploy: [step 2](../getting-started/dokploy.md#2-make-a-folder-for-the-engine-key); plain Traefik:
   [step 3](../getting-started/traefik.md#3-make-traefiks-dynamic-folder-and-the-engine-key-folder)). Without it,
   `docker compose` refuses to start the backend.
2. `git pull`, `docker compose --profile backend up -d` (the released images replace the ones you built; the engine
   is re-created with the new `engine/waf-vhosts.conf`), `docker exec openwaf-backend openwaf apply` (creates the key
   and the gate file).
3. **In Traefik's dynamic `openwaf.yml`**: remove `engineKey: ...` if you had it (the plugin now refuses a middleware
   with it), and add `engineKeyFile:` with the key's path inside the Traefik container. Check with
   `docker exec <traefik> test -r <that path>`.
4. **Update the plugin** (above). The old plugin sends no key; until it is replaced, visitors get the engine's `511`.
5. `openwaf status` must show `engine auth: enforced`.

Other changes in 0.1.0:

- **Rate limits:** at most 30 rules (was 50). Each rule now stores its counter slot (`collection`) in
  `openwaf.yml`; the first apply adds it, so the file is rewritten once (comments are lost). The counters move, so
  every rate-limit counter starts from zero once and running bans end at the upgrade.
- **List updates** that change a list a lot are refused until you accept them with
  `openwaf lists update --accept-large-change NAME` ([how](../guides/countries-networks.md#a-refused-update)).
- **Statuses:** `511` is reserved for engine authentication; a `status: 511` in `openwaf.yml` or in custom rules is
  refused. Custom rules may no longer use continuation lines (a line ending in `\`): put each directive on one line
  ([Custom rules](../guides/custom-rules.md)).
- **Settings in `.env`:** `deploy/docker-compose.yml` now passes every backend variable on from `deploy/.env`. If
  you used a `docker-compose.override.yml` only for backend variables, you can move them to `.env`.
- The engine's rate-limit counters always start from zero when the engine container restarts.

## Roll back

```sh
cd openwaf-traefik
git log --oneline -5                 # pick the commit you ran before
git checkout <commit>
cd deploy && docker compose --profile backend up -d
docker exec openwaf-backend openwaf apply
```

The compose file of that commit names its own image version (commits before 0.1.0 had no released images: add
`--build`). Then copy (Dokploy) or restart (plain Traefik) the plugin as above. Restore `data/backend` from your
[backup](backup-restore.md) if the newer version changed `openwaf.yml` in a way the older one does not accept
(`openwaf validate` tells you).
