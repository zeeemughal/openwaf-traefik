# Upgrade

There are no releases or published images yet: you upgrade from the Git repository and build the backend (and UI)
on the server. Read the [changelog](../changelog.md) first - it marks breaking changes.

## Steps

```sh
cd openwaf-traefik/deploy
git pull
docker compose --profile backend up -d --build     # add --profile ui if you use the web UI
docker exec openwaf-backend openwaf apply          # regenerate the rules with the new backend
```

`openwaf apply` rewrites the rule files in `data/rules` with the new backend. Running the engine **without** the
backend (rule files written by hand)? Compare your files with `engine/rules/*.conf` and keep the
`sanitiseRequestHeader:X-OpenWAF-Key` line of `openwaf-before.conf` if the plugin sends an engine key.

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

Check:

```sh
docker exec openwaf-backend openwaf status
docker exec openwaf-backend openwaf test
```

## Version-specific notes

- **Engine key (per-app label settings).** Label settings that relax protection now need the engine key: run
  `docker exec openwaf-backend openwaf labels key` and add `engineKey: <key>` to the inspecting middleware.
  Without it, they are ignored (fail safe); `mode=block` and a higher paranoia level still apply. See
  [Per-app settings](../guides/per-app-labels.md).
- **Rate limits:** at most 30 rules (was 50), at most 10 enabled per counter record (a validation error names
  them). Counters were renamed, so they start from zero once.
- **List updates** that change a list a lot are refused until you accept them with
  `openwaf lists update --accept-large-change NAME`.
- The [changelog](../changelog.md) tells existing installs to copy the new `engine/rules/openwaf-before.conf`. With
  the backend, `openwaf apply` (above) writes that file itself, so there is nothing to copy.
- The engine's rate-limit counters always start from zero when the engine container restarts.

## Roll back

```sh
cd openwaf-traefik
git log --oneline -5                 # pick the commit you ran before
git checkout <commit>
cd deploy && docker compose --profile backend up -d --build
docker exec openwaf-backend openwaf apply
```

Then copy (Dokploy) or restart (plain Traefik) the plugin as above. Restore `data/backend` from your
[backup](backup-restore.md) if the newer version changed `openwaf.yml` in a way the older one does not accept
(`openwaf validate` tells you).
