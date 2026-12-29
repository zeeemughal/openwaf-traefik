# Upgrade

The backend and the web UI are released as images on GHCR (`ghcr.io/zeeemughal/openwaf-backend`,
`ghcr.io/zeeemughal/openwaf-ui`); `deploy/docker-compose.yml` names the version that belongs to your checkout. The
engine is the official ModSecurity image, pinned by digest in the same file. The plugin and the engine's
configuration come from the Git repository: use the release tag, so they match the images. Read the
[changelog](../changelog.md) first - it marks breaking changes.

## Update notice

`openwaf serve` asks GitHub's API at most once a day whether a newer release exists. When there is one:

- `openwaf status`: `update:     OpenWAF 0.1.9 is available (you run 0.1.8) - release notes https://github.com/...;
  upgrade on the host: cd <checkout>/deploy && sudo ./upgrade.sh v0.1.9`
- the REST API / MCP `status`: `update` (`enabled`, `current`, `latest`, `update_available`, `release_url`,
  `upgrade_command`, `checked_at`, `ok`, `error`),
- the web UI: a banner on the Overview with the upgrade command. **Dismiss** hides it in that browser until a newer
  release appears; Settings → Updates shows the last check either way.

**Check now** (Overview banner, Settings → Updates), `openwaf update-check`, `POST /api/update/check` or the MCP tool
`update_check` asks at once instead of waiting for the daily check - at most once a minute (a second click within
the minute shows the last answer). With `update_check: false` it makes no request either.

It only tells you: the dashboard downloads and installs nothing (the backend has no Docker access). Upgrade with
[the upgrade script](#upgrade-with-the-script) or the [steps](#steps) below. The release-notes link is
always `https://github.com/zeeemughal/openwaf-traefik/releases/tag/v<version>`, built from the version number
(nothing else from GitHub's answer is used or shown). What is sent: one HTTPS request a day to GitHub's API
(`api.github.com`, TLS verified) with the generic User-Agent `openwaf-update-check` - no install id, host name,
version or configuration. GitHub sees your server's IP address. Turn it off with `update_check: false` in
`openwaf.yml` - then no request is made. An invalid `openwaf.yml` pauses it too ("check skipped"). No internet access, blocked egress or GitHub's rate limit for
unauthenticated requests (shared by everybody behind the same IP address) only show "could not check"; it tries
again the next day.

## Upgrade with the script

`deploy/upgrade.sh` runs the [steps](#steps) below for you, on the host, from your checkout:

```sh
cd openwaf-traefik/deploy
sudo ./upgrade.sh --dry-run v0.1.9     # optional: the checks, and the commands it would run
sudo ./upgrade.sh v0.1.9               # without a version: the latest release the update check found
```

Before it changes anything it checks, and stops on the first problem:

- no local changes to tracked files (`git status`; your own settings belong in `.env` and
  `docker-compose.override.yml`, which git does not track),
- the version is a release tag `vX.Y.Z` newer than your checkout (`--force` for the same or an older one - read
  [Roll back](#roll-back) first),
- the compose command describes the running containers exactly: every running OpenWAF container is in it, with the
  same settings - so a left-out profile or override file cannot stop or change containers half-way
  (`--skip-compose-check` skips this; only when you are sure the command is right),
- your images are not built from source (then add `--build`: `up -d --build` instead of `pull`),
- the new backend image accepts your `openwaf.yml` (it reads `data/backend` read-only, without network).

It backs up `.env` and `data/backend` (`openwaf.yml`, `api-token`, the audit trail, `lists/`, and a consistent copy
of `events.db` made by the running backend) to `deploy/data/upgrade-backups/<date>-v<old version>.<random>/`, readable by
root only; after a successful upgrade only the newest 2 backups are kept. Then: `git checkout` of the tag, `pull`, `up -d`, the engine re-created if its files changed and `up -d`
did not re-create it (the same for `openwaf-allow` and `engine/allow-nginx.conf`), `openwaf apply` and `openwaf status`. At the end it prints the release-notes link, and says
so when the Traefik plugin changed in the release - updating the plugin in Traefik stays a manual step (it
restarts Traefik). If a step after the checkout fails, it stops and prints how to go back to the previous release;
nothing is rolled back by itself.

The compose command: plain `docker compose` in `deploy/`, which reads `COMPOSE_FILE` and `COMPOSE_PROFILES` from
`deploy/.env` ([below](#use-the-same-compose-files-and-profiles-every-time)), or your own in `OPENWAF_COMPOSE`:

```sh
sudo OPENWAF_COMPOSE="docker compose --profile backend --profile ui" ./upgrade.sh v0.1.9
```

The git commands run as the owner of the checkout (not as root). `sudo ./upgrade.sh` runs files of the checkout as
root: the checkout must be writable by admins only. Installed from the release bundle (no git
checkout)? Use the [steps](#steps).

!!! note "Upgrading from 0.1.6 or older"
    A checkout of 0.1.6 or older does not have the script yet. Take it from the new release tag and run that copy
    in `deploy/` of your checkout (it upgrades the checkout of the current directory). If the checkout belongs to
    root, run the `git` commands with `sudo`:

    ```sh
    cd <checkout>/deploy
    git fetch --tags
    script=$(mktemp) && git show <tag>:deploy/upgrade.sh > "$script" && sudo sh "$script" <tag>; rm -f "$script"   # <tag>: the new release, e.g. v0.1.8
    ```

    With your own compose command, `OPENWAF_COMPOSE` goes after `sudo`: `sudo OPENWAF_COMPOSE="..." sh "$script" <tag>`.
    Coming from a much older version, read the upgrade notes of every version in between first (below).

## Use the same compose files and profiles every time

Every `docker compose` command below must name the **same files and profiles as your running install**. Define a
small shell function once (works in bash and zsh), then copy the commands as they are. Pick the line that matches
your install:

```sh
cd openwaf-traefik/deploy
wafc() { docker compose --profile backend "$@"; }                   # released images, no web UI
# wafc() { docker compose --profile backend --profile ui "$@"; }    # with the web UI
# Built from source and/or MCP over HTTP? Name every file, including your override file if you have one:
# wafc() { docker compose -f docker-compose.yml -f docker-compose.build.yml -f docker-compose.mcp.yml -f docker-compose.override.yml --profile backend --profile ui "$@"; }
wafc ps                                                               # check: your containers are listed
```

The function lasts until you close the shell; define it again in a new one.

!!! tip "Or store the files and profiles in `deploy/.env` once"
    Docker Compose reads `COMPOSE_PROFILES` and `COMPOSE_FILE` from the `.env` file next to the compose files, so
    every plain `docker compose` command in `deploy/` then uses the same set - also after `git checkout` of another
    tag (`.env` is yours, not part of the repository). For example:

    ```sh
    COMPOSE_PROFILES=backend,ui
    # only when you name more files than docker-compose.yml (separated by `:`), override file included:
    # COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml:docker-compose.override.yml
    ```

    Then `wafc() { docker compose "$@"; }`. A `-f` or `--profile` on the command line replaces the stored value
    for that command.

If the checkout belongs to root (for example cloned with `sudo git clone` into `/opt`), run the `git` commands with
`sudo`, and if your user is not in the `docker` group, put `sudo` in the function too:
`wafc() { sudo docker compose --profile backend "$@"; }`.

!!! warning "Explicit `-f` files and `docker-compose.override.yml`"
    Without `-f`, compose reads `docker-compose.yml` **and** `docker-compose.override.yml`. As soon as you name one
    file with `-f`, it reads only the files you name: add `-f docker-compose.override.yml` yourself, or its settings
    silently disappear. With the build file, add `--build` to `up -d` (or run `wafc build` first).

!!! note "Building from source replaces your copy of the released image"
    `docker-compose.build.yml` keeps the released image names, so a build is tagged like the release
    (`ghcr.io/zeeemughal/openwaf-backend:<version>`) and replaces your local copy of that image. To go back to the
    released image, run `docker compose pull` with the same files **without** the build file.

A profile left out (for example `--profile ui` when the UI runs) can make compose stop half-way, with the engine
stopped - every site `502` until you fix it ([stuck containers](#stuck-containers-after-a-failed-up)).

## Steps

By hand (what [the script](#upgrade-with-the-script) does):

```sh
git fetch --tags
git checkout <tag>                                 # the new release tag from the changelog, e.g. v0.1.8
wafc pull                                          # or `wafc build` when you build from source
wafc up -d                                         # built from source: wafc up -d --build
wafc up -d --force-recreate openwaf-engine         # SKIP if `up -d` already printed "...openwaf-engine-1 Recreated"
docker exec openwaf-backend openwaf apply          # regenerate the rules with the new backend
```

Update the images and the checkout together, with the commands above: the backend's rules and the engine's settings
in `deploy/docker-compose.yml` belong to the same release. For example, the backend blocks requests the engine could
not fully inspect, and the compose file sets the engine's regex limit those rules expect
(`MODSEC_PCRE_MATCH_LIMIT=1000000`): with an older compose file that does not set it (0.1.0's), the engine uses the
older engine image's default `100000`, and a newer backend image then blocks ordinary posts from about 50 KB with
`403` "Not fully inspected". Check with
`wafc exec openwaf-engine printenv MODSEC_PCRE_MATCH_LIMIT` (`1000000`, or the value you set in `.env`).

Following a branch instead of release tags (not recommended)? After `git checkout <branch>`, run
`git pull --ff-only` to get its latest commits.

`docker compose up -d` re-creates the containers whose image or settings changed - also the engine, when its
settings in the compose file changed (0.1.1 does that). The engine's files from the repository
(`engine/waf-vhosts.conf`, `engine/watcher.sh`) are mounted one by one, and `git checkout` replaces them: only a
re-created engine sees the new ones. So if `up -d` did **not** re-create the engine, run the `--force-recreate` line;
if it did (`...openwaf-engine-1 Recreated`), skip it - each re-create means a few seconds without the engine (sites
answer `502` or `504`, or pass uninspected with `failOpen`).

`openwaf apply` rewrites the rule files in `data/rules` with the new backend. Running the engine **without** the
backend (rule files written by hand)? Compare your files with `engine/rules/` (copy new support files such as `openwaf-multipart.lua` too), and run
`deploy/engine-key.sh` ([Engine key](../guides/engine-key.md#engine-without-the-backend)).

Then update the plugin in Traefik - **only if the changelog names a new plugin release** (or, with the local
plugin, says the plugin changed). Otherwise skip this: no Traefik restart is needed. Restarting Traefik takes all sites offline for a few seconds, and **if the new
plugin cannot be loaded, every site answers 404**: then [roll back](#roll-back), or take the middleware off the
entrypoints ([exact edit](../getting-started/turn-off.md#take-the-middleware-off-the-entrypoints)).

=== "Catalog plugin (Dokploy default)"

    Change `version:` under `experimental.plugins.openwaf` in Traefik's static configuration (`traefik.yml`, or
    `--experimental.plugins.openwaf.version=` on the command line) to the plugin release the changelog names, then
    restart Traefik: `docker restart dokploy-traefik` on Dokploy, `docker compose restart traefik` in its directory
    (or your Traefik's restart) on plain Traefik.

=== "Local plugin on Dokploy"

    The plugin is a copy inside the container. Replace it (removing the old folder first, so files deleted
    upstream do not stay behind) and restart Traefik:

    ```sh
    docker exec dokploy-traefik rm -rf /plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
    docker cp ../plugin dokploy-traefik:/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin
    docker restart dokploy-traefik
    ```

=== "Plain Traefik"

    The plugin folder is mounted from the repository, so `git checkout` already updated it. Traefik loads plugins only
    at start:

    ```sh
    cd /opt/traefik && docker compose restart traefik
    ```

Check:

```sh
docker exec openwaf-backend openwaf status     # engine key: set, engine auth: enforced, no WARNING
docker exec openwaf-backend openwaf test
```

Traefik logs one harmless `ERR middleware "openwaf@file" does not exist` for `routerName=acme-http@internal` at every
start (its internal router starts before the file provider has loaded); ignore that line.

## Upgrading from 0.1.7 to 0.1.8

`sudo ./upgrade.sh v0.1.8` in `deploy/`, or the [steps](#steps) by hand: `git checkout v0.1.8`, `wafc pull`,
`wafc up -d`, `openwaf apply`. The engine image and the engine's files are unchanged, so `up -d` does not re-create
the engine and the `--force-recreate` line is not needed.

- **The Traefik plugin changed:** update it in Traefik ([steps](#steps), the plugin part): catalog plugin
  `version: v0.3.0`, or the local plugin of the checkout, then restart Traefik. `upgrade.sh` reminds you of this at
  the end; it does not restart Traefik.
- **`trustedProxies`** (optional, new): for sites behind a CDN or another proxy. Set it together with the
  entrypoint's `forwardedHeaders.trustedIPs` ([Behind a CDN or another proxy](../guides/behind-a-proxy.md)).
- **`engineKeyFile` and `trustedProxies` are accepted only on a middleware whose name ends in `@file`** (Traefik's
  file provider).

Rolling back to 0.1.7 needs no edits to `openwaf.yml`. If you set `trustedProxies`, take it out together with the
CDN ranges in the entrypoint's `forwardedHeaders.trustedIPs` ([Back to 0.1.7](#roll-back)).

## Upgrading from 0.1.6 to 0.1.7

The [steps](#steps) as usual: `git checkout v0.1.7`, `wafc pull`, `wafc up -d`, `openwaf apply`. 0.1.6 does not have
`deploy/upgrade.sh` yet; to use it for this upgrade, run the copy from the tag
([Upgrading from 0.1.6 or older](#upgrade-with-the-script)). The engine image and the engine's files are unchanged,
so `up -d` does not re-create the engine and the `--force-recreate` line is not needed. The Traefik plugin is
unchanged: no plugin update or Traefik restart.

- **`OPENWAF_ENGINE_KEY_GID`** (optional, new): for a Traefik that runs as a non-root user. After setting it, add the group to
  Traefik, re-create the backend (`wafc up -d`) and run `openwaf key --rotate` ([Engine key](../guides/engine-key.md#traefik-as-a-non-root-user)). Unset: no change.
- **The backend service has `group_add`**: the group of `OPENWAF_ENGINE_KEY_GID`, by default `999`, the backend's
  own group (no change).

Rolling back to 0.1.6 needs no edits to `openwaf.yml`.

## Upgrading from 0.1.5 to 0.1.6

The [steps](#steps) as usual: `git checkout v0.1.6`, `wafc pull`, `wafc up -d`, `openwaf apply`. The engine image
and the engine's files are unchanged, so `up -d` does not re-create the engine and the `--force-recreate` line is not
needed. The Traefik plugin is unchanged: no plugin update or Traefik restart.

- **`openwaf apply` no longer writes to `openwaf.yml`.** A rate limit written by hand without `collection` keeps the
  record it used in the last apply (from the backend's state, `rate-removed.json`); changes made with the CLI, UI,
  MCP or REST API still save `collection` in the file.
- **Country database:** updates are now also checked per country your rules use, and against the database in use
  30 days ago (see [Countries and networks](../guides/countries-networks.md)). The first new database after the
  upgrade starts the copies for that check with the database in use, in `data/backend/lists/history/geo/` (then
  at most one a week). A country database
  held by 0.1.5 is shown as a stale hold with nothing to accept; the next download is checked again.
- **Lists:** their `state.json` is saved after each list. The first round after the upgrade records the SHA-256 of every
  list in use.

Rolling back to 0.1.5 needs no edits to `openwaf.yml`, but 0.1.5's `openwaf apply` writes a `collection` into
`openwaf.yml` once for every rate limit that has none (written by hand), in file order: the counters of those rules
can start again. 0.1.5 does not use `data/backend/lists/history/geo/`, and it cannot accept a country database held by 0.1.6
(the next download is checked again).

## Upgrading from 0.1.4 to 0.1.5

The [steps](#steps) as usual: `git checkout v0.1.5`, `wafc pull`, `wafc up -d`. The engine image is new
(CRS 4.32.0 on ModSecurity 2.9.17), so `up -d` re-creates the engine (skip the `--force-recreate` line when it
printed "...openwaf-engine-1 Recreated"). `engine/allow-nginx.conf` now has `server_tokens off`; `openwaf-allow`
loads it when it is re-created (`wafc up -d --force-recreate openwaf-allow`, optional). The Traefik plugin is
unchanged: no plugin update or Traefik restart.

- **Exclusions for rule 942190:** CRS 4.32.0 moved its `exec ... xp_cmdshell` and `select ... user(` checks to the
  new rule 942570. An exclusion for 942190 needs 942570 as well.
- **Multipart is checked more strictly**, in monitor mode too: ambiguous part headers are refused with `400`, and a
  file part whose `filename` and `filename*` differ is refused (rule `200005`). Some clients send that for
  non-ASCII file names (e.g. .NET `HttpClient`): see the [body-limits guide](../guides/body-limits.md#good-to-know)
  for an exception scoped to one upload path. A multipart body without its final boundary is now refused by the
  engine's own rules (`400`, both modes) instead of `4109025` / `4109026`.
- **Log categories:** the engine's refusals of malformed requests (`200003`, `200004`, `200009`, `200016`,
  `200017`, and the `200005` file-name check) are logged as **Protocol violation**, other body parse errors
  (`200002`) as **Not fully inspected** (before: "Other").

Rolling back to 0.1.4 needs nothing besides the [roll back](#roll-back) steps: `openwaf.yml` is unchanged.

## Upgrading from 0.1.3 to 0.1.4

The [steps](#steps) as usual: `git checkout v0.1.4`, `wafc pull`, `wafc up -d`. **Do not skip the
`--force-recreate openwaf-engine` line** unless `up -d` printed "...openwaf-engine-1 Recreated":
`engine/waf-vhosts.conf` changed (a cut-off request body gets `400` instead of `500`), and only a re-created engine
loads it. Without it nothing breaks - such requests keep getting `500`. `openwaf apply` writes two new kinds of
files next to the rule files (`openwaf-multipart.lua`, `openwaf-*.asis`); an engine without the backend copies them
from `engine/rules/` (all files, not only `*.conf`). The Traefik plugin is unchanged: no plugin update or Traefik
restart.

**Before the upgrade: entries 0.1.4 refuses.** `openwaf.yml` is refused when it is loaded if `ip_allow`, `ip_block`
or an access rule has an IPv6 zone (`fe80::1%eth0`), a netmask instead of a prefix length, or a prefix with a
leading zero, or if `ip_allow` or an access rule with `action: only` is wider than a /8 (IPv4) or a /16 (IPv6).
`openwaf ip del` cannot remove such an entry then: **edit `openwaf.yml` by hand** (drop the `%...` part, write the
prefix length, narrow the range) and run `openwaf apply`. **Custom rules** that use `setenv` with a macro in the
variable name (e.g. `setenv:%{tx.name}=1`) are refused too: write the name out (a macro in the value is fine).
Check the file before you switch, with the new image:

```sh
docker pull ghcr.io/zeeemughal/openwaf-backend:0.1.4
docker run --rm -i --entrypoint openwaf ghcr.io/zeeemughal/openwaf-backend:0.1.4 validate - < data/backend/openwaf.yml
```

An engine list file that is not one plain IP / CIDR per line now stops `openwaf apply` with "run `openwaf lists
update`". `openwaf logs` prints `pass` instead of `200` for requests the engine let through; scripts that parse the
CLI output may need a change (the REST API's `status` is unchanged).

**Apps.** App settings (`mode`, `paranoia`, `inbound_threshold`, `limits`) are now enforced, path by path the way
Traefik routes ([Apps](../guides/apps.md)). `openwaf app set`, `configure` and `confirm` move a host's `sites:`
settings into the app (the strictest of each) and list anchor routes that would get looser settings. Without
`apps:` nothing changes.

**Rate limits start from zero once for some rules.** The counters and bans of rules in the `resource` collection
(`openwaf rate list` shows each rule's collection) are reset when 0.1.4's rules are applied: the engine now keeps
them in a record with another name, so that requests running at the same time are all counted. A client that was
banned by such a rule can send again until it goes over the limit again. Rules in `session` and `user` are not
affected. The old records expire on their own; nothing to clean up. A ban now lasts `penalty` seconds from the
last refused request.

**List updates.** Normal churn is applied by itself; only abnormal updates are held
([Countries and networks](../guides/countries-networks.md)). An update that 0.1.3 refused needs nothing: the next
automatic round checks it again. Accepting a held update now needs the SHA-256 of the list you reviewed:
`openwaf lists update NAME --accept-large-change --sha256 HEX` (shown by `openwaf lists status`), and, for a list
beyond the hard limit, also `--beyond-hard-cap`. **Breaking** for scripts that accept without `--sha256`.

**Update notice.** The backend asks GitHub's API once a day for the latest release and shows a newer one in
`openwaf status`, the API and the web UI. Nothing is downloaded or installed. `update_check: false` in
`openwaf.yml` turns it off (no request at all).

## Upgrading from 0.1.2 to 0.1.3

The [steps](#steps) as usual: `git checkout v0.1.3`, `wafc pull`, `wafc up -d` (re-creates the backend and the UI),
`openwaf apply`. The engine and the plugin did not change: `up -d` does not re-create the engine and no Traefik
restart is needed (skip the `--force-recreate` line, unless your engine was not re-created since 0.1.1 - see
`network_exempt_paths` below). Before and after, check these:

- **The REST API (and MCP over HTTP) listen on a Unix socket** shared with the web UI container
  (`openwaf-sockets` volume) instead of the `openwaf-ui` network. `OPENWAF_LISTEN_HOST=openwaf-api` and
  `OPENWAF_MCP_HOST=openwaf-api` in `deploy/.env` are no longer used - remove them. `docker compose ... up -d`
  re-creates the backend and the UI (the backend leaves the `openwaf-ui` network). If you reach the API over TCP
  with your own setup, set `OPENWAF_LISTEN_SOCKET=` (empty) in `.env`.
- REST API: `DELETE /api/ip/{list}/{ip}` and `DELETE /api/rate-limits/{name}` are now `DELETE /api/ip/{list}?ip=...`
  and `DELETE /api/rate-limits?name=...` (update your own scripts; the UI, CLI and MCP need nothing).
- **`GET /api/sites` (and `openwaf sites --json`, the MCP `sites` tool) changed shape:** one entry per host in
  `discovered[]`, with its Traefik routers in `routers[]`; `router`, `entrypoints`, `middlewares` and `labels` are no
  longer at the top level of an entry. New: `unhosted_routers`, `tcp_routers` and the top-level `middlewares`.
  Scripts that read the old fields need updating (0.1.x makes no compatibility promise yet).
- The dashboard can now be published on a domain: [Publish the dashboard on a domain](../guides/web-ui.md#publish-the-dashboard-on-a-domain)
  (`OPENWAF_UI_DOMAIN` + `docker-compose.ui-public.yml`; it replaces the hand-written Traefik labels of earlier
  versions' "Remote access" section). With `OPENWAF_UI_DOMAIN` set the backend needs an API token of 32 or more
  characters, and every compose command must name the override file too (put it in `wafc`). Without it nothing
  changes: the SSH tunnel as before.

- **`countries.exempt_paths` becomes `network_exempt_paths`** (top level), shared by the country, Tor / VPN /
  datacenter and direct-IP rules - so Let's Encrypt keeps renewing with network blocks on. It moves automatically on
  the first load. `/.well-known/` is kept (or added back) while `block_direct_ip` is on, because direct-IP blocking
  always exempted it - it then also exempts the country rules if you had removed it there. Entries the new check
  refuses (`/`, `;`, `+`, `%`, `//`, dot segments) and entries past 20 are dropped, each with a log line in the
  backend. Exemptions now apply only to plain `GET` / `HEAD` fetches (no query string, no body). Run `openwaf apply`.
  The exemption relies on the engine's raw-path check: an engine not re-created since 0.1.1 exempts nothing (see
  the `--force-recreate openwaf-engine` step [above](#steps)).
- **Log events:** the first collector runs after the upgrade re-derive the category, rule, `network` and `tags` of
  stored events, with your current global and per-site inbound thresholds (at most 20,000 events or 1.5 s per run, every 10 s
  by default: a million events take about 10 minutes; the action and score stay). The Logs page and `openwaf logs`
  work meanwhile; older events show their old category until they are converted.
- **Rolling back to 0.1.2:** rename `network_exempt_paths` back to `countries.exempt_paths` in `openwaf.yml` first
  (0.1.2 refuses the new key), then check the file with the **released** 0.1.2 image (pull it first: a local build
  tagged `:0.1.2` may be newer and accept the key):

    ```sh
    docker pull ghcr.io/zeeemughal/openwaf-backend:0.1.2
    docker run --rm -i --entrypoint openwaf ghcr.io/zeeemughal/openwaf-backend:0.1.2 validate - < data/backend/openwaf.yml
    ```

    With the web UI, set `OPENWAF_LISTEN_HOST=openwaf-api` (and `OPENWAF_MCP_HOST` if you used it) in `deploy/.env`
    again, and stop using `docker-compose.ui-public.yml`. The events database keeps working (0.1.2 ignores the new
    columns).

## Upgrading from 0.1.1 to 0.1.2

- **Body limits move into `openwaf.yml`.** `openwaf apply` now sets the engine's body and field ceilings itself
  ([`limits`](../reference/configuration.md#limits-request-body-limits)); with the backend,
  `MODSEC_REQ_BODY_NOFILES_LIMIT` and `MODSEC_ARGUMENTS_LIMIT` in `deploy/.env` no longer apply. If you raised them,
  set `limits:` in `openwaf.yml` - ideally only for the sites and paths that need it
  ([Body size and field limits](../guides/body-limits.md)).
- **Monitor mode no longer refuses large bodies**; it logs them. Check the logs (category "Body limit" / "Too many
  fields") before switching a site to block.
- `engine/waf-vhosts.conf` changed (the gate judges the raw request path): the `--force-recreate openwaf-engine` step
  [above](#steps) loads it. **Do not skip that step for 0.1.2**: its `up -d` does not re-create the engine (the
  engine's compose settings did not change). With the old file no path limit is raised (the site's limit applies).
- **The first limit change writes `limits:`** at the top level and under every site of `openwaf.yml` (the preview's
  diff does not show that); 0.1.1 refuses such a file - see the rollback note below.
- **Rolling back to 0.1.1:** 0.1.1 refuses an `openwaf.yml` with `limits:` (unknown keys are errors), and every change
  made with 0.1.2 writes `limits:` for the global settings and every site. Remove those keys (or restore your copy
  of the file) before you start the 0.1.1 backend - see [Roll back](#roll-back) for the check.

## Upgrading an install from before 0.1.0

0.1.0 adds [engine authentication](../guides/engine-key.md): the engine refuses every request without the engine
key. **The `511` window starts at `wafc up -d`** (step 3): from then on the old plugin's requests are refused and
visitors get `511`, until the new plugin with `engineKeyFile` is loaded (step 5). To avoid that, take the WAF out of
Traefik's path for that time - your sites are unprotected meanwhile, so prepare everything first. In this order:

1. **Prepare** (the WAF stays in the path):
    - Make the key folder in Traefik's dynamic configuration directory and set `OPENWAF_KEY_DIR` in `deploy/.env`
      (Dokploy: [step 2](../getting-started/dokploy.md#2-make-a-folder-for-the-engine-key); plain Traefik:
      [step 3](../getting-started/traefik.md#3-make-traefiks-dynamic-folder-and-the-engine-key-folder)). Without
      it, `docker compose` refuses to start the backend.
    - `git fetch --tags && git checkout v0.1.8` (the latest release; it includes 0.1.0's changes), then **get the new images first**: `wafc pull` (released images) or
      `wafc build` (if you built from source before, keep building: the build file in `wafc`). A build takes minutes;
      done now, it does not add to the unprotected time.
2. **Take the WAF out of Traefik's path:** take the middleware off the entrypoints
   ([exact edit](../getting-started/turn-off.md#take-the-middleware-off-the-entrypoints) - remove the emptied
   `middlewares:` and `http:` keys too: an `http:` holding only an empty `middlewares:` makes Traefik crash-loop) and restart Traefik.
3. `wafc up -d`, `wafc up -d --force-recreate openwaf-engine` (the engine with the key gate),
   `docker exec openwaf-backend openwaf apply` (creates the key and the gate file).
4. **In Traefik's dynamic `openwaf.yml`**: remove `engineKey: ...` if you had it (the plugin now refuses a middleware
   with it), and add `engineKeyFile:` with the key's path inside the Traefik container. Check with
   `docker exec <traefik> test -r <that path>`.
5. **Update the plugin** (above): the local plugin of this checkout, or the catalog plugin **v0.3.0** (on Dokploy
   the default now - [step 6](../getting-started/dokploy.md#6-turn-it-on-static-configuration); the catalog v0.1.0
   does not work).
6. **Put the middleware back** on the entrypoints, restart Traefik, and check: `openwaf status` must show
   `engine auth: enforced`, and `openwaf test` must pass.

Other changes in 0.1.0:

- **Rate limits:** at most 30 rules (was 50). Each rule now stores its counter slot (`collection`) in
  `openwaf.yml`; the first apply adds it, so the file is rewritten once (comments are lost). The counters move, so
  every rate-limit counter starts from zero once and running bans end at the upgrade.
- **List updates** that change a list a lot are refused until you accept them with
  `openwaf lists update --accept-large-change NAME` ([how](../guides/countries-networks.md#a-held-update)).
- **Statuses:** `511` is reserved for engine authentication; a `status: 511` in `openwaf.yml` or in custom rules is
  refused. Custom rules may no longer use continuation lines (a line ending in `\`): put each directive on one line
  ([Custom rules](../guides/custom-rules.md)).
- **Settings in `.env`:** `deploy/docker-compose.yml` now passes every backend variable on from `deploy/.env`. If
  you used a `docker-compose.override.yml` only for backend variables, you can move them to `.env`.
- The engine's rate-limit counters always start from zero when the engine container restarts.

## Roll back

!!! note "Back to 0.1.7 from 0.1.8"
    `openwaf.yml` needs no edits. If you set `trustedProxies`: the plugin of 0.1.7 and the catalog plugin v0.2.0
    ignore it without a message (they have no such field, and Traefik drops unknown keys). That leaves the CDN in
    `forwardedHeaders.trustedIPs` without `trustedProxies` - the setup
    [Behind a CDN or another proxy](../guides/behind-a-proxy.md) warns about. Before you go back, remove
    `trustedProxies` from the middleware in Traefik's dynamic `openwaf.yml` **and** the CDN ranges from the
    entrypoint's `forwardedHeaders.trustedIPs` (static configuration). Then put the older plugin back (catalog
    `version: v0.2.0`, or the local plugin of the checkout) and restart Traefik once.

!!! note "Back to 0.1.6 from 0.1.7"
    `openwaf.yml` needs no edits, and 0.1.6 ignores `data/upgrade-backups/`. With `OPENWAF_ENGINE_KEY_GID`: the key
    file keeps its group and mode `0640` until 0.1.6 writes it again (`openwaf key --rotate`, or 0.1.6's
    `sudo ./engine-key.sh`); then it is `0600`, and a Traefik that runs as a non-root user can no longer read it.
    After the rotation's grace period the engine refuses the plugin's requests (`errorStatus`, or uninspected with
    `failOpen`). Do not rotate the key while you run 0.1.6 with a non-root Traefik.

!!! note "Back to 0.1.5 from 0.1.6"
    `openwaf.yml` needs no edits. 0.1.5's `openwaf apply` rewrites `openwaf.yml` once: it writes a `collection` into
    every rate limit that has none (written by hand), so the comments and formatting of the file are not kept.
    If 0.1.5 applies a new country database and you then upgrade again, the copies in `lists/history/geo/` are older
    than the database in use; this can hold an update that would otherwise apply, never the other way round.

!!! warning "Back to 0.1.3 from 0.1.4"
    0.1.3 refuses `apps:` and `update_check:` in `openwaf.yml`. Remove every app first (`openwaf app remove
    <name>`, or delete the `apps:` section) and the `update_check:` line, then check the file with the released
    0.1.3 image as below (`ghcr.io/zeeemughal/openwaf-backend:0.1.3`). A file saved by 0.1.4 without apps has no
    `apps:` key, and one with the default `update_check: true` has no `update_check:` key; `data/state/apps.json`
    is ignored by 0.1.3. Counters of `resource` rate limits start from zero again.

!!! warning "Back to 0.1.1 from 0.1.2"
    First remove every `limits:` mapping - at the top level **and** under each site - from
    `data/backend/openwaf.yml` (or restore your copy of the file). Then check the file with the **released** 0.1.1
    image:

    ```sh
    docker pull ghcr.io/zeeemughal/openwaf-backend:0.1.1
    docker run --rm -i --entrypoint openwaf ghcr.io/zeeemughal/openwaf-backend:0.1.1 validate - < data/backend/openwaf.yml
    ```

    Pull it first: if you built from source, your local `:0.1.1` tag may be a newer build, which accepts
    `limits:` and so proves nothing.

Rolling back from 0.1.x to a version before 0.1.0 brings back an engine without the key gate and a plugin that ignores
`engineKeyFile`; rolling forward again has the same `511` window as the upgrade. As for the upgrade, take the WAF
out of Traefik's path first if you cannot accept that window.

```sh
cd openwaf-traefik
git tag                              # pick the release you ran before
git checkout <previous tag>          # or a commit
cd deploy
wafc pull                            # released images of that tag; built from source: skip, use --build below
wafc up -d                           # the SAME files and profiles as the install; built from source: wafc up -d --build
wafc up -d --force-recreate openwaf-engine   # SKIP if `up -d` already printed "...openwaf-engine-1 Recreated"
docker exec openwaf-backend openwaf apply
docker inspect openwaf-backend --format '{{.Image}}'   # check: another image ID than before the rollback
```

The compose file of that tag names its own image version (commits before 0.1.0 had no released images: build them,
with `--build`). **Built from source:** without `--build`, `up -d` keeps the newer backend you built, because the
build is tagged with the release name - a mixed state that `docker inspect` above reveals. Back on released images
later? `wafc pull` without the build file brings the released ones back. Re-creating the engine takes it away for a few seconds (`502` or `504`, or uninspected with
`failOpen`). Then copy (Dokploy) or restart (plain Traefik) the plugin as above. Restore `data/backend` from your
[backup](backup-restore.md) if the newer version changed `openwaf.yml` in a way the older one does not accept
(`openwaf validate` tells you).

!!! warning "The UI network has another name in older versions"
    Some versions before 0.1.0 named the UI network differently (`openwaf-ui` instead of `deploy_openwaf-ui`). If the
    UI runs and you leave out `--profile ui`, compose cannot remove the network ("has active endpoints") and stops
    half-way: the engine and the backend are left stopped and **every site answers `502`**. Always include
    `--profile ui` when the UI runs.

### Stuck containers after a failed `up`

If `docker compose up -d` stopped half-way, it can leave containers named `<id>_<name>` behind (state `Created`):

```sh
docker ps -a --format '{{.Names}}\t{{.Status}}' | grep -E '^[0-9a-f]+_'   # e.g. f8f0b415c544_openwaf-backend
docker rm <each of those names>
wafc up -d                             # with the right files and profiles
```

An empty network left behind by the older version (`docker network ls`) can be removed with
`docker network rm <name>` once no container uses it.
