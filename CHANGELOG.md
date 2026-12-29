# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.8] - 2026-12-30

### Upgrade notes
- **The Traefik plugin changed** (new option `trustedProxies`, and the stricter `@file` name rule for `engineKeyFile`
  and `trustedProxies`, see Changed). Local plugin: after the checkout, update the plugin in Traefik (plain Traefik:
  restart it; Dokploy: copy the plugin again and restart). Catalog plugin: change `version:` to **v0.3.0** and
  restart Traefik. Restarting Traefik takes the sites offline for a few seconds; see the upgrade guide.
- **`trustedProxies` must be set together with the entrypoint's `forwardedHeaders.trustedIPs`** (the same proxies,
  on every inspecting instance behind that entrypoint), and read the notes on shared CDN ranges first: see the guide
  [Behind a CDN or another proxy](https://zeeemughal.github.io/openwaf-traefik/guides/behind-a-proxy/). Unset: no
  change.
- Coming from 0.1.6 or older: read the 0.1.7 upgrade notes first (`deploy/upgrade.sh` is not in the checkout yet).

### Added
- **Plugin option `trustedProxies`** for sites behind a CDN or another proxy: addresses / CIDR ranges (IPv4 and
  IPv6) of the proxies in front of Traefik. When the peer is one of them, the plugin reads `X-Forwarded-For` from right
  to left, skipping trusted entries, and sets `X-Real-Ip` to the first untrusted address - for the engine (logs, rate
  limits, IP lists, countries) and for the app. From any other peer, forwarded headers are ignored. An entry that is
  not an address stops the walk (the last trusted address is used); all entries trusted: the leftmost. Vendor headers
  are never read; `X-Forwarded-For` is passed on unchanged. Accepted only on inspecting file-provider middlewares; an
  invalid entry or a range wider than `/8` (IPv4) / `/16` (IPv6) stops the middleware from loading. Unset: no change.
  Set it together with the entrypoint's `forwardedHeaders.trustedIPs`, and read the guide's notes on shared CDN
  ranges. Guide: Behind a CDN or another proxy. The catalog plugin has the option from v0.3.0 on.

### Changed
- `engineKeyFile` (and `trustedProxies`) are refused on a middleware whose name does not end in `@file`, also on a
  name without a provider.

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.8` and `ghcr.io/zeeemughal/openwaf-ui:0.1.8`
  (`deploy/docker-compose.yml`). **Engine image and `engine/` files unchanged:** `docker compose up -d` does not
  re-create the engine (the compose file changed only in the image tags).
- **Traefik plugin changed: catalog v0.3.0.** Update the plugin in Traefik and restart it (see Upgrade notes);
  `deploy/upgrade.sh` says so at the end, but does not do it.
- Release asset `openwaf-traefik-0.1.8.tar.gz` (+ `.sha256`): the install files of `git clone --branch v0.1.8`
  for the released images, in a folder `openwaf-traefik-0.1.8/`, built by `tools/release-bundle.sh` from the tag.
- Upgrade: `sudo ./upgrade.sh v0.1.8` in `deploy/`, or `git checkout v0.1.8`, pull the images,
  `docker compose up -d`, `openwaf apply`; then the plugin - see the upgrade guide. `openwaf.yml` is unchanged;
  rolling back to 0.1.7 needs no edits to it. If you set `trustedProxies`, remove it from the middleware and the CDN
  ranges from the entrypoint's `forwardedHeaders.trustedIPs` before you go back: the 0.1.7 plugin ignores the option
  without a message. Then put the older plugin back and restart Traefik once (upgrade guide, Roll back).

## [0.1.7] - 2026-12-30

### Upgrade notes
- **From 0.1.7 on, `deploy/upgrade.sh` upgrades** (`cd <checkout>/deploy && sudo ./upgrade.sh vX.Y.Z`, see Added).
  A checkout of 0.1.6 or older does not have the script yet: for this upgrade, run the copy from the `v0.1.7` tag
  in `<checkout>/deploy` (`sudo` for the `git` commands if the checkout belongs to root), as the upgrade guide shows:
  `git fetch --tags`, then
  `script=$(mktemp) && git show v0.1.7:deploy/upgrade.sh > "$script" && sudo sh "$script" v0.1.7; rm -f "$script"`.
  Or use the manual steps once. Coming from a much older version, read the upgrade notes of every version in between
  first.
- **Traefik as a non-root user:** the new optional `OPENWAF_ENGINE_KEY_GID` in `deploy/.env` gives the engine key
  file that group and mode `0640`. After setting it, add the group to the Traefik service, re-create the backend
  (`docker compose up -d`) and run `openwaf key --rotate`: a key file written before keeps `0600` until then
  (`openwaf status` warns). See the engine key guide. Unset: no change.
- **The backend service has `group_add`** in `deploy/docker-compose.yml`: the group of `OPENWAF_ENGINE_KEY_GID`,
  default `999`, the backend's own group (no change).

### Added
- **`deploy/upgrade.sh [vX.Y.Z]`:** the upgrade steps in one command, run on the host from the checkout
  (`cd <checkout>/deploy && sudo ./upgrade.sh v0.1.7`; without a version: the latest release the update check found).
  Before anything changes it checks the checkout (no local changes to tracked files), the tag (a newer `vX.Y.Z`;
  `--force` for the same or an older one), that the compose command matches the running containers (it uses
  `COMPOSE_FILE` / `COMPOSE_PROFILES` from `deploy/.env`, or `OPENWAF_COMPOSE`; `--skip-compose-check` skips it),
  makes a backup of `.env` and `data/backend` (a consistent copy of `events.db`) in `data/upgrade-backups/` (the
  newest 2 are kept after a successful upgrade), and validates `openwaf.yml` with the
  new backend image. Then `git checkout`, `pull` (or `--build`), `up -d`, the engine re-created when its files
  changed, `openwaf apply` and `openwaf status`. `--dry-run` prints the commands. The backend still has no Docker
  access: it never runs the script (#98).
- **Check now** for the update notice: web UI (Overview banner and Settings → Updates), `openwaf update-check`,
  `POST /api/update/check` and the MCP tool `update_check`. At most one request a minute (GitHub's limit for
  unauthenticated requests is per IP address); nothing is sent with `update_check: false`. The notice now shows the
  upgrade command (#98).
- **`OPENWAF_ENGINE_KEY_GID`:** Traefik running as a non-root user can read the engine key: the backend (and
  `deploy/engine-key.sh`) give the key file that group and mode `0640`. See the engine key guide (#99).

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.7` and `ghcr.io/zeeemughal/openwaf-ui:0.1.7`
  (`deploy/docker-compose.yml`). **Engine image and `engine/` files unchanged:** `docker compose up -d` does not
  re-create the engine (the compose file changed only for the backend - `OPENWAF_ENGINE_KEY_GID` and `group_add` - and the UI image tag;
  the engine and allow services are unchanged).
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.**
- Release asset `openwaf-traefik-0.1.7.tar.gz` (+ `.sha256`): the install files of `git clone --branch v0.1.7`
  for the released images, in a folder `openwaf-traefik-0.1.7/`, built by `tools/release-bundle.sh` from the tag.
- Upgrade: `git checkout v0.1.7`, pull the images, `docker compose up -d`, `openwaf apply` (or the script from the
  tag, see Upgrade notes) - see the upgrade guide. `openwaf.yml` is unchanged; rolling back to 0.1.6 needs no edits.

## [0.1.6] - 2026-12-28

### Upgrade notes
- **`openwaf apply` no longer writes to `openwaf.yml`** (#91). A rate limit without `collection` in the file (written
  by hand) gets the record it had in the last apply, from the backend's state (`rate-removed.json`); CLI, UI, MCP and
  REST API changes still save `collection` in the file. If that state file is lost, such rules are assigned again in
  file order once (their counters start again). **Rolling back to 0.1.5 rewrites `openwaf.yml` once:** 0.1.5's
  `openwaf apply` writes the collections into the file.
- **A country database update is held when a country your rules use gains or loses much** (see Changed). A held database is kept in `lists/geo.refused.txt` and accepted by its SHA-256:
  `openwaf lists update geo --accept-large-change --sha256 <sha256>` (`openwaf lists status` shows it). A country
  database hold from 0.1.5 is shown as a stale hold with nothing to accept; the next download is checked again.
- **Copies for the 30-day check** are kept in `lists/history/geo/`. The first new database after the upgrade starts
  them with the database in use. Back up `lists/` with the rest of `data/backend`: missing or unreadable copies hold
  country database updates until you accept one.

### Changed
- **Country database (#95):** Country database updates now check gains and losses for every country a rule uses,
  blocked or allowed, IPv4 and IPv6, per update and against the database in use 30 days ago, with limits per source
  (user-country: 10% per update / 20% in 30 days, at most a `/8` (IPv4) or a `/20` (IPv6) per update and twice that
  in 30 days; DB-IP IPv4: 30%, four `/8`s; DB-IP IPv6: ranges check only). These
  checks catch wholesale changes, not a small range moved between countries. A held database is kept as
  `geo.refused.txt` and an accept builds exactly that download, bound to its SHA-256 (no new download, only from the
  source it was held for); a hold from 0.1.5 is shown as stale. A copy of the database in use is kept in
  `lists/history/geo/` at most once a week; missing or unreadable copies hold the update until it is accepted. The
  first download, a switch of the source and an accept start the copies afresh. With DB-IP, country rules get no
  per-country check for IPv6 (the countries guide says so; use user-country if that matters).
- **Lists (#88):** `lists/state.json` is written atomically after each list, with the SHA-256 of the list in use; an
  update interrupted between a list and its state entry is recorded by the next round. A hold is shown, and can be
  accepted, only while its held file is there with the recorded SHA-256 (otherwise a stale hold, nothing to accept).
  Every list download has one deadline for the whole request (300 s; 15 s per network operation), the update check
  10 s for the whole request. History copies are never overwritten and never left truncated. Only failed downloads
  age the list in use (#65).
- **Sites view (#87):** routers protected through a `chain` middleware are shown as inspected, resolved like the
  scoping plan (#75); `!Host(...)` is not taken as a fixed host (#42).
- **Engine key rotation:** the `openwaf key --rotate` message says that `openwaf serve` drops the previous key on its
  own after `OPENWAF_KEY_ROTATION_GRACE` (without `serve`: at the first change applied after that time) (#91).
- **Apply result:** `rate_state_saved` (`false`, and an error in the log, when the rate limits' state could not be
  saved after the rules were loaded). The stored collections are read in a fixed order.
- Static-file paths: the engine's rules and the plugin treat the same non-ASCII whitespace and control characters as
  not static (shared test fixture, #94).
- UI: more invisible characters are shown escaped, also in the top lists; `/mcp` sends `Pragma` and has its own
  answer when MCP over HTTP is not reachable (#94). Svelte 5.63 (Dependabot, #89).
- Audit trail: the actor is cut to 64 characters before `@` becomes `_at_` (#94).
- Docs (#92, #94, #87): the setup checks filter Traefik's start-up line about `acme-http@internal` (#24); the upgrade
  guide shows `COMPOSE_PROFILES` / `COMPOSE_FILE` in `deploy/.env` and says to update the images and the checkout
  together (with the engine's regex limit check); custom rules with `nolog,auditlog` lose their rule id in the
  event list (#72); `/mcp` on the published domain answers `421` with MCP over HTTP on, `502` with it off; "about
  50 KB" and "about 350 KB or more can" in the regex-limit notes.

### Fixed (tests and CI)
- e2e: `openwaf.yml` is unchanged after apply and a ban survives a later hand edit (40); monitor mode, site off and
  URL allowlist cases for the regex limit, with a block-mode control (60); the chain fixture moved to
  `tests/e2e/dynamic/`.
- The CI bundle check asserts the "no tag" refusal; `tools/release-bundle.sh` accepts `--untagged` in any position.
- `ui-image.yml` builds on main only for UI changes; every `v*` tag still builds and pushes.

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.6` and `ghcr.io/zeeemughal/openwaf-ui:0.1.6`
  (`deploy/docker-compose.yml`). **Engine image and `engine/` files unchanged:** `docker compose up -d` does not
  re-create the engine.
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.**
- Release asset `openwaf-traefik-0.1.6.tar.gz` (+ `.sha256`): the install files of `git clone --branch v0.1.6`
  for the released images, in a folder `openwaf-traefik-0.1.6/`, built by `tools/release-bundle.sh` from the tag.
- Upgrade: `git checkout v0.1.6`, pull the images, `docker compose up -d`, `openwaf apply` - see the upgrade guide.
  `openwaf.yml` is unchanged; rolling back to 0.1.5 needs no edits (0.1.5 rewrites the file once, see Upgrade notes).

## [0.1.5] - 2026-12-23

### Upgrade notes
- **Multipart: a file part whose `filename` and `filename*` differ is refused, in monitor mode too** (the engine's
  rule `200005`, ModSecurity 2.9.17). Some clients send that for non-ASCII file names (e.g. .NET `HttpClient`). If
  such uploads reach your sites, allow them for their upload path with a custom rule: see the body-limits guide
  ("Good to know"), which also has the global line.
- **Exclusions for rule 942190 need 942570 as well:** CRS 4.32.0 moved 942190's `exec ... xp_cmdshell` and
  `select ... user(` checks to the new rule 942570.
- Log categories of some engine refusals changed (see Changed).

### Security
- **Engine: CRS 4.32.0 on ModSecurity 2.9.17** (`owasp/modsecurity-crs` 4.32.0-apache-202612220412, was CRS 4.31.0
  on ModSecurity 2.9.15). Includes the CRS fixes for the published advisories GHSA-r5qm-vwh2-5phm (942190) and
  GHSA-xf3w-pvhr-9rj8 (932xxx), and the ModSecurity 2.9.16 / 2.9.17 security fixes. The e2e suite times both rule
  cases at the engine (bound 1 s).
- **ModSecurity 2.9.17 checks multipart bodies more strictly:** ambiguous part headers are refused with `400`, in
  monitor mode too (rules `200003`, `200004`, `200016`); a file part whose `filename` and `filename*` differ is
  refused by rule `200005`, also in monitor mode (see Upgrade notes).
- Docs build: mkdocs-material 9.8.3 (security release).

### Changed
- **Logs:** the engine's refusals of malformed requests (`200003`, `200004`, `200009`, `200016`, `200017`, and the
  `200005` file-name check) are logged as **Protocol violation**; other body parse errors (`200002`) as **Not fully
  inspected**, like their monitor-mode twin `4109019` (before: "Other").
- **Monitor mode removes only the PCRE flags of the engine's rule `200005`** (rule `4100007`, written by `openwaf
  apply`), so its file-name check still applies, like the engine's other multipart rules.
- **A multipart body without its final boundary is now refused by the engine's multipart rules** (`400`, both modes)
  instead of OpenWAF's `4109025` / `4109026`. JSON or XML that ends early still gets `4109025` / `4109026`.
- `engine/allow-nginx.conf` (deploy and e2e): `server_tokens off` (no nginx version in the `Server` header).
- UI: Svelte 5.62 (with the syntax it now asks for), Vite 8.4.4 and other dev tools (Dependabot); the UI build image's
  `node:26-alpine` digest updated.
- Backend dev tools: ruff 0.17.8. CI: `actions/upload-pages-artifact` 5.0.1.
- e2e on Traefik v3.8.3; the plain-Traefik guide's example uses `traefik:v3.8.3`.

### Fixed (tests and CI)
- The e2e scripts print the containers' logs themselves on a failure, before the stack is stopped (#55); the
  separate "Logs on failure" steps ran too late and are removed.
- The e2e suite's one-off root jobs (e.g. for `deploy/engine-key.sh`) run in a compose service `helper` with the
  pinned allow image, so Dependabot keeps its pin (#58); an e2e check for `server_tokens off`.
- "One log event per episode" counts only that episode's events and waits for the collector (#64).
- Load checks record every request (status, curl exit code, writer / sequence) and print the details on a failure
  (#63, cause still open); a request counts as OK only with `200` and no curl error. The engine burst check reports
  its answers.
- Tests close their SQLite connections, files and HTTP clients; `open_db()` closes the connection if preparing the
  schema fails; leaks found at garbage collection fail CI (#53).
- CI fails when the committed Python locks are out of date (`make lock`, #54).
- Multipart Lua tests use the real part names, as the engine does (#62).

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.5` and `ghcr.io/zeeemughal/openwaf-ui:0.1.5`
  (`deploy/docker-compose.yml`). **New engine image** (`sha256:99e897a1…`): `docker compose up -d` re-creates the
  engine. `engine/waf-vhosts.conf` is unchanged.
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.**
- Release asset `openwaf-traefik-0.1.5.tar.gz` (+ `.sha256`): the install files of `git clone --branch v0.1.5`
  for the released images, in a folder `openwaf-traefik-0.1.5/`, built by `tools/release-bundle.sh` from the tag.
- Upgrade: `git checkout v0.1.5`, pull the images, `docker compose up -d`, `openwaf apply` - see the upgrade guide.
  `openwaf.yml` is unchanged; rolling back to 0.1.4 needs no edits.

## [0.1.4] - 2026-12-22

### Security
- **Rate limits now count every request reliably, including concurrent and slow requests**, in every counter
  collection. Counters and bans of rules in the `resource` collection start from zero once (see Release). Rule ids
  and the stored `collection` of each rule are unchanged. New end-to-end checks (`tests/e2e/45-rate-concurrency.sh`,
  `rate_engine.py`) cover each collection through Traefik and at the engine. Known limits: see the rate-limits guide
  ("Good to know").
- **Rate limits: a ban lasts `penalty` seconds from the last refused request** (before: from the first refused one).
  A client that keeps sending while banned stays banned.
- **Rate limits: windows.** A rule's window starts with the client's first request in any rule of the same counter
  collection, not only with its first request in that rule; windows stay fixed. A request still in progress when a
  window ends adds 2 seconds to the client's next window, however long it ran past; these add up. A window never
  gets shorter.
- **Rate limits: more headroom for the internal "already logged" counter value.**
- **Multipart: a new check refuses malformed file parts** with `400` (rules `4109023` / `4109024`; log category
  "Protocol violation", monitor mode only logs). Ordinary forms are not affected; see the body-limits guide for
  exclusions. The check is a Lua script next to the rule files,
  `openwaf-multipart.lua`: `openwaf apply` writes it; an engine without the backend needs it from `engine/rules/`
  (copy all files there, not only `*.conf`).
- **IP addresses and networks are parsed strictly**: every IP / CIDR - downloaded lists (Tor, VPN, datacenter,
  crawler and Private Relay exemptions, the country database), `ip_allow` / `ip_block`, access rules, and values from
  the CLI, REST API and MCP - must consist only of hex digits, `.`, `:` and `/`, and is always written in canonical
  form. The generator refuses any engine list file that is not one plain IP / CIDR per line. A downloaded list in
  use that is not (stored by an older version) is compared with its valid entries only (every change check still
  applies) and rewritten without the others by the next update.
- Special-purpose address space refused in downloaded lists now follows the IANA IPv4 / IPv6 special-purpose
  registries, plus the transition prefixes that embed IPv4 addresses: added the documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20), benchmarking (198.18.0.0/15, 2001:2::/48), parts of
  192.0.0.0/24, 192.88.99.0/24, 6to4 (2002::/16), Teredo (2001::/32), ORCHID (2001:10::/28), IPv4-compatible
  (::/96) and SIIT (::ffff:0:0:0/96), 64:ff9b:1::/48, 100::/64, 100:0:0:1::/64 and 5f00::/16. With today's lists
  only four DB-IP rows exactly on these ranges are dropped; Tor, VPN, datacenter, crawlers, relay and user-country
  lose nothing.
- Events: rule metadata is read only from the engine's alerts (rule matches and interceptions), and the texts that
  choose the "Body limit" / "Too many fields" categories are matched only at the start of the engine's text.
- UI image: base image moved to `nginx/nginx-unprivileged:1.30-alpine` (nginx 1.30.9, Alpine 3.24.4). The old
  `nginxinc/nginx-unprivileged` repository stopped receiving builds at nginx 1.30.6 (2026-10-19) when upstream moved
  the image to the `nginx` namespace, so the UI image missed the nginx 1.30.7-1.30.9 security fixes.
- `openwaf-allow` (deploy) and the e2e helper containers: `nginx:1.29-alpine` -> `nginx:1.30-alpine` (stable, nginx
  1.30.9). The 1.29 mainline line gets no more releases. Same port (80), user and config.

### Added
- **Apps, part 2: app settings are enforced.** `apps:` takes `mode`, `paranoia`, `inbound_threshold` and `limits`;
  the engine applies them to every route of the app, path by path, the way Traefik routes (router priority,
  case-sensitive plain `PathPrefix`, `Host()` with any case / port / one trailing dot). Anything uncertain gets the
  host's strictest settings: unclean raw paths, ambiguous hosts (explicit priority, equal priorities, rules that give
  no route, catch-all routers that can win), routers of one host on different entrypoints, stale members, and no
  fresh copy of Traefik's routers (kept by the backend, read every 30 s; an apply never asks Traefik). The backend
  re-applies when the routing changes, at most once per 30 s. `openwaf app set` / `configure` / `confirm` move a
  host's `sites:` settings into the app (strictest of each) in one write and list anchor routes that get looser
  settings (`loosens`). The log collector takes the threshold of the request's route. Checked by a seeded fuzz
  through a real Traefik v3.8.1 and engine (tests/e2e/90-apps-scoping.sh): the engine's settings are never looser
  than those of the router Traefik picked, and equal the model. Matcher names are case-insensitive everywhere
  (`host(`, `PATHPREFIX(`); a `Host()` value with a trailing dot or a port gives no route (checked live).
- **Apps: follow-up checks** (#74). An app or route set to `off` turns the engine off for its paths (the e2e suite
  tells `off`, `monitor` and `block` apart through a real Traefik). A router without a fixed host that no inspecting
  OpenWAF middleware covers no longer makes a host ambiguous (the engine never sees its requests); `HostRegexp`
  POSIX classes (`alpha`, `digit`, `alnum`, `lower`, `upper`, `xdigit`) are understood (others still give the host
  the strictest settings); `openwaf app list` shows where an app's settings apply and why a host is ambiguous. Routes
  in a conflict are kept in `data/state/apps.json`; a stale or incomplete snapshot gives their hosts the strictest
  settings of the apps that claim them.
- **Update notice.** `openwaf serve` asks GitHub's API at most once a day (random delay; the first time 5-60 minutes
  after the start) for the latest release and shows a newer one in `openwaf status` (`update:` line), the REST API /
  MCP `status` (`update`) and the web UI (a banner on the Overview, dismissed per version; the last check under
  Settings → Updates). It only tells you - **nothing is downloaded or installed**. Only a strict `vX.Y.Z` version is
  taken from the answer (64 KB cap, verified TLS, 10 s each to connect and for the headers, one 10 s deadline for
  the body, no redirects); the release-notes link is built from it. **Privacy:** one HTTPS request a day to
  `api.github.com` with the generic User-Agent `openwaf-update-check` (no install id, host name, version,
  configuration or ETag); GitHub sees the server's IP address. New option `update_check` (default `true`); `false` =
  no request at all. A blocked request, no internet or GitHub's rate limit only shows "could not check".
- **Apps, part 1 (membership only).** `apps:` in `openwaf.yml` groups routes (a host, or a host + path prefix) into
  apps. Membership: anchors (`routes:`) > an `app:` option on a file-provider OpenWAF middleware > automatic joining
  (`auto_join`, default on) by the same backend URL *name*, the same Dokploy app (router names, only when Dokploy's
  own `dokploy-service-app@file` service is in Traefik's API) or the same Traefik service - **never by IP address**
  (container IPs are reused and swapped). Two apps claiming one route, or its `web` / `websecure` routers resolving
  to different apps: a conflict (it joins neither). Settings are compared per setting; an automatic member keeps its
  stricter values until you confirm (`openwaf app confirm`, written as an anchor). Last-known membership in
  `data/state/apps.json` with a 10-minute grace period for redeploys; joins / leaves in the audit trail. Suggested
  apps (route groups without an app) and possible members (same IP right now, never automatic). CLI `openwaf app
  list|set|remove|configure|confirm`, REST `/api/apps`, MCP tools `apps`, `app_set`, `app_remove`,
  `app_configure`, `app_confirm`, and a read-only **Apps** page in the web UI. Guide: docs/guides/apps.md.
- Router rules are read with Traefik's precedence (`&&` before `||`, checked against a live Traefik v3.8.1); any
  rule that cannot be classified with certainty gives no route. An `app:` option is authoritative only on a file
  router with a file middleware; elsewhere it is an automatic claim, never for apps with `auto_join: false`.
  Suggested apps list why each route is in the group and flag routes linked only by Docker router names.

### Changed
- **List updates are automatic for normal churn; only abnormal ones are held.** 0.1.3 refused routine X4BNet
  datacenter updates because one new provider's IPv6 `/29` allocation exceeded the IPv6 limit of a `/32`, so lists
  went stale. The limits are now calibrated on a year of the X4BNet datacenter + VPN lists (largest gross added space
  of the datacenter list: IPv4 0.92 x `/8` in a day, 1.11 in 30 days, 1.27 in 37, 2.15 in 90; IPv6 - changing daily
  only since 2026-10-30, so these rest on **46 days** of data - 0.51 x `/24` in a day, 1.56 in 30 days). An update is
  held when it adds, compared with the list in use, a `/8` (IPv4) or a `/23` (IPv6) or more, or more than half of the
  list's space (at least `/16` / `/44`); added space is still counted gross (a swapped `/8` is held). The entry rule
  (more than half added or removed), the address removal rule, `/8` / `/16` entry widths and the hard limits for
  accepted updates (four `/8`s / a `/20`) are unchanged.
- **A 30-day budget against changes split into pieces**: an update is also held when it adds two `/8`s / a `/22` or
  more compared with the list in use 30 days ago (accepted copies kept compressed in `lists/history/<name>/`), and,
  for 30 days after a hold, when the list would hold a day's allowance or more of the held space - a held change does
  not come back whole or in large pieces, while the day's routine churn still applies.
- **A held update is checked again with every download**: the list in use stays, and the next normal download is
  applied by itself (also when the source goes back to the list in use). An abnormal list that keeps coming back,
  whole or in pieces, is never applied by itself - only `--accept-large-change` applies it. If
  the source has moved on to a normal list meanwhile, accepting applies that one ("the held list is gone"). A list in
  use that is old because downloads failed gets more room - two `/8`s / a `/22` after a week, three `/8`s / a `/21`
  after a month, never more - and the age stops when a hold starts (a lost `state.json` or a hold from 0.1.3 gets the
  strictest limit), so waiting never wears a hold down.
- **Tor / VPN / datacenter in `monitor` mode use a held list** (it only logs) in its own rules file
  (`<name>-held.txt`), unless it has too many new entries; `block` always uses the list in use, the last accepted one
  - also when a switch is interrupted. Crawler and relay exemptions never use a held list.
- One list update at a time (a second one fails at once); a `state.json` of the wrong shape is ignored.
- **An accept applies only the list the admin reviewed** (closes
  [#17](https://github.com/zeeemughal/openwaf-traefik/issues/17)): `openwaf lists update NAME --accept-large-change
  --sha256 HEX` (REST `expected_sha256`; the UI sends the SHA-256 of the list it showed; MCP the same, never beyond
  the hard limit). The SHA-256 is shown next to the summary in `openwaf lists status`, `openwaf status` and the UI. If
  the held list changed since (a newer download held meanwhile), nothing is applied and the error names the new one.
  One list per accept; an accept without the SHA-256 is refused (400) with how to get it. **Breaking** for scripts that
  accept without it.
- **Accepting beyond the hard limit:** a held list that adds more than four `/8`s / a `/20` (the X4BNet datacenter
  IPv6 reorganisations of August and October 2026 did) can be accepted with `--accept-large-change NAME
  --beyond-hard-cap --sha256 HEX` (REST / UI `beyond_hard_cap`, **Accept beyond the hard limit…**): only the held list's exact
  bytes (SHA-256), entry checks still applied, the summary shown first and recorded in the audit trail with the
  SHA-256. Automatic updates never go beyond it. An installation stuck since such a rebuild accepts the held list once.
- Replayed day by day through the shipped update code (X4BNet, Dec 2025 - Dec 2026, starting afresh after each
  reorganisation of the source): no hold on any routine day - datacenter 0 of 256 + 48 days, VPN 0 of 256 + 123 + 48.
  The datacenter IPv6 rebuild of 2026-10-29 (about 2.1 x `/20`) is held, as intended; accepted
  beyond the hard limit on that day, the 49 routine updates after it applied by themselves (0 holds).
- **Readable reasons** in `openwaf status`, the UI (**update held**, **held list used in monitor mode**) and the audit
  trail: `IPv6: added ~1.1 x /29 (0.065% of the list), removed ~14 x /29 (0.8% of the list); entries: 22 added, 42
  removed of 54581`. The state's `refused` entry gains `since`, `problem` and `summary` (and `used_by_monitor` in
  `openwaf status`); a failed `lists update` names held lists separately ("updates held for review: datacenter").
  Upgrade: an update 0.1.3 refused needs nothing - the next automatic round checks it again with the new limits.
- Backend image on Python 3.15 (`python:3.15-slim`, was 3.12); same Debian 13 base and SQLite 3.46.1. Every locked
  dependency installs from a wheel on 3.15 (amd64 and arm64). CI runs the backend tests on 3.12 (the supported floor)
  and 3.15.

### Fixed
- **A request body that is cut off gets `400`, not `500`** (#35). JSON or XML that ends early and a multipart body
  without its final boundary made the engine answer `500` before any rule ran. Now it answers `400` - **in monitor
  mode too**: such a body is never passed on. It is logged as blocked, "Not fully inspected" (`4109025`; in monitor mode `4109026`, "malformed body: refused in
  monitor mode too"). Another engine error at the same point is answered `400` the same way and logged as "engine
  error before inspection" (`4109029`). A rule's own `status:500` still answers `500`. A client on `ip_allow` or an
  `url_allow` path still gets the engine's `500` for such a body (as before). This needs the new
  `engine/waf-vhosts.conf` (**re-create the engine container**, see the upgrade guide) and the answer files
  `openwaf-body-refused.asis` and `openwaf-engine-error.asis` in the rules dir (`openwaf apply` writes them; an
  engine without the backend copies them from `engine/rules/`).
- **Rate limits keep counting after rules are replaced** (#20). A removed rule's counters stayed in each client's
  record until they expired (up to the ban, 1 h). One record holds about 13 counters (measured again: an IPv6
  client, every counter at its ban value), so replacing more than 3 rules of a collection could make a client's
  record too large to store, and ModSecurity then silently stopped counting that client. Now the backend remembers
  removed rules for 2 hours (`rate-removed.json` in its state directory, at most 300) and the generated rules delete
  their counters (and expiry) when a client's collection is opened. Kept rules and rules re-added with the same name
  keep their counters and bans. The e2e suite replaces all 30 rules for a client that still holds the old counters
  and checks that each new rule bans, with all 30 bans stored at once.
- **Logs no longer show the engine's `200` as if it were the app's answer** (#38). The engine never sees the app's
  response: for requests it let through (not blocked, status below 400) `openwaf logs` now shows `pass` instead of
  `200`, and the web UI's event page "passed to the app"; a 4xx no rule blocked (e.g. `408`) keeps its number. The
  stored and API `status` is unchanged (the engine's answer) and documented as such.
- **Custom rules: `setenv` with a macro in the variable name is refused**, like `setenv:OPENWAF_*` (the
  `OPENWAF_*` names are OpenWAF's own). A macro in the value is fine.

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.4` and `ghcr.io/zeeemughal/openwaf-ui:0.1.4`
  (`deploy/docker-compose.yml`). The engine image is unchanged; **`engine/waf-vhosts.conf` changed** (a cut-off
  request body gets `400`), so the engine container must be re-created. `openwaf-allow` moves to
  `nginx:1.30-alpine`.
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.** `plugin/` has not
  changed since 0.1.1.
- Release asset `openwaf-traefik-0.1.4.tar.gz` (+ `.sha256`): the install files of `git clone --branch v0.1.4`
  for the released images, in a folder `openwaf-traefik-0.1.4/`, built by `tools/release-bundle.sh` from the tag
  (the same bytes on macOS and Linux).
- Upgrade: `git checkout v0.1.4`, pull the images, `docker compose up -d`, **`docker compose up -d
  --force-recreate openwaf-engine`**, `openwaf apply` - see the upgrade guide, which lists what to check:
  - **refused at load** (edit `openwaf.yml` by hand first, then `openwaf apply`): an IPv6 zone (`%...`), a netmask
    instead of a prefix length, or a prefix with a leading zero in `ip_allow`, `ip_block` or access rules;
    `ip_allow` and access rules with `action: only` wider than a /8 (IPv4) or a /16 (IPv6); custom rules with
    `setenv` and a macro in the variable name;
  - `openwaf logs` prints `pass` instead of `200` for requests the engine let through (scripts that parse the CLI
    output; the API value is unchanged);
  - an engine list file that is not one plain IP / CIDR per line stops `openwaf apply` ("run `openwaf lists
    update`");
  - **apps:** app settings (`mode`, `paranoia`, `inbound_threshold`, `limits`) are enforced; `openwaf app set` /
    `configure` / `confirm` move a host's `sites:` settings into the app;
  - **rate limits:** counters and bans of rules in the `resource` collection start from zero once; a ban now runs
    from the last refused request;
  - **list updates:** held updates, and an accept needs the list's SHA-256 (`--accept-large-change NAME --sha256
    HEX`; beyond the hard limit also `--beyond-hard-cap`) - breaking for scripts that accept without it;
  - **update notice:** one request a day to GitHub's API; `update_check: false` turns it off;
  - multipart: a new check refuses malformed file parts (rules `4109023` / `4109024`); see the body-limits guide.
- **Rolling back to 0.1.3:** remove `apps:` and `update_check:` from `openwaf.yml` first (0.1.3 refuses both keys;
  check the file with the released 0.1.3 image's `openwaf validate`, see the upgrade guide). A file saved without
  apps has no `apps:` key, and one with the default `update_check: true` has no `update_check:` key.

## [0.1.3] - 2026-12-16

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.3` and `ghcr.io/zeeemughal/openwaf-ui:0.1.3`
  (`deploy/docker-compose.yml`); the engine image and `engine/waf-vhosts.conf` are unchanged.
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.** `plugin/` has not
  changed since 0.1.1.
- Release asset `openwaf-traefik-0.1.3.tar.gz` (+ `.sha256`): the install files of `git clone --branch v0.1.3`
  for the released images (`deploy/`, `engine/`, `plugin/`, README, changelog, licence), in a folder
  `openwaf-traefik-0.1.3/`. Building the images from source (`docker-compose.build.yml`) needs the clone: `backend/`
  and `ui/` are not in it. Built by `tools/release-bundle.sh` from the tag with git's own gzip: the same bytes on
  macOS and Linux, so anyone can rebuild it and compare the SHA-256.
- Upgrade: `git checkout v0.1.3`, pull the images, `docker compose up -d` (re-creates the backend and the UI),
  `openwaf apply` - see the upgrade guide, which lists what to check:
  - the REST API and MCP over HTTP listen on **Unix sockets** shared with the UI container: remove
    `OPENWAF_LISTEN_HOST=openwaf-api` / `OPENWAF_MCP_HOST=openwaf-api` from `deploy/.env`;
  - `countries.exempt_paths` moves to **`network_exempt_paths`** by itself (also used by the network and direct-IP
    rules now);
  - **stored log events are re-derived** on the first collector runs (category, rule, network, tags - with the
    configured thresholds; action and score stay);
  - **API shape changes:** `GET /api/sites` (one entry per host with `routers[]`), and the `DELETE` routes for IPs and
    rate limits take the value in the query string;
  - optional: **the dashboard on a domain** (`OPENWAF_UI_DOMAIN` + `docker-compose.ui-public.yml`, a 32+ character
    API token).
- **Rolling back to 0.1.2:** rename `network_exempt_paths` back to `countries.exempt_paths` in `openwaf.yml` first
  (0.1.2 refuses the new key; check the file with the released 0.1.2 image's `openwaf validate`, see the upgrade
  guide); set `OPENWAF_LISTEN_HOST=openwaf-api` again if you use the web UI. The events database keeps working.

### Changed (UI)
- **Refresh shows what it does.** On Overview, Logs, Sites and the audit log the Refresh button reloads every part
  of the page, says "Refreshing…" (disabled) while it loads, and shows the time of the last update
  (`updated 14:03:27`). An e2e test checks that an event made after the page loaded appears after one click. The
  UI gives up on a read the backend never answers after 30 s (an error with "try again"), so a stalled backend or
  proxy cannot leave a page loading for ever; changes (apply, list downloads) are not cut off.
- **Consistent layout** from phone (390 px) to desktop (1440 px), light and dark: one spacing scale and card style
  for every page; cards side by side have the same height with their buttons at the bottom (Settings); the overview
  lists keep the same column width on a short last row, their bars and counts line up and long names (a 52-character
  sslip.io host, rule messages, IPv6) are cut with an ellipsis instead of squeezing the bar; the chart's legend no
  longer runs into the plot on a phone; below 900 px (was 760 px) the menu moves to the top, so tablets get the full
  width for tables; on Sites a row's buttons stack instead of being cut off, and the Logs table fits a desktop
  card (a long host wraps after a dot or hyphen, a short one and IPs never wrap). `npm run layout` (CI) checks every page at five widths, light and dark,
  with busy and empty data: no sideways scrolling, nothing overflowing its card, cards in a row of equal height.

### Changed (events)
- **The attack is an event's category; network, country and list rules are tags.** A datacenter client asking for
  `/backup.sql.gz` (930130) was listed as "Datacenter / 4107053" and the attack was only visible in Explain. When a
  request hit OWASP attack rules as well as Tor / VPN / datacenter, country or IP-list rules, and its anomaly score
  reaches the inbound threshold (or the OWASP rules blocked it), the category and rule are now the attack's (below
  the threshold the network rule stays the category; the OWASP rule ids stay in the event's details). OpenWAF's own
  rules (rate limit, body limit, ...), "not fully inspected" (200005) and custom rules seen with a network rule
  describe the event at any score, and so do the CRS response rules (95xxxx, e.g. "Data leakage": they do not count
  towards the inbound score). The others are kept as `network` (`tor`, `vpn`, `datacenter`) and `tags` (also `country`,
  `ip-block`, `direct-ip`) - shown as tags in the UI and CLI. A request a network rule alone blocked keeps that
  category. Events stored by older versions are re-derived on the first collector runs after the upgrade
  (category, rule, network, tags, with the current global and per-site inbound thresholds; the action and score are
  kept).
- Log filters for the attack type and the network: `--category` / `--network` (CLI), `category` / `network`
  (`GET /api/logs`, MCP `logs`), and in the UI's Logs page. The overview counts attacks by network too
  (`top_networks` in `GET /api/stats`).

### Security (logs)
- **Forged rule ids and tags in log events.** ModSecurity writes the matched argument name unescaped into its
  messages, before the rule's metadata; the collector read `[id ...]` / `[tag ...]` from the whole message, so a
  client could make an event look like another rule (for example a network rule) with an argument name. The
  metadata is now read only from the rule's own section of the message. Older events are re-read by the same
  conversion.

### Fixed (Let's Encrypt)
- **Let's Encrypt HTTP-01 renewals failed with Tor / VPN / datacenter set to block.** Traefik answers
  `/.well-known/acme-challenge/` with its own router (`acme-http@internal`) behind the entrypoint middlewares, so the
  WAF sees every validation request - and validators run in datacenters. The network rules had no path exemption
  (checked on the e2e stack: 403). Country rules and direct-IP blocking already skipped `/.well-known/`.
- **One setting for exempt paths:** `network_exempt_paths` (top level of `openwaf.yml`, default `/.well-known/`)
  is shared by the country, Tor / VPN / datacenter and direct-IP rules (same design as OpenWAF for aaPanel 1.6.1).
  It skips only those three rule groups: the IP block list, access rules, URL allowlist, rate limits and the OWASP
  rules still apply. **Only plain validation fetches skip:** `GET` / `HEAD`, no query string (not even `?`), no body,
  and a plain path (no `%`, `;`, `\`, `//`, dot segments; case-sensitive). This is narrower than before for the
  country and direct-IP rules, which exempted any request under `/.well-known/` (e.g.
  `/.well-known/webfinger?resource=...` is now checked). An entry without a trailing `/` covers whole segments only.
- `openwaf status` (and the UI overview) warns when a blocking country, network or direct-IP rule is on and no entry
  covers `/.well-known/acme-challenge/` ("Let's Encrypt renewals will fail").
- Upgrade: `countries.exempt_paths` moves to `network_exempt_paths` automatically (and now also applies to the
  network rules); `/.well-known/` is kept while direct-IP blocking is on; entries the new check refuses (`/`, `;`,
  `+`, `%`, `//`, dot segments) are dropped with a log line - an upgrade never makes `openwaf.yml` invalid. Rolling
  back to 0.1.2: rename `network_exempt_paths` to `countries.exempt_paths` first (0.1.2 refuses the new key).

### Added
- **Publish the web UI on a domain like any Dokploy app** (`deploy/docker-compose.ui-public.yml`): the UI container
  joins the Traefik network with Traefik labels - HTTPS with your certificate resolver (`OPENWAF_UI_CERTRESOLVER`,
  default `letsencrypt`), HSTS, an HTTP to HTTPS redirect, an optional client allowlist (`OPENWAF_UI_ALLOW_IPS`,
  Traefik `ipAllowList`) and optional extra middlewares such as a login (`OPENWAF_UI_MIDDLEWARES`). Empty
  `OPENWAF_UI_DOMAIN` / no override file = the SSH-tunnel setup as before. Guide: Web UI, "Publish the dashboard on a
  domain" (with what it gives up: on the Traefik network the API token is the only gate in front of the UI's API).
- With `OPENWAF_UI_DOMAIN`, the generated rules let the dashboard's own signed-in API requests through the WAF: on
  that host, `/api/...` with the real API token (its SHA-1 digest is compared; a made-up token gets no exemption) -
  request body not inspected (only the backend reads it), `PUT` / `DELETE` allowed (the CRS's plugin method list),
  1 MiB body limit. Everything else on that host is inspected as usual. Tested with the UI's browser suite through
  Traefik in block mode. After rotating the token, run `openwaf apply`.

### Fixed
- **The web UI could hand the API token to another container.** nginx in the UI proxied to the backend by container
  name; once the UI was also on the Traefik network, Docker's DNS could answer that name from the Traefik network
  (502s, or any app container named / aliased like the backend receiving the token). The REST API and MCP over HTTP
  now listen on **Unix sockets** in a volume only the backend and the UI mount (`OPENWAF_LISTEN_SOCKET`,
  `OPENWAF_MCP_SOCKET`); the backend is no longer on the UI's network and nothing is looked up by name. The UI e2e
  test runs decoy containers named like the backend on the Traefik network and checks they get nothing.
- **Credentials in the engine's audit log:** `Authorization` and `Proxy-Authorization` of every site's requests are
  now masked by the engine (like the engine key) and never stored by the backend (bearer tokens, Basic auth).
- **REST API: values that may contain `/` are no longer in the path.** `DELETE /api/ip/{list}?ip=<address or CIDR>`
  and `DELETE /api/rate-limits?name=<name>` replace `DELETE /api/ip/{list}/{ip}` and
  `DELETE /api/rate-limits/{name}`: a `/` there was sent as `%2F`, which the engine refuses with `404` for every site
  (on purpose: path rules cannot be evaded with `%2F`) - so a dashboard behind the WAF could not remove a CIDR.

### Changed
- MCP over HTTP stays on the SSH tunnel: through a public dashboard domain `/mcp` answers `421` (Host check).
- Upgrade: remove `OPENWAF_LISTEN_HOST=openwaf-api` / `OPENWAF_MCP_HOST=openwaf-api` from `deploy/.env` (no longer
  used) (upgrade guide).
- With `OPENWAF_UI_DOMAIN` set, the backend refuses to start the REST API with a token shorter than 32 characters
  (the WAF rules hold the token's SHA-1: safe only for a long random token, e.g. `openssl rand -hex 32`).
- **Discovered sites: one entry per host.** `openwaf sites`, `GET /api/sites`, the MCP `sites` tool and the UI's
  Sites page group the Traefik routers of a host (Traefik and Dokploy create one per entrypoint, e.g. web +
  websecure) into one site with `routers: [...]` (name, provider, entrypoints, status, middlewares, inspected,
  mode, per-app labels). The host summary is worst-case: `inspected` is `yes` / `partial` / `no`, and
  `uninspected_routers` names the routers whose requests no OpenWAF middleware inspects; `mode` is the inspected
  routers' mode, `mixed` when they differ (`modes` counts them), `none` when nothing inspects. `config_mode` is the
  mode `openwaf.yml` gives the host. The UI flags hosts that are not fully inspected and opens the routers of a
  host on demand. Hosts are grouped case-insensitively, without port or trailing dot.
- **The OpenWAF middlewares' own options are no longer shown as per-app label settings.** A router's `labels`
  (`settings_from`, `requested`, `applied`) now only hold what its own settingsOnly instances ask for; the shared
  entrypoint middleware's `failOpen` (and `errorStatus`, `timeoutMillis`, `maxBodyBytes`, `skipStaticFiles`,
  `engineKeyFile`) is listed once in the new top-level `middlewares` section, with how many routers use it and
  which of its own settings the `labels:` policy ignores. Inline `engineKey` values are never reported.
- **Routers without a fixed host** (HostRegexp, PathPrefix-only, catch-all) are listed (`unhosted_routers`, CLI,
  UI) with the same inspected / not inspected verdict. An uninspected one makes a host `partial`
  (`uninspected_catch_all`: router, entrypoint, reason) on each of its entrypoints where it can take the host's
  requests: the host has no router there (requests fall through), none of its routers there is a plain `Host()`
  rule covering every request (`&& PathPrefix(...)`, methods, headers cover only part), or every covering router has a
  lower or equal Traefik priority (explicit, else the rule's length). Rules like `Host(a) || PathPrefix(/x)` count as
  catch-alls for other hosts too. A HostRegexp only counts for hosts it matches. The UI
  warning names it. Traefik's own routers (provider `internal`) are listed but never count; disabled routers do not
  count. **TCP routers** are listed as "not inspected by OpenWAF" (`tcp_routers`).
- Router status (`enabled` / `warning` / `disabled`) is shown in the CLI and UI.
- When the OpenWAF middlewares cannot be read from Traefik, the hosts are still listed with inspection `unknown`.
- `middlewares[].waf_url` never includes user / password.
- Dokploy's generated domains (`*.sslip.io`, `*.traefik.me`, `*.nip.io`) are listed like any other host, marked
  `auto_domain` ("auto domain" in the UI).
- API shape change (0.1.x, no compatibility promise yet): `discovered[]` entries no longer have `router`,
  `entrypoints`, `middlewares` or `labels` at the top level - they are per router in `routers[]`.

## [0.1.2] - 2026-12-15

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.2` and `ghcr.io/zeeemughal/openwaf-ui:0.1.2`
  (`deploy/docker-compose.yml`); the engine image is unchanged.
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.** `plugin/` has not
  changed since 0.1.1.
- Upgrade: `git checkout v0.1.2`, pull the images, `docker compose up -d`, then
  `docker compose up -d --force-recreate openwaf-engine` (it loads the changed `engine/waf-vhosts.conf`; the engine's
  settings did not change, so `up -d` alone does not re-create it), `openwaf apply` - see the upgrade guide. With the
  backend, `MODSEC_REQ_BODY_NOFILES_LIMIT` / `MODSEC_ARGUMENTS_LIMIT` in `deploy/.env` no longer apply: if you raised
  them, set `limits:` in `openwaf.yml` instead (below).
- **Rolling back to 0.1.1:** 0.1.1 refuses an `openwaf.yml` with `limits:` (unknown keys), and changes made with
  0.1.2 write `limits:` - remove those keys (or restore your copy of the file) before starting the 0.1.1 backend.

### Added
- **Request body limits per site and per path** (`openwaf.yml` `limits:`, `sites.<host>.limits`, its `paths:`):
  the non-file body size (`body_bytes`) and the field count (`args`, query + body arguments). Bodies are still
  inspected completely up to the limit; larger ones get `413` (log category **Body limit**), more fields `400`
  (**Too many fields**), with the measured value and the limit in the log. Defaults unchanged: 128 KiB / 1000
  fields. Most this version allows: 1 MiB / 5000 fields. Guide: Body size and field limits.
  - A path limit above the site's applies only to the exact raw path (no `%`, `\`, `;`, `//`, dot segments,
    case-sensitive; prefixes end at a segment boundary, regexes are anchored); a lower one to every spelling. Path
    limits never apply to another site. The engine's body processor decides what is multipart, not a
    `Content-Type` match (non-file size = `Content-Length`, minus the file parts of a parsed multipart body).
  - `openwaf limits show|set|path-add|path-del`, REST `GET/PUT /api/limits`, `PUT /api/sites/{host}/limits`,
    `POST/DELETE /api/sites/{host}/limits/paths` (with `?dry_run=true` / `?expect=`), MCP tools `limits`,
    `limits_set`, `limit_path_add`, `limit_path_remove`; `openwaf status` shows the effective limits and ceilings.

### Changed
- **The engine ceilings are set by `openwaf apply`**: `SecRequestBodyNoFilesLimit` / `SecArgumentsLimit` in the
  generated `openwaf-config.conf` = the highest configured limit, never below 128 KiB / 1000. **Upgrade note:** with
  the backend they override `MODSEC_REQ_BODY_NOFILES_LIMIT` / `MODSEC_ARGUMENTS_LIMIT` from `deploy/.env` - if you
  raised those, set `limits:` in `openwaf.yml` instead (ideally only for the paths that need it). An engine without
  the backend still uses the variables.
- The image's rule `200007` (1000 or more fields -> `400`) is replaced by OpenWAF's field limit: a request with
  exactly 1000 fields is now accepted, 1001 refused.
- **Monitor mode no longer blocks for body size or field count**: such requests are logged "(monitor mode: would be
  blocked)" and passed. A body above the engine ceiling is not read in monitor mode (logged as "Not fully
  inspected"); the image's rule `200002` (body parse error -> `400`) is removed for monitor-mode requests and its
  errors are logged instead. Block mode keeps `200002`. A multipart body whose non-file part exceeds the ceiling
  still gets the engine's `413` in monitor mode.
- A body without `Content-Length` (chunked, only possible when calling the engine directly) is refused with `400`.
- `engine/waf-vhosts.conf`: the key gate judges the path of the request line it received and tells the inner rules
  (`X-OpenWAF-Raw-Path: clean|unclean`, always set by the gate, a client's value is replaced) - Apache's
  `ProxyPass` matches `//` like `/`, so the inner layer cannot see it. Mount the new file; without it no path limit
  is raised (the site's limit applies).

## [0.1.1] - 2026-12-12

### Release
- Images `ghcr.io/zeeemughal/openwaf-backend:0.1.1` and `ghcr.io/zeeemughal/openwaf-ui:0.1.1`
  (`deploy/docker-compose.yml`); the engine image is unchanged, with new settings (below).
- **Traefik plugin unchanged (catalog v0.2.0): no plugin update or Traefik restart needed.** The local plugin in
  `plugin/` has only comment changes since 0.1.0.
- Upgrade: `git checkout v0.1.1`, pull the images, `docker compose up -d` (it re-creates the engine for the new PCRE
  settings), `openwaf apply` - see the upgrade guide.

### Security
- **Requests the CRS could not fully inspect are blocked** (issue #30). A CRS rule whose regex hits the PCRE match
  limit is skipped for that value. At the image's default (`100000`) this happened from about 50 KB of ordinary text
  in one field (WordPress posts, Elementor pages, menus) for rules 941200, 941350, 942190, 942230, 942240 and 933210,
  so an attack placed after enough such text was not detected by them. Now:
  - `MODSEC_PCRE_MATCH_LIMIT` and `MODSEC_PCRE_MATCH_LIMIT_RECURSION` default to `1000000` in
    `deploy/docker-compose.yml` (settable in `deploy/.env`). This covers every large WordPress / Elementor / menu /
    WooCommerce body measured, up to 350 KB.
  - A new rule after the CRS rules denies a request with `TX:MSC_PCRE_LIMITS_EXCEEDED` in block mode (deny status,
    log category **Not fully inspected**, rule `4100005`) and logs it in monitor mode (rule `4100006`). The
    engine's initial rules (`engine/rules/openwaf-after.conf`, before the first `openwaf apply`) block too.
  - Monitor mode now only logs such requests also when a rule on the request headers hit the limit: the image's rule
    `200005` (`TX:/^MSC_/` -> deny, also in monitor mode) is removed for monitor-mode requests (`4100007`). In
    block mode it still blocks; its events are categorised "Not fully inspected" too.
  - **Upgrade note:** if you raised `MODSEC_REQ_BODY_NOFILES_LIMIT`, text fields from about 350 KB now get `403`
    "Not fully inspected" in block mode. A higher `MODSEC_PCRE_MATCH_LIMIT` lets them through, but the engine's
    work per request on regex-heavy input grows with it - see the environment variables reference.

### Documentation
- **Documentation website** (MkDocs + Material for MkDocs, https://zeeemughal.github.io/openwaf-traefik/): quick
  starts for Dokploy and plain Traefik, task guides, reference, operations (upgrade, backup, troubleshooting,
  performance), architecture and security model. Built strictly with a link check on every pull request and
  published to GitHub Pages from `main`. The long README moved into the site; `docs/configuration.md`,
  `docs/dokploy.md`, `docs/ui.md` and `docs/DESIGN.md` are now under `docs/reference/`, `docs/getting-started/`,
  `docs/guides/` and `docs/architecture/`. Upgrade, rollback, second-install and laptop notes from the release tests;
  catalog plugin v0.2.0 as the Dokploy default; known limitations per release.

## [0.1.0] - 2026-12-11

First release.

### Release
- **Engine authentication (breaking for every install and the plugin):** any container on Traefik's network (on
  Dokploy: every app) could call the engine directly with a forged `X-Real-Ip`, get any visitor rate-limited or
  banned and store forged events under any address; and the plugin's inline `engineKey` was readable through
  Traefik's API. Now **every** plugin -> engine request carries the engine key, and the engine's **key gate** - an
  Apache layer on the public ports with ModSecurity off, in front of an inner listener on 127.0.0.1 that runs every
  rule - refuses everything else with **511** + `X-OpenWAF-Engine-Auth: refused` before ModSecurity sees it: no rate
  counter, ban or log entry, and no ModSecurity directive (custom rules included) can remove or imitate the check (`engine/waf-vhosts.conf` changed -
  mount the new file; the digests are in the generated `openwaf-gate.conf`). The plugin treats only that answer as
  "engine unavailable"; a 511 from inside the engine is a block. The plugin reads the key from a file (**`engineKeyFile`**, re-read when it changes, no Traefik
  restart) in a subdirectory of Traefik's dynamic configuration directory; the backend writes it there
  (**`OPENWAF_KEY_DIR`** in `deploy/.env`, mounted at `/engine-key`, required by `deploy/docker-compose.yml`) on its
  first `openwaf apply`. **The inline `engineKey` option was removed** (the plugin refuses it); `engineKeyFile` is
  accepted only on file-provider (`@file`) middlewares, so an app's labels cannot send the key to their own server.
  A missing or wrong key is "engine unavailable" (`errorStatus` / `failOpen`, logged as an authentication failure),
  never a block of every visitor. New: `openwaf key [--rotate]` (rotation without a failed request: the previous key
  stays accepted for `OPENWAF_KEY_ROTATION_GRACE`, default 300 s; `openwaf labels key [--new]` is an alias; the key is
  never printed), `deploy/engine-key.sh` (engine without the backend), `openwaf status` warns when the key is visible
  in Traefik's API, when a middleware has an inline `engineKey` or no `engineKeyFile`, and about an overdue rotation.
  Status 511 is reserved (no deny status, no `status:511` / `setenv:OPENWAF_*` in custom rules). Until the
  backend's first apply (or `deploy/engine-key.sh`) writes `openwaf-gate.conf`, the gate refuses every request. Needs this
  repository's plugin or the catalog plugin **v0.2.0** (v0.1.0 sends no key). e2e: forged requests from another
  container (no 429, no event), the key not in `/api/rawdata` / `/api/http/middlewares`, wrong / missing key, key
  rotation under load with 0 failed requests. **Every apply proves engine authentication** against the running
  engine (`OPENWAF_ENGINE_URL`): a request without the key must get 511, one with it must not - otherwise the apply is
  rolled back and `openwaf status` reports `engine authentication not enforced` (a safety net behind the gate). Custom rules: continuation lines are
  refused (the lines checked are the lines loaded), ids are parsed like Apache does (quoted ids, lists, ranges,
  `ctl:ruleRemove*`), a `status` must be 3 plain digits and not 511, tag / msg selectors must be literal text not
  found in the generated rules (protecting OpenWAF's other rules; authentication no longer depends on it) - so they can no longer remove or rewrite OpenWAF's rules (`SecRuleRemoveById "4108007"` switched
  engine authentication off). `deploy/engine-key.sh` run with sudo leaves the key to the backend (999:999, 0600).
  Docs: [engine key](https://zeeemughal.github.io/openwaf-traefik/guides/engine-key/),
  [Dokploy](https://zeeemughal.github.io/openwaf-traefik/getting-started/dokploy/).
- Images on GHCR, built for linux/amd64 and linux/arm64 by the `v*` tag: `ghcr.io/zeeemughal/openwaf-backend:0.1.0`
  and `ghcr.io/zeeemughal/openwaf-ui:0.1.0`. `deploy/docker-compose.yml` uses them; `deploy/docker-compose.build.yml`
  builds both from the source tree instead. The engine and `openwaf-allow` stay the official images, pinned by
  digest. The Traefik plugin: this repository's `plugin/` (local plugin), or the catalog plugin `traefik-openwaf`
  **v0.2.0** (the first catalog release with `engineKeyFile`; v0.1.0 sends no engine key and does not work with
  this release).
- `deploy/docker-compose.yml` passes every backend setting on from `.env` (`OPENWAF_TEST_URL`, `OPENWAF_MCP_*`,
  `OPENWAF_LISTS_UPDATE_*`, `OPENWAF_API_ACTOR_HEADER`, ...; empty = the default - an empty variable now means the
  default everywhere). `deploy/docker-compose.mcp.yml` enables MCP over HTTP for an AI client through the web UI's
  SSH tunnel: MCP listens on the UI network only (`openwaf-api`, like the REST API), the UI container passes `/mcp`
  on, and the client uses `http://127.0.0.1:8090/mcp` (only that Host accepted). MCP over HTTP needs a token of at
  least 16 characters, like the REST API.
- The engine's request body limits can be set in `.env` (advanced; the defaults are the image's own):
  `MODSEC_REQ_BODY_NOFILES_LIMIT` (128 KiB), `MODSEC_REQ_BODY_LIMIT` (12.5 MiB), `MODSEC_ARGUMENTS_LIMIT` (1000).
  **Known limitation:** a body without files (JSON, form, text) larger than 128 KiB gets 413 from the engine, and
  one with more than 1000 fields gets 400 - until the body handling is designed. e2e covers the limits, a 5 MB
  multipart upload, WebSocket echo both ways (frames after the upgrade are not inspected - only the handshake) and
  server-sent events through the plugin.
- **Rate limits** stopped counting an IP once its counters no longer fitted ModSecurity's per-IP record (~1 KB; 8
  rules on one path were enough, verified in the engine). One counter per rule, in one of three IP-keyed
  collections, assigned when the rule is created and stored in openwaf.yml as `collection` (editing other rules
  never resets a counter or lifts a ban; `ip` is left to the CRS); at most **30** rules (was 50), any names.
  **Upgrade note:** the counters move to the new collections, so every rate-limit counter starts from zero once and
  running bans end at the upgrade. The first request *over* the limit is logged and starts the ban
  (parallel requests can make the counter skip values). `Retry-After` is the time left; a `penalty` shorter than the window
  is honoured; methods are matched exactly; `/api/x;.js` is not a static file.
- **Lists**: downloaded lists are checked before they are applied: no special-purpose / private ranges, no
  prefixes wider than /8 / /16 (also after merging), no update that adds or removes more than half of the entries,
  removes more than half of the addresses or adds more address space than half of the list's (at least a /16 /
  /44, at most a /8 / /32 - an exemption list such as the crawlers cannot grow by a /8); a country database that
  moves more than 10% of the IPv4 addresses to other countries. A refused update is kept for review
  (`lists/<name>.refused.txt`, its SHA-256 in the state), shown in `openwaf status` and the UI, and applied only
  with `--accept-large-change NAME` (REST / MCP `accept_large_change`, UI **Accept new list…**) - exactly that
  content, never more than four /8s / a /20 of new space; `force` only downloads again. The
  automatic update applies the config as it is after the downloads; a damaged scheduler state no longer stops it;
  `OPENWAF_LISTS_UPDATE_INTERVAL` is at least 3600.
- **Per-app settings that relax protection need the engine key** (breaking for label users of `stricter_only: false`;
  `mode: block` and a higher paranoia level apply without a key, and `openwaf status` / the UI warn about apps whose
  settings are ignored for a missing or wrong key): the engine applied `X-OpenWAF-*` headers
  from anybody who reached it - with the catalog plugin v0.1.0 (it does not strip them) or another proxy in front,
  a client could send `X-OpenWAF-Mode: off`. The generated label rules now act only on requests with the backend's
  engine key (`openwaf labels key`, then plugin option `engineKey` - replaced by `engineKeyFile`, see engine
  authentication above); without a key file no label rule is generated. The
  engine masks the key in its audit log, the collector never stores it, no REST / MCP answer contains it. Needs the
  plugin from this repository (or the catalog plugin v0.2.0). New setting
  `OPENWAF_ENGINE_KEY_FILE`. `openwaf sites` reports a missing or wrong `engineKey`; `openwaf status` whether a key
  is set. Copy the new `engine/rules/openwaf-before.conf` into `data/rules` on existing installs (it masks the key
  before the backend's first apply; the backend's own rules do it too).
- Plugin `skipStaticFiles` no longer skips `/wp-login.php/x.css`, `/api/x;.js`, encoded `/` or `\` and backslashes;
  an instance that fails open marks the request, so a later instance does not ask the engine again.
  Also `.asmx`, `.ashx`, `.axd`, `.svc`, `.jspx`, `.do`, `.action`, `.cfm` before the file name (also with trailing
  dots) and a `%` left after decoding; the lists are shared with the rate limits (`plugin/testdata/static-files.json`).
  configuration.md now says plainly that front-controller apps must not use `skipStaticFiles`.
- The engine key never reaches the events database, wherever an audit log entry quotes it; `openwaf labels key --new`
  stores the new key only after the rules with it were applied, and never overwrites an invalid key file. An apply
  preview's `config_hash` also covers the generated rules (lists, key); the UI refuses to confirm a preview without
  one. The audit actor from `OPENWAF_API_ACTOR_HEADER` cannot contain `@`.
- `openwaf labels key` runs entirely under the apply lock (concurrent calls never make two keys); a new key file is
  moved into place only after its rules were applied, and if that fails the previous key's rules are applied again.
  An invalid key file is logged once, not every collector round. `openwaf status` asks the Traefik API for the label
  check at most once a minute. `skipStaticFiles` / rate-limit static files also exclude whitespace, `:` and control
  characters and `.dll`, `.exe`, `.cfc`, `.cfml`, `.asa`, `.cer`, `.rb` before the file name. Custom rules cannot
  open the rate limits' collections (`initcol:resource|session|user`, `setsid`, `setuid`). The actor header keeps
  users apart (`@` becomes `_at_`). Ignored label settings carry a `kind` (`key`, `policy`, `note`, `order`,
  `chain`).
- Label `paranoia` under `stricter_only` never lowers a site's detection paranoia level.
- **REST API: a change is bound to its preview** - dry runs return `config_hash`, the real change takes
  `?expect=<hash>` and is refused with 409 (`stale_preview`) if `openwaf.yml` changed in between (the UI could remove an exclusion
  that was never previewed). Unknown query parameters are refused (400): a misspelt `?dryrun=true` no longer makes
  the real change. Dry runs neither collect the audit log nor wait for the apply lock. `DELETE
  /api/exclusions/{index}` (and `exclusion del N --rules ...`, MCP `expected_rules`) can name the exclusion it
  expects at that position.
- `GET /api/stats` is cached for 30 s per period; logs and statistics are served from the stored events while
  `openwaf.yml` is invalid (they were 409).
- New `OPENWAF_API_ACTOR_HEADER`: the audit actor can name the user a forward-auth proxy sets. The REST API and MCP
  over HTTP no longer take `X-Forwarded-For` from 127.0.0.1 (uvicorn's default) as the client address.
- **Web UI**: every change is committed with its preview's hash - when `openwaf.yml` changed meanwhile, the dialog
  says so and previews again. Dialogs are native modal `<dialog>`s (focus stays inside, Escape anywhere). The
  overview shows the period selected last, also when an earlier answer arrives later. Confirmation texts and diffs
  show bidi / invisible characters as escapes; links can only be built with `href()` (lint rule, tested). nginx
  adds the security headers to its own early errors (400, 414); the UI container gets memory / process limits and
  a project-scoped network; `.env*` is not sent to the image build. The UI e2e isolation checks have positive
  controls (they passed even when isolation was broken).
- CI: the backend image is pushed by a separate tag-only job (pull request builds no longer hold `packages: write`);
  every action is pinned by SHA without persisted credentials; the UI image is also built on main.
- Validation rejects names ending in a newline and non-ASCII digits in rule ids.
- `openwaf rate del 1` removes the rule named "1" if there is one (a number is a position only otherwise).

### Added
- **Web UI** (`ui/`, optional container, compose profile `ui`, docs/ui.md): Svelte 5 + TypeScript, ECharts. Sign in
  with the API token; overview (status, events over time, top rules / IPs / countries / sites, canary), sites (modes,
  per-app label settings applied or ignored), logs + explain with one-click exclusion, IP lists, exclusions,
  countries & network lists (update now), custom rules, rate limits + presets, settings (mode, label policy,
  validate / test / apply, effective config), audit log. Every change is previewed (dry run + diff) and confirmed
  in the page. nginx (unprivileged, read-only) serves it and proxies `/api/` on an internal network; strict CSP and
  security headers. Unit tests (vitest), browser e2e (Playwright, `make e2e-ui`), CI jobs, image build (no push).
- REST API: `?dry_run=true` on every change of `openwaf.yml` and on `POST /api/apply` (refused on `lists/update`) (validate + generate, return the `openwaf.yml`
  diff / the rule files that would change; nothing saved, applied or audited), `GET /api/stats?hours=N` (event counts
  over time, top rules / IPs / countries / sites / categories).
- `deploy/docker-compose.yml`: the `openwaf-ui` service and network; `OPENWAF_API`, `OPENWAF_LISTEN_HOST`,
  `OPENWAF_API_TOKEN_FILE` from `.env`.
- Backend (`backend/`, Python 3.12, `openwaf` command): `openwaf.yml` with strict validation, rule generator for the
  official OWASP CRS image (CRS-plugin files + IP lists, sites matched by the normalised Host header), apply with
  exact rollback through the engine watcher, audit log collector (SQLite), country / Tor / VPN / datacenter /
  crawler / iCloud relay lists, Traefik site discovery, audit trail of every change.
- CLI, MCP server (stdio and streamable HTTP, read-only / destructive tool annotations), REST API (bearer token).
  REST API and MCP over HTTP are off unless enabled.
- Backend container (uid/gid 999, no docker.sock), e2e tests for the backend, configuration reference
  (`docs/configuration.md`), example config, CONTRIBUTING, SECURITY, Code of Conduct, Makefile, pre-commit hooks,
  dependabot.
- Dokploy install guide (`docs/dokploy.md`): network detection, both entrypoints (`web` and `websecure`), local plugin
  copy and the risk that a re-created Traefik container loses it (all sites 404) with the recovery, the catalog plugin
  as the preferred way once listed, canary, exclusions for database UIs. `deploy/traefik-static.yml` shows both
  entrypoints and both plugin modes (local / catalog).
- `deploy/detect-network.sh`: writes Traefik's network (`TRAEFIK_NETWORK`) and its subnet(s) (`REMOTEIP_INT_PROXY`) to
  `deploy/.env`.
- `openwaf status` warns when all recent events come from one internal address or from inside the trusted proxy range
  (new setting `OPENWAF_REMOTEIP_INT_PROXY`) - the symptom of a wrong `REMOTEIP_INT_PROXY`.
- `openwaf explain <event>` (and MCP `explain`, REST `GET /api/explain/{key}`) suggests the narrowest exclusion as
  `suggested_exclusions`, each with a ready-to-run, shell-quoted command: rule ids or the CRS tag of their family
  (`tag:attack-sqli`), site, exact path, and the matched variable exactly as ModSecurity reports it (`ARGS:sql` for a
  JSON body field). One suggestion per matched variable.
- `openwaf exclusion add --target` (MCP `exclusion_add`, REST `POST /api/exclusions`) returns `warnings` when the
  target never matched in the last 7 days of events for that site / path (e.g. `ARGS:json.sql` instead of `ARGS:sql`).
- `openwaf mcp-check`: starts the MCP server over stdio, verifies tools and annotations, calls `status` and `sites`.
- Exclusion targets may be `REQUEST_URI_RAW` (used by CRS path traversal rules).
- **Per-app settings via Traefik / Docker labels**: plugin options `mode`, `paranoia`, `excludeRules` (sent to the
  engine as `X-OpenWAF-*` headers) and `settingsOnly` (pass settings to the next inspecting instance). A request is
  inspected once per middleware chain. New `labels:` section in `openwaf.yml` (`allowed`, `stricter_only`,
  `exclude_rules`), enforced by the generated engine rules; `openwaf labels show|set` (MCP `labels_set`, REST
  `PUT /api/labels`). `openwaf sites` shows each app's label settings from the Traefik API: applied, or ignored and
  why.
- **Rate limits** (ported from OpenWAF for aaPanel): `rate_limits` in `openwaf.yml`, per client IP and fixed window,
  429 + `Retry-After` while over the limit, optional penalty ban, scope by site / path / methods / static files,
  `block` or `count`, one log event per episode; presets `login` and `api`. `openwaf rate list|add|preset|del`, MCP
  `rate_limits`, `rate_add`, `rate_preset`, `rate_remove`, REST `/api/rate-limits`. New log label `counted`.
- **Automatic list updates**: `openwaf serve` updates the lists the config uses daily
  (`OPENWAF_LISTS_UPDATE_INTERVAL`, `OPENWAF_LISTS_UPDATE_JITTER`), keeps the old data on failure, re-applies only
  when a list changed; `openwaf status` / `openwaf lists status` show the last round and its error.
- `tools/sync-plugin-repo.sh` builds the tree of the plugin catalog repo (`traefik-openwaf`) from `plugin/`; CI
  checks it builds and reports drift.
- `tools/yaegi-check`: the plugin's multi-instance paths run in Traefik's interpreter (Yaegi) in CI and `make test`.
- GitHub Actions workflow for the backend image: multi-arch build on pull requests, push to
  `ghcr.io/zeeemughal/openwaf-backend` on `v*` tags.

### Changed
- The plugin removes every `X-OpenWAF-*` request header sent by clients (they are reserved for the plugin).
- `wafUrl` is not required for a `settingsOnly` instance.
- `logs --action attacks` includes `counted` events.
- `lists update` reports a Tor / VPN / datacenter / crawler / relay list as `updated` only when its content changed
  (no re-apply when nothing changed).
- `engine/waf-vhosts.conf` sets `Retry-After` and `X-OpenWAF-Labels-Relax` from the environment variables the
  generated rules set - mount the new file when you update.

### Security
- Custom rules are validated exactly like Apache splits lines, and every physical line is checked: a comment
  ending in a backslash followed by whitespace could hide a directive (e.g. a piped `SecAuditLog`) from the
  validator.
- Per-site rules match the Host header without port and trailing dot (`Host: example.com.` bypassed them).
- Path-scoped rules match the URL-decoded, normalised path; deny rules also case-insensitively.
- Too many access rules / exclusions / sites is a validation error instead of rules being dropped silently.

### Fixed
- Real client IP on Docker networks outside 172.16.0.0/12 (e.g. Dokploy's `dokploy-network`, 10.0.1.0/24): the
  engine's `REMOTEIP_INT_PROXY` was fixed in `deploy/docker-compose.yml`, so every visitor was logged as Traefik. It
  now comes from `deploy/.env` (default unchanged).
- `openwaf test` (MCP `test_protection`, REST `POST /api/test`) no longer needs `--url`/`--host`: it defaults to
  `OPENWAF_TEST_URL`, else Traefik's host from `OPENWAF_TRAEFIK_API` on port 80, and to `OPENWAF_TEST_HOST`, else a
  site discovered from Traefik or configured (block mode first). The result names the target and where it came from.
- e2e upload checks use deterministic payloads (random bytes occasionally matched a CRS rule).

### Changed
- `engine/dummy.conf` is now `engine/allow-nginx.conf`; every image is pinned by digest.
- `explain` returns `suggested_exclusions` (a list) instead of `suggested_exclusion`; the path is exact and decoded
  like the rules compare it.
- README and design notes use the MCP SDK 2.x snake_case attribute names (`read_only_hint`, `is_error`).
