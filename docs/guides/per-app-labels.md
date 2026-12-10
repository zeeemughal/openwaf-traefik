# Per-app settings with Docker labels

You can put WAF settings next to an app's Traefik routing labels: its mode, paranoia level and rule exclusions.
The admin decides in `openwaf.yml` what apps may change.

!!! info "The simple way: `openwaf.yml`"
    Per-app labels need a special middleware order (and the engine key for anything that relaxes protection). If OpenWAF is on your **entrypoints** (as in
    both quick starts), labels are **ignored**. Tune single apps with `openwaf site set <host> ...`, exclusions and
    rate limits instead. That always works.

## When labels work

A request is inspected **once**. Traefik runs entrypoint middlewares before an app's own middlewares. So:

| Setup | Label settings |
|---|---|
| OpenWAF on the entrypoint (quick starts, Dokploy) | **Ignored.** The entrypoint instance inspects with the site's settings from `openwaf.yml`. The plugin logs it once; `openwaf sites` shows them as ignored. |
| No OpenWAF on the entrypoint; the router has a settings-only instance, then the inspecting one | **Applied** (one engine call with the app's settings). |
| A single inspecting instance on the router with settings | **Applied.** |

## 1. Create the engine key

Label settings that **relax** protection (`mode=monitor|off`, exclusions, a lower paranoia level, `failOpen` /
`skipStaticFiles` from a settings instance) apply only on requests that carry the **engine key**. Without it, anyone
who could reach the engine (or an older plugin that forwards client headers) could send `X-OpenWAF-Mode: off`.
Settings that only **tighten** protection (`mode=block`, a higher paranoia level) apply without a key.

```sh
docker exec openwaf-backend openwaf labels key        # creates the key the first time and prints it
```

Add it to the **inspecting** middleware in Traefik's dynamic configuration (your copy of `openwaf.yml` in Traefik's
dynamic directory):

```yaml hl_lines="7"
http:
  middlewares:
    openwaf:
      plugin:
        openwaf:
          wafUrl: http://openwaf-engine:8080
          engineKey: <the key printed above>
```

!!! warning "Keep the key private"
    It is in Traefik's dynamic configuration (file, API, dashboard): protect those like any other Traefik secret.
    `openwaf labels key --new` replaces it (stored only after the new rules were applied) - update `engineKey` right
    after; until then relaxing label settings are ignored. `openwaf status` and the UI warn about apps whose settings
    are ignored for a missing or wrong key.
    The key needs this repository's plugin (or a catalog release with `engineKey`, after v0.1.0).

## 2. Add the labels to your app

A settings-only instance in front of the inspecting one:

```yaml
services:
  myapp:
    labels:
      - traefik.http.middlewares.waf-myapp.plugin.openwaf.settingsOnly=true
      - traefik.http.middlewares.waf-myapp.plugin.openwaf.mode=monitor
      - traefik.http.middlewares.waf-myapp.plugin.openwaf.paranoia=2
      - traefik.http.middlewares.waf-myapp.plugin.openwaf.excludeRules=942100,tag:attack-sqli
      - traefik.http.routers.myapp.middlewares=waf-myapp,openwaf@file
```

The router's entrypoint must not have the OpenWAF middleware. `openwaf@file` inspects.

## 3. Decide what apps may change

By default apps may only make protection **stricter**: `mode=block` and a higher paranoia apply; `monitor`, `off`
and exclusions are ignored.

```sh
docker exec openwaf-backend openwaf labels show
docker exec openwaf-backend openwaf labels set --stricter-only off                    # trust everyone who sets labels
docker exec openwaf-backend openwaf labels set --exclude-rules 942100,tag:attack-sqli  # what excludeRules may use
docker exec openwaf-backend openwaf labels set --allowed off                          # ignore all label settings
```

Set `--stricter-only off` only on a server where you trust everybody who can set Docker labels. Exclusions work only
for rule ids or tags listed in `--exclude-rules` (ModSecurity cannot take rule ids from a request).

## 4. Check

```sh
docker exec openwaf-backend openwaf sites
```

For each discovered app it shows which instance inspects, which settings are applied, and which are ignored and why
(including a missing or wrong `engineKey`).

## Good to know

- Precedence: global settings and `sites:` in `openwaf.yml` < app labels < the `labels:` policy.
- A site switched `off` in `openwaf.yml` stays off.
- Label `mode=off` switches the OWASP rules off for that app; IP lists, access rules, countries, networks and rate
  limits still apply.
- Clients cannot fake it: the plugin removes every `X-OpenWAF-*` header a client sends.
- `failOpen` and `skipStaticFiles` on a settings-only instance relax protection; they apply only when the policy
  allows it (`allowed`, `stricter_only: false`) and the engine key matches.

All options: [Plugin options](../reference/plugin-options.md) and
[`labels`](../reference/configuration.md#labels-per-app-settings-from-traefik-docker-labels).
