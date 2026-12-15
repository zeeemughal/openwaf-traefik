# Per-app settings with Docker labels

You can put WAF settings next to an app's Traefik routing labels: its mode, paranoia level and rule exclusions.
The admin decides in `openwaf.yml` what apps may change.

!!! info "The simple way: `openwaf.yml`"
    Per-app labels need a special middleware order. If OpenWAF is on your **entrypoints** (as in
    both quick starts), labels are **ignored**. Tune single apps with `openwaf site set <host> ...`, exclusions and
    rate limits instead. That always works.

## When labels work

A request is inspected **once**. Traefik runs entrypoint middlewares before an app's own middlewares. So:

| Setup | Label settings |
|---|---|
| OpenWAF on the entrypoint (quick starts, Dokploy) | **Ignored.** The entrypoint instance inspects with the site's settings from `openwaf.yml`. The plugin logs it once; `openwaf sites` shows them as ignored. |
| No OpenWAF on the entrypoint; the router has a settings-only instance, then the inspecting one | **Applied** (one engine call with the app's settings). |
| A single inspecting instance on the router with settings, defined in Traefik's dynamic configuration (file provider, with `engineKeyFile`) | **Applied.** An inspecting instance from Docker labels cannot carry `engineKeyFile`: the engine refuses its requests and the app answers `errorStatus`. |

## 1. The inspecting middleware

The middleware that inspects must be a **file-provider** middleware with `engineKeyFile`, normally `openwaf@file`
from the quick start: every engine request has to carry the [engine key](engine-key.md), and the plugin accepts
`engineKeyFile` only on file-provider middlewares (an app's labels could otherwise send the key to a server of their
own). The app's own instance is a settings-only instance and needs no key.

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

For each discovered host it shows its Traefik routers (one per entrypoint), whether each is inspected and by which
instance, which per-app settings are applied, and which are ignored and why (for example an inspecting middleware
without `engineKeyFile`). A host with a router that no OpenWAF middleware inspects is marked `PARTIAL`, and so is a host an uninspected
router without a fixed host (catch-all, PathPrefix-only, HostRegexp) can serve - those routers, and TCP routers,
are listed separately. The OpenWAF
middlewares' own options (`failOpen` of the entrypoint instance, ...) are listed once at the end - they are not
per-app settings. With an app's own inspecting instance (the third row of the table above), its settings are listed
there too, and the router's mode follows them.

```text
discovered from Traefik (ok):
  myapp.example.com                monitor  1 router, all inspected
    router myapp@docker entrypoints=websecure status=enabled: monitor by openwaf@file
      labels from waf-myapp@docker: applied mode=monitor paranoia=2 exclude_rules=942100
      labels: ignored exclude_rules=['tag:attack-sqli']: not listed in labels.exclude_rules
OpenWAF middlewares in Traefik (their own options, for every router they are on):
  openwaf@file: inspects failOpen=false errorStatus=502 (1 router)
  waf-myapp@docker: settingsOnly mode=monitor paranoia=2 exclude_rules=942100,tag:attack-sqli (1 router)
```

## Good to know

- Precedence: global settings and `sites:` in `openwaf.yml` < app labels < the `labels:` policy.
- A site switched `off` in `openwaf.yml` stays off.
- Label `mode=off` switches the OWASP rules off for that app; IP lists, access rules, countries, networks and rate
  limits still apply.
- Clients cannot fake it: the plugin removes every `X-OpenWAF-*` header a client sends.
- `failOpen` and `skipStaticFiles` on a settings-only instance relax protection; they apply only when the policy
  allows it (`allowed`, `stricter_only: false`).

All options: [Plugin options](../reference/plugin-options.md) and
[`labels`](../reference/configuration.md#labels-per-app-settings-from-traefik-docker-labels).
