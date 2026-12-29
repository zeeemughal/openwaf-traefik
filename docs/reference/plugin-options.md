# Plugin options

Set in Traefik's dynamic configuration (file provider, e.g. [`deploy/dynamic/openwaf.yml`](https://github.com/zeeemughal/openwaf-traefik/blob/v0.1.8/deploy/dynamic/openwaf.yml))
or as Docker labels: `traefik.http.middlewares.<name>.plugin.openwaf.<option>=<value>`. Traefik picks up changes to
the dynamic configuration without a restart.

The plugin inspects every HTTP request, including WebSocket handshakes; once a WebSocket is upgraded (`101`), the
messages that follow are passed on without inspection.

Plugin versions: this repository's `plugin/` (local plugin), or the catalog plugin
`github.com/zeeemughal/traefik-openwaf` **v0.3.0**. The catalog plugin v0.1.0 sends no engine key and does not work
with OpenWAF 0.1.0 and later.

```yaml title="deploy/dynamic/openwaf.yml"
--8<-- "deploy/dynamic/openwaf.yml"
```

| Option | Default | Meaning |
|---|---|---|
| `wafUrl` | – | The engine, e.g. `http://openwaf-engine:8080`. Required unless `settingsOnly`. |
| `timeoutMillis` | `2000` | Engine answer timeout. |
| `maxBodyBytes` | `10485760` | Larger request bodies get 413 without asking the engine. |
| `failOpen` | `false` | Engine unreachable, or it refused the engine key: `true` lets requests through (unprotected), `false` answers `errorStatus`. |
| `errorStatus` | `502` | Status when the engine is unreachable or refused the engine key, and `failOpen` is off. |
| `skipStaticFiles` | `false` | Plain GET/HEAD requests for static files (no query string, no body) skip the engine - headers and cookies of such requests are not inspected either. **Only for apps that serve these extensions as files.** An app with a front controller (WordPress, Laravel, a single-page app's catch-all route) or format suffixes (`/users/1.js` in Rails / Spring) runs its code for `/anything.css`, unprotected. Never skipped: a script extension in an earlier segment (`.php`, `.aspx`, `.asmx`, `.ashx`, `.do`, `.action`, `.cfm`, ...; also with trailing dots), `;`, a backslash, an encoded `/` or `\`, a `%` left after decoding. |
| `staticExtensions` | css, js, images, fonts, media | Extensions for `skipStaticFiles`. |
| `mode` | – | Per-app: `block`, `monitor` or `off` (within `labels:`). |
| `paranoia` | – | Per-app CRS paranoia level 1-4 (within `labels:`). |
| `excludeRules` | – | Per-app rule exclusions, comma separated: `942100,tag:attack-sqli` (only refs in `labels.exclude_rules`). |
| `settingsOnly` | `false` | Do not ask the engine: pass this instance's settings to the next inspecting instance. |
| `engineKeyFile` | – | Inspecting instances: path of the engine key file **inside the Traefik container**, e.g. `/etc/dokploy/traefik/dynamic/openwaf/engine-key` (see [Engine key](../guides/engine-key.md)). Its content is sent to the engine as `X-OpenWAF-Key` with every request; without a valid key the engine refuses every request (`errorStatus` / `failOpen`). Re-read when the file changes (checked every 2 s). Only accepted on file-provider middlewares (`@file`). Not needed on `settingsOnly` instances. |
| `trustedProxies` | – | Inspecting file-provider instances (`@file`): IPv4 / IPv6 addresses or CIDR ranges of the CDN or proxies in front of Traefik. Set: the plugin takes the visitor address from `X-Forwarded-For` through these proxies only and sets `X-Real-Ip` to it, for the engine and the app (`X-Forwarded-For` is passed on unchanged). The entrypoint must trust the same proxies in `forwardedHeaders.trustedIPs` - set both together, on every inspecting instance behind that entrypoint (an instance that inspects after another one does not change `X-Real-Ip`). An invalid entry, or a range wider than `/8` (IPv4) or `/16` (IPv6), stops the middleware from loading. Empty: Traefik's `X-Real-Ip`, as before. See [Behind a CDN or another proxy](../guides/behind-a-proxy.md). |
| `engineKey` | – | **Removed**: an inline key is readable in Traefik's API. The plugin refuses a middleware with this option (Traefik then reports the middleware as broken); use `engineKeyFile`. |
| `app` | – | Names the [app](../guides/apps.md) the router's routes belong to. Not used by the plugin (Traefik accepts the option; the backend reads it from Traefik's API): on a file-provider middleware of a file-provider router it claims the routes like an anchor; from Docker labels, or on a Docker / Swarm router, it counts as an automatic claim (not for apps with `auto_join: false`). |

## Per-app settings

How to use them: [Per-app settings guide](../guides/per-app-labels.md).

`mode`, `paranoia` and `excludeRules` travel to the engine as `X-OpenWAF-Mode`,
`X-OpenWAF-Paranoia` and `X-OpenWAF-Exclude`; the plugin removes every `X-OpenWAF-*` header a client sends. A request
is inspected once per middleware chain: the first instance without `settingsOnly` asks the engine and marks the
request (in the request context, invisible to clients and apps); later instances pass it on.

- **Settings instance, then the inspecting one** - one engine call with the app's settings:
  ```
  traefik.http.middlewares.waf-myapp.plugin.openwaf.settingsOnly=true
  traefik.http.middlewares.waf-myapp.plugin.openwaf.mode=monitor
  traefik.http.middlewares.waf-myapp.plugin.openwaf.paranoia=2
  traefik.http.routers.myapp.middlewares=waf-myapp,openwaf@file
  ```
  (the router's entrypoint has no OpenWAF middleware; `openwaf@file` inspects).
- **OpenWAF on the entrypoint, an app instance on the router** - Traefik runs entrypoint middlewares first, so the
  entrypoint instance inspects with the site's settings from `openwaf.yml`, and the app's instance is skipped (one
  engine call; the plugin logs once that the app's settings were not applied, `openwaf sites` shows it). Per-app
  tuning for apps behind an entrypoint middleware goes into `openwaf.yml` (`sites:`, `exclusions:`).
- A single inspecting instance on the router (`wafUrl` + settings) works too - as a file-provider middleware with
  `engineKeyFile`. Defined with Docker labels it has no key (the plugin refuses `engineKeyFile` there), so the engine
  refuses its requests and the app answers `errorStatus`.

## `failOpen` and `skipStaticFiles` from a settings instance

`failOpen` and `skipStaticFiles` are decided by the plugin itself: an inspecting instance always uses its own; from a
settings instance they relax protection and are used only when `labels` allows it (`allowed`, `stricter_only:
false`) - the engine tells the plugin with `X-OpenWAF-Labels-Relax`. The plugin learns
that from the engine's answers, so after a Traefik restart a settings instance's `failOpen` applies only once the
engine has answered (while it has been unreachable since the start, requests get `errorStatus` - the safe side). An
instance that fails open marks the request as handled: a later instance in the chain does not ask the engine again.
`skipStaticFiles` never skips paths with `;`, a backslash, an encoded `/` or `\`, or a script before the file name
(`/wp-login.php/x.css`).

