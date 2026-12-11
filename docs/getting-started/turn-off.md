# Turn it off quickly

Read this before you need it. From gentle to complete:

| Goal | Command | Effect |
|---|---|---|
| Stop blocking, keep logging | `docker exec openwaf-backend openwaf mode set monitor` | Attacks are logged, not blocked. Your IP lists, access rules, country rules and rate limits **still apply**, and so do the engine's body limits (bodies without files over 128 KiB: `413`, more than 1000 fields: `400` - [Known limitations](../limitations.md)). |
| One site only | `docker exec openwaf-backend openwaf site set shop.example.com --mode off` | No OWASP rules, IP block list, country, network rules, rate limits or body limits for that host. The global allow list, access rules and the direct-IP block still apply. Other sites stay protected. |
| Keep sites up if the engine dies | `failOpen: true` in the middleware | If the engine is unreachable (or refuses the engine key), requests pass **unprotected** instead of `502`. |
| WAF completely off | remove `openwaf@file` from the entrypoints, restart Traefik | No request goes through the WAF any more. The plugin stays loaded (`localPlugins`); remove that block too for a full removal - [see below](#remove-the-waf-from-traefik). |

All commands take effect within seconds. Undo with `openwaf mode set block`, `openwaf site remove shop.example.com`
(the site follows the global mode again), `failOpen: false`, or by adding the middleware back.

## Monitor mode (everything)

```sh
docker exec openwaf-backend openwaf mode set monitor
```

The OWASP rules only log. OpenWAF's own rules still enforce, because you set them on purpose: IP block lists, access
rules, country and network rules set to `block`, rate limits, and the block on requests to the bare IP address.

## Engine down: 502 or unprotected?

The plugin asks the engine about every request. If the engine is stopped, does not answer within 2 seconds, or
refuses the [engine key](../guides/engine-key.md) (`511`):

- `failOpen: false` (default): requests get `502 Bad Gateway`. Safe, but your sites are down.
- `failOpen: true`: requests reach your app **without inspection**. Traefik logs "WAF unreachable (fail open)".

Change it in the middleware file in Traefik's dynamic directory (`/opt/traefik/dynamic/openwaf.yml` in the plain
Traefik quick start, `/etc/dokploy/traefik/dynamic/openwaf.yml` on Dokploy).
Traefik picks the change up without a restart:

```yaml hl_lines="8"
http:
  middlewares:
    openwaf:
      plugin:
        openwaf:
          wafUrl: http://openwaf-engine:8080
          timeoutMillis: 2000
          failOpen: true             # sites stay online (unprotected) when the engine is down
```

!!! danger "Stopping the engine is not a way to turn the WAF off"
    With the default `failOpen: false`, `docker compose stop openwaf-engine` makes **every** site answer `502`.

## Remove the WAF from Traefik

=== "Dokploy"

    Remove the two `- openwaf@file` lines from `/etc/dokploy/traefik/traefik.yml`, then:

    ```sh
    docker restart dokploy-traefik
    ```

=== "Plain Traefik"

    Remove the `--entrypoints.web.http.middlewares=openwaf@file` (and `websecure`) lines, then:

    ```sh
    cd /opt/traefik && docker compose up -d
    ```

Restarting Traefik takes the sites offline for a few seconds. This keeps the plugin settings (`plugins` or
`localPlugins`) in place, so you can turn the WAF on again quickly. Remove that block too if you want the WAF gone for
good. **With the local plugin on Dokploy** this matters: once Dokploy re-creates Traefik, the copied plugin folder is
missing, Traefik logs "Plugins are disabled" and **every** plugin middleware stops working, not only OpenWAF. For a complete removal, also delete the
dynamic `openwaf.yml`.

To remove OpenWAF completely after that: `cd openwaf-traefik/deploy && docker compose --profile backend --profile ui down`.
