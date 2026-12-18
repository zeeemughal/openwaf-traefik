# Apps: one configuration per app

An **app** is a group of routes that belong together - the domains, `www.` aliases and API paths of one
application - so that it can have **one** configuration instead of one per host. A **route** is a host, or a host
plus a path prefix, the way a Traefik router rule names it: `Host(shop.example.com)` or
`Host(api.example.com) && PathPrefix(/v2)`.

!!! warning "Membership only - nothing is enforced yet"
    For now OpenWAF decides and shows **which routes belong to which app** (and why). The engine rules do not read
    `apps:` yet: every request is still inspected with the per-host settings of [`sites:`](../reference/configuration.md#sites-keyed-by-host)
    and the global settings. Because an app setting would silently do nothing, `openwaf.yml` **refuses** app
    settings (`mode`, `paranoia`, `inbound_threshold`, `limits`) until they are enforced, with a message that says
    what to do instead. App settings arrive with the next part of this feature; apps you set up now keep working
    then.

## What decides membership

OpenWAF reads Traefik's API (`OPENWAF_TRAEFIK_API`) - routers, services and the OpenWAF middlewares - and
never changes Traefik. For each route, the strongest claim wins:

| Claim | Where it comes from | May loosen the route's settings |
|---|---|---|
| **Anchor** | The route is listed under the app's `routes:` in `openwaf.yml` | yes |
| **File option** | An OpenWAF middleware of Traefik's **file provider** in the route's router chain has the option `app: <name>` | yes |
| **Automatic** (`auto_join: true`, the default) | See below | no - see [pending](#pending-a-looser-app-needs-your-confirmation) |

A route joins an app **automatically** when one of its routers, compared with the routers of the app's anchors,
has

- **the same backend URL name**: every server URL of its service is a host *name* (never an IP address) and the
  URL list is the same - e.g. a Dokploy *Application*, whose domains all point to `http://<appName>:<port>`;
- **the same Dokploy app**: only when OpenWAF sees Dokploy (Dokploy's own service `dokploy-service-app@file` is in
  Traefik's API): Dokploy's router names `<appName>-router-K@file`, `<appName>-K-web@docker` /
  `@swarm` carry the app's name. This covers Dokploy *Compose* apps and stacks, whose URLs are container IPs;
- **the same Traefik service** (two routers, one service - e.g. `web` and `websecure`).

**Never by IP address.** Docker hands out container IPs again after a redeploy, and two apps can swap them. An
unclaimed route on the same IP:port as an app's member right now is only listed as a **possible member** - you add
it yourself if it belongs.

An `app:` option on a middleware from Docker labels counts as an automatic claim (and is ignored when
[`labels: allowed`](../reference/configuration.md#labels-per-app-settings-from-traefik-docker-labels) is off).
The plugin does not use the `app` option itself; the backend reads it from Traefik's API.

Rules: `Host(a)`, `Host(a) || Host(b)` (one route per host) and either of them `&& PathPrefix(/p)`. Any other rule
(`HostRegexp`, `Path`, `PathRegexp`, headers, methods, negations, more than one `PathPrefix`) gives no route and is
listed under "Rules that give no route". `PathPrefix(/)` is the whole host.

### Conflicts

When two apps claim a route at the same level - or the `web` and `websecure` routers of one route resolve to
different apps - the route joins **neither** app and is listed as a conflict. It gets, setting by setting, the
strictest of the apps' settings and its own. Make one claim explicit (an anchor) to resolve it.

### Pending: a looser app needs your confirmation

"Stricter" is decided per setting: mode `block` > `monitor` > `off`, a higher paranoia level, a lower inbound
threshold, lower body / field limits. A route that joined **automatically** keeps its own value for every setting
where it is stricter than the app's; the app view lists those settings as *pending*. To give the route the app's
settings anyway, confirm it - it is written to `openwaf.yml` as an anchor (visible, survives a lost state file):

```sh
openwaf app confirm shop api.example.com/v2
```

### Redeploys and the grace period

The last-known membership is kept in `data/state/apps.json`. While an app is redeployed its routers or services
can disappear from Traefik for a moment; a route that was a member stays one (marked *stale*) for **10 minutes**
from the first time OpenWAF sees it missing, then leaves. When Traefik's API cannot be read at all, the last-known
membership is shown unchanged (an outage does not count towards the 10 minutes). Joins and leaves are written to the audit trail (`openwaf audit`, interface `discovery`). The
backend service refreshes the membership every minute.

## Set up apps

Before any app exists, routes that belong together are shown as **suggested apps**:

```console
$ openwaf app list
NOTE: Apps only group routes until app settings are enforced: ...
discovery: ok (Dokploy detected)
suggested app shop: shop.example.com, shop.example.com/api, www.shop.example.com (same Dokploy app shop-x1y2z3)
  openwaf app configure 4f0c2b9e7a13 --name shop
```

`openwaf app configure <id>` creates the app with every route of the group as an anchor. Or write it yourself:

```sh
openwaf app set shop --route shop.example.com --route api.example.com/v2
openwaf app set shop --remove-route api.example.com/v2
openwaf app set shop --auto-join off     # anchors only
openwaf app remove shop
```

The same in `openwaf.yml` ([reference](../reference/configuration.md#apps-groups-of-routes-membership-only)):

```yaml
apps:
  shop:
    routes:
      - shop.example.com
      - api.example.com/v2
    auto_join: true
```

A whole-host route cannot also have its own `sites:` entry (one host, one configuration). Until app settings are
enforced this means: a host with its own settings under `sites:` stays out of apps (or you add only a path of it,
`shop.example.com/api`, which is fine next to a `sites:` entry). Removing the `sites:` entry instead changes what
the engine applies **now**: the host falls back to the global settings. `openwaf app configure` refuses a
suggested group that contains such a host and names it; create the app with the other routes
(`openwaf app set`).

The web UI's **Apps** page shows the apps, each route with why it is a member, pending settings, conflicts,
suggested apps and possible members, with the commands to change them (the page itself is read-only). The REST API
has `GET /api/apps` and the changes ([REST endpoints](../reference/rest-api.md)); MCP has the tools `apps`,
`app_set`, `app_remove`, `app_configure` and `app_confirm`.

## Rolling back to 0.1.3

0.1.3 does not know `apps:` and refuses a file that has it. Remove the `apps:` section first (`openwaf app remove
<name>` for each app). A file saved without apps has no `apps:` key.
