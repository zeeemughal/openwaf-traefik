# Apps: one configuration per app

An **app** is a group of routes that belong together - the domains, `www.` aliases and API paths of one
application - so that it can have **one** configuration instead of one per host. A **route** is a host, or a host
plus a path prefix, the way a Traefik router rule names it: `Host(shop.example.com)` or
`Host(api.example.com) && PathPrefix(/v2)`.

An app has **settings** - `mode` (block / monitor / off), `paranoia`, `inbound_threshold` and the body / field
`limits` - and the engine applies them to every route of the app, **path by path, exactly the way Traefik routes**.
Settings that are not set are the global ones.

## What decides membership

OpenWAF reads Traefik's API (`OPENWAF_TRAEFIK_API`) - routers, services and the OpenWAF middlewares - and
never changes Traefik. For each route, the strongest claim wins:

| Claim | Where it comes from | May loosen the route's settings |
|---|---|---|
| **Anchor** | The route is listed under the app's `routes:` in `openwaf.yml` | yes |
| **File option** | A router of Traefik's **file provider** has an OpenWAF middleware of the file provider with the option `app: <name>` in its chain (both written by the admin) | yes |
| **Automatic** (`auto_join: true`, the default) | See below | no - see [pending](#pending-a-looser-app-needs-your-confirmation) |

A route joins an app **automatically** when one of its routers, compared with the app's anchor routers (routers
whose rule is exactly one anchor: `Host(a)` or `Host(a) && PathPrefix(/p)`), has

- **the same backend URL name**: every server URL of its service is a host *name* (never an IP address) and the
  URL list is the same - e.g. a Dokploy *Application*, whose domains all point to `http://<appName>:<port>`;
- **the same Dokploy app**: only when OpenWAF sees Dokploy (Dokploy's own service `dokploy-service-app@file` is in
  Traefik's API): Dokploy's router names `<appName>-router-K@file`, `<appName>-K-web@docker` /
  `@swarm` carry the app's name. This covers Dokploy *Compose* apps and stacks, whose URLs are container IPs;
- **the same Traefik service** (two routers, one service - e.g. `web` and `websecure`).

**Never by IP address.** Docker hands out container IPs again after a redeploy, and two apps can swap them. An
unclaimed route on the same IP:port as an app's member right now is only listed as a **possible member** - you add
it yourself if it belongs.

An `app:` option counts as an automatic claim (tighten-only) when it comes from Docker labels, or when a Docker /
Swarm router chains a file middleware that has it - a label router can name any `@file` middleware, so only the
admin's own file routers make the option authoritative. Automatic option claims are ignored for an app with
`auto_join: false` and, from labels, when
[`labels: allowed`](../reference/configuration.md#labels-per-app-settings-from-traefik-docker-labels) is off; the
route then shows why. The plugin does not use the `app` option itself; the backend reads it from Traefik's API.

Rules are read with Traefik's precedence: `!` binds tightest, then `&&`, then `||`, so
`Host(a) || Host(b) && PathPrefix(/x)` is all of `a` plus `b` under `/x` (checked against a live Traefik). A rule
gives routes when every `||` term is one `Host(...)` (one or more hosts), optionally `&&` one `PathPrefix(...)`. Any
other rule - `HostRegexp`, `Path`, `PathRegexp`, headers, methods, negations, two `Host()` or two `PathPrefix()` in
one term, nesting deeper than 32, longer than 4 KiB - gives no route ("Rules that give no route"); OpenWAF never
guesses. `PathPrefix(/)` is the whole host. Hosts match case-insensitively and without a trailing dot, like Traefik;
a `Host()` value with a port (`Host(a.example.com:80)`) never matches a request in Traefik, so it gives no route.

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
from the first time OpenWAF sees it missing, then leaves. When any part of Traefik's API (routers, services or the
OpenWAF middlewares) cannot be read, the last-known membership is shown unchanged and nothing is saved (an outage
does not count towards the 10 minutes). A damaged entry in `apps.json` is dropped with a warning. Joins and leaves are written to the audit trail (`openwaf audit`, interface `discovery`). The
backend service refreshes the membership every minute.

## Where the settings apply

OpenWAF keeps a copy of Traefik's routers (the last successful read, refreshed every 30 s by the backend service)
and works out, per host, which app's settings a request gets. The rule behind every decision: **a request never
gets settings looser than those of the route Traefik routes it to**. Anything OpenWAF cannot be sure about gets the
host's **strictest** settings - per setting, the strictest of the host's routes, its own `sites:` settings and the
global settings.

- **Path by path, like Traefik:** Traefik tries routers by priority (the rule's length unless set), and a
  `PathPrefix` is a plain, case-sensitive string prefix (`/api` also matches `/apiary`, not `/API`). OpenWAF orders
  the routes the same way - per entrypoint and per TLS / plain router (Traefik keeps those apart). Where they would
  route a path to different apps, that path gets the strictest of them (the engine cannot see the entrypoint); an
  entrypoint where none of the host's routes takes the path (a catch-all, or nothing) adds the host's own settings.
- **Host:** any case, with or without a port, at most one trailing dot - the requests Traefik's `Host()` routes.
- **Unclean paths** - encoded characters (`%..`), `//`, dot segments, `;`, backslashes - get the host's strictest:
  a decoder could read them as another path.
- **Ambiguous hosts** get the strictest for every request: a router with an explicit `priority`, two overlapping
  routes of the host with the same priority, a router naming the host with a rule that gives no route (see below),
  a router without a fixed host (a catch-all, `PathPrefix` only, a `HostRegexp` that matches the host - or that
  OpenWAF cannot evaluate exactly, e.g. POSIX classes) that can win on one of the host's entrypoints, or a router
  whose OpenWAF middleware comes after a middleware that may change the path or Host (`stripPrefix`,
  `replacePath`, `addPrefix`, their regex variants, chains, other plugins). OpenWAF on the entrypoint (both quick
  starts, Dokploy) runs before every router middleware and stays exact. The Apps page and `openwaf app list --json`
  (`plan`) show why.
- **Stale members** (the grace period) and **conflicts** only tighten.
- **No fresh copy of Traefik's routers** (never read, older than 10 minutes - Traefik unreachable -, dated in the
  future, or not read completely): every host with an anchor or a last-known member gets its strictest. An apply
  never waits for Traefik and never fails because of it. An app route whose router is briefly gone (a redeploy)
  keeps its prefix in the plan, tightening only.
- A `sites:` entry with only **path limits** may stay next to an app's whole-host route: its path limits apply on
  top of the app's limits.
- When the routing changes (a router joins, leaves, changes priority) the backend service applies the rules again,
  at most once per 30 s. A new, stricter route is therefore enforced within about a minute; until then that path
  keeps the settings it had.
- The log collector takes the inbound threshold of the request's route (route -> app -> threshold).

### Moving a host's `sites:` settings into an app

`openwaf app set`, `app configure` and `app confirm` with a whole-host route whose host has its own `sites:`
settings give the app the strictest of each setting (the app's or the site's). The site's settings are removed (it
keeps its path limits, or goes) only when every route Traefik has for the host belongs to the app; otherwise they
stay - they are the host's own settings for its other routes (`site_kept`), so a move never loosens a route outside
the app. A site with aliases, a wildcard site, or a host that is an alias of another site is refused - split the
site first.

### Loosening needs an anchor

Nothing loosens a route silently. An automatic member keeps its own value for every setting where it is stricter
than the app's (*pending*); `openwaf app confirm` writes the route as an anchor. Every app change (`app set`,
`configure`, `confirm`, `remove`) compares the routing plan before and after and lists every route that gets
looser (`loosens`) - and is refused unless you add `--confirm-looser` (REST / MCP: `confirm_looser`); preview it
first with a dry run. `app confirm` needs no flag for the route it confirms.

Per-app settings from labels can still relax an app route when `labels: stricter_only` is off (as for sites).

## Set up apps

Before any app exists, routes that belong together are shown as **suggested apps**:

```console
$ openwaf app list
discovery: ok (Dokploy detected)
suggested app shop: shop.example.com, shop.example.com/api, www.shop.example.com (same Dokploy app shop-x1y2z3)
  openwaf app configure 4f0c2b9e7a13 --name shop
```

`openwaf app configure <id>` creates the app with every route of the group as an anchor; its preview lists why
each route is in the group. **Trust note:** anchors take the app's settings even where they are looser, so check the list before you confirm. Docker / Swarm router names, service names and
`app:` labels are set by whoever deploys the app; routes that only a Docker / Swarm router *named like a Dokploy
app* links to the group are listed separately (`label_only`) and warned about. Or write the app yourself:

```sh
openwaf app set shop --route shop.example.com --route api.example.com/v2
openwaf app set shop --mode block --paranoia 2 --threshold 5 --body-bytes 256k --args 2000
openwaf app set shop --remove-route api.example.com/v2
openwaf app set shop --auto-join off     # anchors only
openwaf app remove shop
```

The same in `openwaf.yml` ([reference](../reference/configuration.md#apps-groups-of-routes-with-one-configuration)):

```yaml
apps:
  shop:
    routes:
      - shop.example.com
      - api.example.com/v2
    auto_join: true
    mode: block
    paranoia: 2
    limits: {body_bytes: 262144}
```

A whole-host route and its host's own `sites:` settings are one configuration: adding the route moves them into
the app (see [Moving a host's settings](#moving-a-hosts-sites-settings-into-an-app)).

The web UI's **Apps** page shows the apps, each route with why it is a member, pending settings, conflicts,
suggested apps and possible members, with the commands to change them (the page itself is read-only), and where the
settings apply. The REST API
has `GET /api/apps` and the changes ([REST endpoints](../reference/rest-api.md)); MCP has the tools `apps`,
`app_set`, `app_remove`, `app_configure` and `app_confirm`.

## Rolling back to 0.1.3

0.1.3 does not know `apps:` and refuses a file that has it. Remove the `apps:` section first (`openwaf app remove
<name>` for each app). A file saved without apps has no `apps:` key.
