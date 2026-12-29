# CLI commands

Run inside the backend container, e.g. `docker exec openwaf-backend openwaf status`. `--json` gives machine-readable
output. Every change is applied at once (`--no-apply` only saves `openwaf.yml`). `openwaf <command> -h` prints the
help of a command. Introduction: [Command line guide](../guides/cli.md).

## Status and configuration

```
openwaf status                       # engine reload status, config summary, rules in sync, log counts,
                                     # engine key and engine auth (enforced / NOT ENFORCED / UNKNOWN),
                                     # request body limits and the engine ceilings
openwaf validate [FILE|-]            # check openwaf.yml (or another file) and the generated rules
openwaf apply                        # generate the rules and load them into the engine; checks that the
                                     # engine refuses requests without the key (rolls back if not)
openwaf key [--rotate]               # the engine key file Traefik reads (engineKeyFile): created when missing,
                                     # --rotate replaces it (the old key stays valid for a grace period); never printed
openwaf config                       # the effective config with all defaults
openwaf sites                        # configured sites + hosts discovered from Traefik (one per host, its routers,
                                     # inspected yes/partial/no, mode) + the OpenWAF middlewares' options
openwaf test [--url http://traefik --host shop.example.com]    # canary: a fake attack must be blocked
                                     # (defaults: settings, else Traefik's host + a discovered/configured site)
openwaf audit [-n N]                 # who changed what, when (CLI, MCP, REST API)
openwaf update-check                 # ask GitHub now for the latest release (at most once a minute; nothing
                                     # when update_check: false); prints the upgrade command for the host
```

## Sites and modes

```
openwaf site set <host> [--mode monitor|block|off|inherit] [--paranoia 0-4] [--threshold N]
openwaf site remove <host>           # the host follows the global settings again
openwaf mode set monitor|block       # global mode
```

## Apps

```
openwaf app list                     # apps, their routes and why each is a member; pending settings, conflicts,
                                     # suggested apps, possible members (reads the Traefik API)
openwaf app set <name> [--route host[/path]]... [--remove-route host[/path]]... [--auto-join on|off]
                     [--mode block|monitor|off|inherit] [--paranoia 0-4] [--threshold N] [--body-bytes 64k] [--args N] [--confirm-looser]
                                     # a change that makes routes less strict needs --confirm-looser
openwaf app remove <name> [--confirm-looser]   # its routes follow their own settings again
openwaf app configure <suggestion-id> [--name N] [--confirm-looser]   # a suggested app, every route an anchor
openwaf app confirm <name> <host[/path]> [--confirm-looser]   # an automatic member takes the app's settings
```

The engine applies an app's settings path by path, the way Traefik routes; see [Apps](../guides/apps.md).

## IP lists, exclusions, custom rules

```
openwaf ip allow|block add|del <ip/cidr>
openwaf exclusion list
openwaf exclusion add --rule 942100[,...] [--site H] [--path P] [--match prefix|exact|regex] [--target ARGS:x] [--comment C]
openwaf exclusion del <n> [--rules 942100,...]   # --rules: only if exclusion n has exactly these rules
openwaf custom-rules show
openwaf custom-rules set FILE|-
```

`exclusion add --target` takes the variable exactly as ModSecurity names it - `explain` prints it. A JSON body field
is `ARGS:<key>`, not `ARGS:json.<key>`. It warns (without failing) when that target never matched in the last 7 days
of events for the site / path.

## Rate limits

```
openwaf rate list                    # rate limits per client IP
openwaf rate add --name N --limit L [--window 10|30|60|120|300|600] [--site H] [--path P] [--match M]
                 [--methods POST,...] [--count-static] [--action block|count] [--penalty S] [--status 429]
                 [--disabled] [--replace]
openwaf rate preset login|api [--site H] [--name N] [--replace]   # login brute force (with a ban) / API budget
openwaf rate del <name|n>            # by name; a number is a position from `rate list` only if no rule has that name
```

## Request body limits

```
openwaf limits show                  # global, per site (with path limits) and the engine ceilings
openwaf limits set [--site H] [--body-bytes 64k] [--args 500]       # global, or a site's (0 = the global limit)
openwaf limits path-add <host> <path> [--match prefix|exact|regex] [--body-bytes N] [--args N] [--comment C]
                 [--replace]         # limits for one path of one site (0 = the site's)
openwaf limits path-del <host> <path> [--match M]
```
Sizes in bytes, or with `k` / `m` (KiB / MiB). See [Body size and field limits](../guides/body-limits.md).

## Per-app settings (labels)

```
openwaf labels show                  # what per-app settings from Traefik / Docker labels may do
openwaf labels key [--new]           # old name of `openwaf key [--rotate]` (kept for scripts)
openwaf labels set [--allowed on|off] [--stricter-only on|off] [--exclude-rules 942100,tag:attack-sqli]
```

## Logs

```
openwaf logs [--tail] [--site H] [--ip IP] [--rule ID] [--action attacks|blocked|monitored|counted|logged|all]
             [--category "SQL injection"] [--network tor|vpn|datacenter] [--hours N] [--limit N]
openwaf explain <unique-id|event number|ip>   # for a blocked request: the narrowest exclusion, ready to run
openwaf collect                      # read new audit log entries into the database now
```

`logs --action attacks` (the default) shows blocked, monitored and counted (rate limits in `count` mode) requests.

| Label | Meaning |
|---|---|
| `blocked` | The request was refused. |
| `monitored` | Over the threshold, or an OpenWAF rule matched, but let through (monitor mode). |
| `counted` | A rate limit in `count` mode fired. |
| `logged` | Below the threshold (only with `logs.low_score: true`). |

The status column is the engine's answer: the status the visitor got for a `blocked` request. For a request the
engine let through it reads `pass`: the request went on to the app, and the app's own answer is not logged (the
engine never sees it; the stored `status` is then the engine's `200`). A `4xx` that no rule blocked (e.g. `408`,
the body never arrived) keeps its number.

## Lists

```
openwaf lists update [geo tor vpn datacenter crawlers relay] [--force] [--accept-large-change]
                                     # --force: download again; --accept-large-change NAME: apply the held
                                     # list currently in lists/NAME.refused.txt (re-check it right before);
                                     # --sha256 HEX (required with --accept-large-change): the held
                                     # list you reviewed (`lists status` shows it);
                                     # --beyond-hard-cap: also when it adds more than four /8s / a /20
openwaf lists status                 # state, sources and credits of the downloaded lists
```

## MCP server and the service

```
openwaf mcp [--transport stdio|http] # MCP server (stdio by default)
openwaf mcp-check                    # start the MCP server over stdio, check tools + annotations, call status/sites
openwaf serve [--api] [--mcp-http]   # the container's process: log collector, daily list updates
                                     # (+ optional REST API / MCP over HTTP)
```

## When the engine refuses new rules

Every change is tested by the engine (`httpd -t`) before it is loaded. If the engine rejects the new rules, the
previous rules **and** `openwaf.yml` are restored and the Apache message is shown (exit code 1).
