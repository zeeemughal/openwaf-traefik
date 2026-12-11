# Guides

Short, task-based pages. Each one shows the commands to copy. Most tasks can be done four ways: the CLI, the
[web UI](web-ui.md), an [AI assistant (MCP)](mcp.md) or the [REST API](rest-api.md). The guides use the CLI.

| I want to... | Guide |
|---|---|
| Roll out safely on a live site | [Monitor first, then block](monitor-then-block.md) |
| Stop a legitimate request from being blocked | [Fix a false positive](false-positives.md) |
| Block an attacker, or always allow my office | [Block or allow IPs](ip-lists.md) |
| Block countries, Tor, VPNs or datacenters | [Countries, VPN and datacenter lists](countries-networks.md) |
| Stop brute force on my login page | [Rate limits](rate-limits.md) |
| Allow larger forms / JSON bodies on one path, or lower the limits | [Body size and field limits](body-limits.md) |
| Set the WAF per app with Docker labels | [Per-app settings](per-app-labels.md) |
| Write my own ModSecurity rules | [Custom rules](custom-rules.md) |
| Understand or rotate the engine key, fix `511` / `502` after setup | [Engine key](engine-key.md) |
| Click instead of type | [Web UI](web-ui.md) |
| Let Claude, Cursor or another assistant manage it | [AI assistants (MCP)](mcp.md) |
| Run commands on the server | [Command line (CLI)](cli.md) |
| Automate it from my own tools | [REST API](rest-api.md) |

## Where the settings live

All WAF settings are in one file, `openwaf.yml`. On the server it is `deploy/data/backend/openwaf.yml` (in the
container: `/data/openwaf.yml`). The CLI, web UI, MCP server and REST API all edit this file and load the new rules
into the engine at once. You can also edit it by hand. Every option:
[openwaf.yml reference](../reference/configuration.md).

### Edit openwaf.yml by hand

Some settings (access rules, URL allowlist, countries, anonymous networks) have no CLI command yet. Edit the file on
the server, check it, load it:

```sh
cd openwaf-traefik/deploy
sudo nano data/backend/openwaf.yml                     # created by the first change; create it if it is missing
sudo chown 999:999 data/backend/openwaf.yml            # the backend must be able to read and rewrite it
docker exec openwaf-backend openwaf validate           # clear errors, nothing changed yet
docker exec openwaf-backend openwaf apply              # load it; the old rules come back if the engine refuses
```

The CLI, UI, MCP and REST API rewrite this file when they change something: your comments in it are not kept.
`openwaf apply` can rewrite it too, once, when a rate limit has no `collection` yet (it stores the counter slot it
assigned - see [Rate limits](rate-limits.md#good-to-know)). Keep your own commented copy elsewhere if you need one.
