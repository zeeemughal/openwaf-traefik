# Monitor first, then block

The WAF can block real users by mistake (a "false positive"), for example a blog post that contains SQL. On a site
with real visitors, start in **monitor** mode: attacks are logged but not blocked. Fix false positives, then block.

| Mode | What happens to an attack |
|---|---|
| `block` (default) | Blocked with `403` and logged as `blocked`. |
| `monitor` | Let through and logged as `monitored`. |
| `off` (per site) | Not inspected, not logged. |

## 1. Switch to monitor

Everything:

```sh
docker exec openwaf-backend openwaf mode set monitor
```

Or only a new site, while the rest stays in block mode:

```sh
docker exec openwaf-backend openwaf site set new.example.com --mode monitor
```

!!! note
    Monitor mode only affects the OWASP rules. Rules you set on purpose still apply: IP block lists, access rules,
    countries and networks set to `block`, rate limits, and the block on requests to the bare IP address. Requests
    over the [body size and field limits](body-limits.md) are only logged (0.1.1 and earlier refused them in monitor mode too:
    [Known limitations](../limitations.md)).

## 2. Watch the logs for a few days

```sh
docker exec openwaf-backend openwaf logs --action monitored --hours 72
docker exec openwaf-backend openwaf logs --site new.example.com --tail    # live, Ctrl+C to stop
```

Each line shows the time, the result, the host, the client IP, the request and the rule that matched.
In the [web UI](web-ui.md) this is the **Logs** page, with a chart on the **Overview**.

## 3. Decide for each event

- **An attack** (strange URLs, scanners, `' OR 1=1`): nothing to do. Block mode will stop it.
- **A normal user action** (saving a form, searching, uploading): a false positive.
  [Add an exclusion](false-positives.md) for exactly that field and page.

## 4. Switch to block

Site by site:

```sh
docker exec openwaf-backend openwaf site set new.example.com --mode block
```

Or everything:

```sh
docker exec openwaf-backend openwaf mode set block
docker exec openwaf-backend openwaf test     # the test attack is blocked again
```

## Paranoia level

The paranoia level (1-4) sets how strict the OWASP rules are. **1** (default) has very few false positives. Higher
levels add rules and false positives. Raise it one step at a time, in monitor mode first:

```sh
docker exec openwaf-backend openwaf site set shop.example.com --paranoia 2
```

The anomaly threshold (`--threshold`, default 5) is the score that blocks a request. Each matched rule adds to the
score (a critical match adds 5). Do not raise it to hide false positives; add exclusions instead.
