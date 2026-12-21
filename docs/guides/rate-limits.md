# Rate limits

A rate limit counts the requests of each client IP. Over the limit, the IP gets `429 Too Many Requests` with a
`Retry-After` header, until the time window ends. Like AWS WAF rate-based rules.

## Protect a login page (one command)

```sh
docker exec openwaf-backend openwaf rate preset login --site shop.example.com
```

The `login` preset: `POST` requests to login pages (`wp-login.php`, `xmlrpc.php`, anything with `login` or `signin`),
**20 per 5 minutes** per IP, then a **15-minute ban**.

The `api` preset: `/api/`, 300 requests per minute per IP, static files counted too.

```sh
docker exec openwaf-backend openwaf rate preset api --site api.example.com
```

## Your own rule

```sh
docker exec openwaf-backend openwaf rate add --name "Search" --site shop.example.com \
  --path /search --limit 60 --window 60
```

| Flag | Meaning |
|---|---|
| `--limit` | Requests per window and IP. The next one gets `429`. |
| `--window` | Seconds: `10`, `30`, `60`, `120`, `300` or `600`. |
| `--site`, `--path`, `--match` | Where it applies (default: everywhere). |
| `--methods POST,PUT` | Only these methods (default: all). |
| `--penalty 900` | A ban: blocked for 900 s from the last refused request (max. 3600). A client that keeps sending stays banned. |
| `--action count` | Only log (`counted`), do not block - to try a rule first. |
| `--count-static` | Also count css, js, images and fonts (not counted by default). |
| `--replace` | Change the rule with this name. |

## Try first, then block

```sh
docker exec openwaf-backend openwaf rate add --name "Search" --path /search --limit 60 --action count
docker exec openwaf-backend openwaf logs --action counted --hours 24
docker exec openwaf-backend openwaf rate add --name "Search" --path /search --limit 60 --replace   # now block
```

## List and remove

```sh
docker exec openwaf-backend openwaf rate list
docker exec openwaf-backend openwaf rate del "Search"     # by name (or by number from `rate list`)
```

## Good to know

- Rate limits also apply in monitor mode. They do not apply to sites switched `off`, allow-listed IPs or URLs.
- One log event per IP, rule and episode: repeats are not logged.
- At most **30** rules, any names. The engine stores the counters of one client IP in three small records; each rule
  gets one of them when it is created, saved as `collection` in `openwaf.yml` (you never set it). So editing,
  disabling or removing other rules never resets a rule's counter or lifts a ban.
- **When rules change:** a rule you keep keeps its counters and bans, also when you edit its limit or window
  (the counter belongs to the rule's name). A rule you remove or rename loses them: for two hours after the change
  (longer than any window or ban lasts), `openwaf apply` also deletes its old counters from each client's record the
  next time that client is counted (since 0.1.4). Each record holds only about 12 counters, so without this, replacing
  many rules at once could make a client's record too large to store - and that client would no longer be counted
  until the old counters expired. The removed rules are remembered in `rate-removed.json` in the backend's state
  directory.
- A rule written into `openwaf.yml` by hand gets its `collection` on the next `openwaf apply`, which then **saves
  `openwaf.yml` again - comments in the file are lost**.
- Counters live in the engine's memory and start from zero when the engine restarts.
- **Parallel requests.** Requests of one IP that arrive at the same moment are all counted, but they read the
  counter before any of them is stored: a burst can pass before it is counted, and the next request is refused.
  This is a ModSecurity limit.
- **Bans and requests in progress.** A ban lasts `penalty` seconds from the last refused request. A request of the
  same client that was already in progress when the ban started can shorten it when it ends: if the client then
  stays silent, the ban can end when the current window ends instead; the client's next request is refused and
  sets the ban to `penalty` seconds again.
- **Requests in progress across the end of a window** do not reset a counter, a block or a ban: each request still
  in progress when a window ends extends the client's next window by the time it ran past the window's end plus
  2 seconds; these add up. Through Traefik a request is in the engine only for the milliseconds it takes to inspect
  it, so this is rare and adds about 2 seconds each. The one exception is a race of microseconds: a request that is
  being finished at the exact moment its window ends can still reset that client's counter once.
- **Long-polling and streaming clients.** Through Traefik these do not stretch windows: the plugin reads the request
  before it asks the engine and the app's answer never passes the engine, so a long-polling or streaming request is
  in the engine only for its inspection. Only a request that takes long to inspect (a large body) can run past a
  window's end by more than milliseconds. Many clients behind one shared IP address (an office, a carrier NAT) are
  one client for a rate limit: set the limit for all of them together.
- **When a window starts.** Windows are fixed, and a rule's window starts with the client's first request in any
  rule of the same counter collection (`openwaf rate list` shows each rule's collection), not necessarily with its
  first request in that rule. This only shifts the window; it does not let more requests through.

The ban limit above comes from how ModSecurity 2 stores counters; it is not a setting. If it matters for a rule,
use a longer window: a silent client is blocked at least until the window ends, unless the `penalty` is shorter
than the rest of the window.
- The counted IP is the real visitor address. Check it once:
  [Verify it works](../getting-started/verify.md#5-the-real-visitor-address).

All fields: [`rate_limits`](../reference/configuration.md#rate_limits-list-at-most-30).
