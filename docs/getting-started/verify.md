# Verify it works

Run these after the install, after every upgrade, and whenever something looks wrong.
All commands run on the server, in the backend container.

!!! tip "Shorter commands"
    `alias openwaf='docker exec -i openwaf-backend openwaf'` lets you type `openwaf status` instead of
    `docker exec openwaf-backend openwaf status`. The pages below use the long form so you can copy them.

## 1. The test attack (canary)

```sh
docker exec openwaf-backend openwaf test
```

It sends a harmless fake SQL injection through Traefik to one of your sites. It must be blocked, so the site must be
in **block** mode (in monitor mode, put a test site in block mode first:
`docker exec openwaf-backend openwaf site set test.example.com --mode block`):

```
PASS: attack blocked - protection is on (http://traefik with Host shop.example.com (from Traefik, mode block))
```

If it says `attack NOT blocked` or `failed`, see [Troubleshooting](../operations/troubleshooting.md#openwaf-test-fails).
Pick the target yourself with `--url` and `--host`:

```sh
docker exec openwaf-backend openwaf test --url http://traefik --host shop.example.com
```

The site must be in `block` mode. In monitor mode the attack is only logged, so the test cannot pass.

## 2. By hand, with curl

From any computer (replace the host with one of your sites):

```sh
curl -s -o /dev/null -w '%{http_code}\n' "https://shop.example.com/"                      # 200 (or your app's usual code)
curl -s -o /dev/null -w '%{http_code}\n' "https://shop.example.com/?id=1'%20OR%20'1'='1"  # 403
```

## 3. Status

```sh
docker exec openwaf-backend openwaf status
```

```
engine:     reloaded (config test ok)
config:     /data/openwaf.yml  mode=block paranoia=1 threshold=5
rules:      in sync with config
lists:      allow=0 block=0 exclusions=0 access_rules=0 url_allow=0 custom_rules=no
logs:       12 events, 3 blocked in 24 h
lists:      automatic updates every 24 h, last never
update:     not checked yet (you run 0.1.7; `openwaf serve` checks once a day, `openwaf update-check` now)
engine key: set
engine auth: enforced
```

Look for: `engine: reloaded`, `rules: in sync`, `engine key: set`, `engine auth: enforced`, and **no** `WARNING`
lines. `engine auth: NOT ENFORCED` or `UNKNOWN`: see [Engine key](../guides/engine-key.md#check-it).

Check also that Traefik's plugin sends the right key (no output is good):

```sh
docker logs <traefik container> 2>&1 | grep 'engine authentication failed'
```

## 4. Your sites and their mode

```sh
docker exec openwaf-backend openwaf sites
```

It lists the sites you configured and the ones found in Traefik (needs `OPENWAF_TRAEFIK_API`), with the mode each
one gets (`block`, `monitor` or `off`).

## 5. The real visitor address

Open one of your sites in a browser, then:

```sh
docker exec openwaf-backend openwaf logs --action all --hours 1
```

The IP column must show **your** public address. If it shows a Docker address (like `172.x` or `10.0.x`), the engine
does not trust Traefik's `X-Real-Ip` header: see [Real IP is wrong](../operations/troubleshooting.md#the-logs-show-traefiks-address-not-the-visitors).
If it shows a CDN's or proxy's address: [Behind a CDN or another proxy](../guides/behind-a-proxy.md).

!!! note
    Normal requests are not logged unless they match a rule. If the list is empty, run the curl attack from step 2
    from your computer and look again (`--action attacks`, the default, shows blocked and monitored requests).

## 6. Optional: the MCP server

```sh
docker exec openwaf-backend openwaf mcp-check
```

Starts the MCP server for AI assistants, checks its tools, and calls `status` and `sites`. It changes nothing.
