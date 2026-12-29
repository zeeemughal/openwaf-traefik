# Behind a CDN or another proxy

When visitors reach Traefik through a CDN (for example Cloudflare) or another proxy, Traefik's peer is the proxy, not
the visitor. Traefik then sets `X-Real-Ip` to the proxy's address. The engine logs, rate-limits and checks the
country of that address, and the app receives it in `X-Real-Ip` too.

The plugin option `trustedProxies` fixes this. List the proxies' addresses, and the plugin works out the visitor
address from `X-Forwarded-For` and sets `X-Real-Ip` to it. The engine and the app both get that address.
`X-Forwarded-For` itself is passed on unchanged.

!!! note "Plugin version"
    `trustedProxies` is in this repository's plugin (local plugin) from this version on. The catalog plugin gets it
    with its next release after v0.2.0.

## 1. Traefik must keep `X-Forwarded-For` from the proxy

Traefik removes `X-Forwarded-For` from peers it does not trust. List the proxy's ranges in the entrypoint's
`forwardedHeaders.trustedIPs` (static configuration, Traefik restart):

```yaml title="traefik.yml"
entryPoints:
  websecure:
    forwardedHeaders:
      trustedIPs:   # Cloudflare: https://www.cloudflare.com/ips/
        - 173.245.48.0/20
        - 103.21.244.0/22
        - 103.22.200.0/22
        - 103.31.4.0/22
        - 141.101.64.0/18
        - 108.162.192.0/18
        - 190.93.240.0/20
        - 188.114.96.0/20
        - 197.234.240.0/22
        - 198.41.128.0/17
        - 162.158.0.0/15
        - 104.16.0.0/13
        - 104.24.0.0/14
        - 172.64.0.0/13
        - 131.0.72.0/22
        - 2400:cb00::/32
        - 2606:4700::/32
        - 2803:f800::/32
        - 2405:b500::/32
        - 2405:8100::/32
        - 2a06:98c0::/29
        - 2c0f:f248::/32
```

Set it on every entrypoint the proxy uses (`web` too, if the proxy talks plain HTTP). The CDN's ranges change from
time to time: check its list now and then and update both places.

## 2. Tell the plugin which proxies to trust

The same ranges go into `trustedProxies` on the inspecting middleware (dynamic configuration, no restart):

```yaml title="dynamic/openwaf.yml"
http:
  middlewares:
    openwaf:
      plugin:
        openwaf:
          wafUrl: http://openwaf-engine:8080
          engineKeyFile: /etc/traefik/dynamic/openwaf/engine-key
          trustedProxies:
            - 173.245.48.0/20
            - 2400:cb00::/32
            # ... every range from step 1
```

Entries are IPv4 or IPv6 addresses or CIDR ranges. An invalid entry stops the middleware from loading, and Traefik
shows the error. The option is accepted only on file-provider middlewares (`@file`), and not on `settingsOnly`
instances.

### The middleware on a second entrypoint

Some setups route the public entrypoint to a service that points back at a second Traefik entrypoint, and attach the
middleware only there. The plugin's peer is then Traefik itself, on its Docker network. Add that network to both
lists: to `forwardedHeaders.trustedIPs` of the second entrypoint, and to `trustedProxies` next to the CDN ranges.
The range is `REMOTEIP_INT_PROXY` in `deploy/.env`.

```yaml
          trustedProxies:
            - 172.18.0.0/16      # Traefik's Docker network (your range: REMOTEIP_INT_PROXY in deploy/.env)
            - 173.245.48.0/20
            # ... the CDN's ranges
```

## How the visitor address is chosen

The plugin trusts only addresses that a trusted proxy wrote:

1. If the peer (the address that connected to Traefik) is not in `trustedProxies`, the peer is the visitor. Forwarded
   headers are ignored.
2. Otherwise `X-Forwarded-For` (all header lines) is read from right to left, and trusted addresses are skipped. The
   first address that is not trusted is the visitor. Entries to its left are not read, because anyone can put them
   there.
3. If an entry is not an IP address, the walk stops there and the last trusted address before it is used.
4. If every entry is trusted, the leftmost one is used: the request came from a trusted proxy itself. If there is no
   `X-Forwarded-For` at all, the peer is used.

Vendor headers such as `Cf-Connecting-Ip` are never read. Without `trustedProxies` nothing changes: the plugin
passes on Traefik's `X-Real-Ip`.

## Check it

Open a site through the CDN, then run `docker exec openwaf-backend openwaf logs --action all --hours 1`. The IP
column must show your own public address, not the CDN's. If it still shows the CDN's, see
[The logs show the proxy's address](../operations/troubleshooting.md#the-logs-show-the-proxys-address).
