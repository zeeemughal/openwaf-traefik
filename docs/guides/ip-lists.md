# Block or allow IPs

## Block an IP or a range

```sh
docker exec openwaf-backend openwaf ip block add 203.0.113.0/24
docker exec openwaf-backend openwaf ip block del 203.0.113.0/24
```

Blocked IPs get `403`, also in monitor mode - except on sites switched `off` and on `url_allow` paths, which skip
the block list too. IPv4, IPv6 and CIDR ranges work (prefix lengths only, no netmasks; no IPv6 zone such as
`%eth0`; stored in canonical form - see [the reference](../reference/configuration.md#access_rules-list-at-most-199)).
Access rules (below) apply even there.

## Always allow an IP

```sh
docker exec openwaf-backend openwaf ip allow add 198.51.100.7
docker exec openwaf-backend openwaf ip allow del 198.51.100.7
```

!!! warning
    An allowed IP **skips the WAF completely**: no rules, no rate limits. Use it for your own monitoring or office,
    not for whole networks you do not control.

## Look up an IP

```sh
docker exec openwaf-backend openwaf explain 203.0.113.7
```

Shows the lists the IP is on and its recent events. In the [web UI](web-ui.md) click any IP in the logs to block or
allow it.

## Only some IPs may open a path

**Access rules** limit a site or a path to some IPs ("only"), or block some IPs from it ("block"). Example: only your
office may open `/admin/`.

Access rules have no CLI command yet. Add them to `openwaf.yml` ([how to edit it](index.md#edit-openwafyml-by-hand)):

```yaml
access_rules:
  - name: Admin from office
    site: shop.example.com
    path: /admin/
    action: only            # only these IPs; everyone else gets 403
    ips: [192.0.2.0/24]
```

Then check and load it:

```sh
docker exec openwaf-backend openwaf validate
docker exec openwaf-backend openwaf apply
```

Block rules run first, then "only" rules. The global allow list always wins. Paths are matched decoded, normalised
and case-insensitively, so `/Admin/` and `/%61dmin/` are covered too. All fields:
[`access_rules`](../reference/configuration.md#access_rules-list-at-most-199).

## Let a path skip the WAF

For health checks or webhooks with signed payloads:

!!! warning
    These paths skip **everything** after the global allow list, access rules and the direct-IP block: the OWASP
    rules, the IP block list, country and Tor / VPN / datacenter rules, and rate limits. Keep them exact and few.


```yaml
url_allow:
  - {path: /healthz, match: exact}
  - {path: /webhooks/stripe, site: shop.example.com}
```

## Requests to the bare IP address

By default, requests without a hostname or with the server's IP address as the host are refused (`block_direct_ip:
true`). That is almost always a scanner. Loopback and plain `GET` / `HEAD` fetches of `network_exempt_paths`
(default `/.well-known/`, for Let's Encrypt) are exempt.
