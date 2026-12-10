# SPDX-License-Identifier: Apache-2.0
"""Does the engine see the real visitor address? (`openwaf status` warning)

The engine takes the client address from Traefik's `X-Real-Ip` header only when the request comes from a trusted
proxy (`REMOTEIP_INT_PROXY`). If that range does not contain Traefik's network - e.g. the default 172.16.0.0/12 on
Dokploy's 10.0.1.0/24 overlay - every event is logged with Traefik's own address, and IP / country rules see it too.
Symptom in the logs: all recent events come from one internal address, or all of them from inside the trusted range.
"""

from __future__ import annotations

import ipaddress

MIN_EVENTS = 5  # fewer events say nothing
SAMPLE = 200  # most recent events looked at
SAMPLE_HOURS = 24
# internal (non-routed) ranges - not `is_private`, which is also true for the documentation ranges
INTERNAL = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
]
HINT = (
    "the engine probably logs Traefik instead of the visitors: set REMOTEIP_INT_PROXY to Traefik's network "
    "(deploy/detect-network.sh) and re-create the engine. Ignore this if your visitors really come from there."
)

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _networks(values: list[str]) -> list[Network]:
    out: list[Network] = []
    for value in values:
        try:
            out.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return out


def _inside(address: Address, networks: list[Network]) -> bool:
    return any(address.version == n.version and address in n for n in networks)


def client_ip_warning(ips: list[str], trusted: list[str]) -> str:
    """A warning when the client addresses of recent events look like the proxy's, else ""."""
    addresses: list[Address] = []
    for ip in ips:
        try:
            addresses.append(ipaddress.ip_address(ip))
        except ValueError:
            continue
    if len(addresses) < MIN_EVENTS:
        return ""
    trusted_networks = _networks(trusted)
    if trusted_networks and all(_inside(a, trusted_networks) for a in addresses):
        return (
            f"all {len(addresses)} recent events come from inside the trusted proxy range "
            f"({' '.join(trusted)}) - {HINT}"
        )
    distinct = set(addresses)
    if len(distinct) == 1:
        address = next(iter(distinct))
        if _inside(address, INTERNAL):
            return f"all {len(addresses)} recent events come from one internal address ({address}) - {HINT}"
    return ""
