# SPDX-License-Identifier: Apache-2.0
"""Sites = hosts. Helpers shared by the generator, the log collector and the service.

A site is keyed by its host; `aliases` are more hosts of the same site. `*.example.com` matches exactly one label,
the same as the generated ModSecurity regex. Hosts are normalised like the engine does (lower-case, no port, no
trailing dot).
"""

from __future__ import annotations

from typing import Any, TypedDict

from .config import Config
from .util import norm_host

DEFAULT_THRESHOLD = 5


class SiteModes(TypedDict, total=False):
    global_mode: str
    hosts: dict[str, str]  # host pattern -> block | monitor | off
    thresholds: dict[str, int]  # host pattern -> inbound threshold
    inbound_threshold: int
    plan: dict[str, Any] | None  # the applied app plan (scoping.py): route -> app -> threshold


def site_hosts(cfg: Config) -> dict[str, list[str]]:
    """{site: [host, *aliases]}."""
    return {name: [name, *site.aliases] for name, site in cfg.sites.items()}


def domains_for(hosts: dict[str, list[str]], site: str) -> list[str]:
    """Hosts of a configured site, or just the host itself for a site that has no settings."""
    return hosts.get(site, [site])


def matches(pattern: str, host: str) -> bool:
    """Does a site host / alias (possibly `*.example.com`) match a normalised host?"""
    if pattern.startswith("*."):
        first, _, rest = host.partition(".")
        return bool(first) and rest == pattern[2:]
    return pattern == host


def _lookup[T](table: dict[str, T], host: str) -> T | None:
    host = norm_host(host)
    if host in table:  # an exact host wins over a wildcard
        return table[host]
    for pattern, value in table.items():
        if pattern.startswith("*.") and matches(pattern, host):
            return value
    return None


def site_modes(cfg: Config) -> SiteModes:
    """Host patterns -> effective mode (block|monitor|off) and inbound threshold, for labelling log events."""
    hosts: dict[str, str] = {}
    thresholds: dict[str, int] = {}
    for name, site in cfg.sites.items():
        for host in [name, *site.aliases]:
            if site.mode != "inherit":
                hosts[host] = site.mode
            if site.inbound_threshold > 0:
                thresholds[host] = site.inbound_threshold
    return {
        "global_mode": cfg.mode,
        "hosts": hosts,
        "thresholds": thresholds,
        "inbound_threshold": cfg.inbound_threshold,
    }


def host_mode(modes: SiteModes, host: str) -> str:
    """Effective mode of a host: its site's mode, or the global mode."""
    return _lookup(modes["hosts"], host) or modes["global_mode"]


def host_threshold(modes: SiteModes, host: str, raw_host: str = "", raw_uri: str = "", raw_clean: bool = True) -> int:
    """Inbound anomaly threshold that applied to a request: through its app route (the applied plan: route ->
    app -> threshold, the same order as the engine rules) when the host has one, else its site's or the global."""
    own = _lookup(modes["thresholds"], host) or modes["inbound_threshold"] or DEFAULT_THRESHOLD
    plan = modes.get("plan")
    if plan and raw_uri:
        from . import scoping  # here: scoping imports apps, which imports this module

        return scoping.threshold(plan, raw_host or host, raw_uri, own, raw_clean)  # type: ignore[arg-type]
    return own
