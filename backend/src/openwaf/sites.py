# SPDX-License-Identifier: Apache-2.0
"""Sites = hosts. Helpers shared by the generator, the log collector and the service.

A site is keyed by its host; `aliases` are more hosts of the same site. `*.example.com` matches exactly one label,
the same as the generated ModSecurity regex. Hosts are normalised like the engine does (lower-case, no port, no
trailing dot).
"""
from __future__ import annotations

from typing import Any

from .util import norm_host

DEFAULT_THRESHOLD = 5


def site_hosts(cfg: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """{site: {"domains": [host, *aliases]}}."""
    return {name: {"domains": [name, *(s.get("aliases") or [])]} for name, s in (cfg.get("sites") or {}).items()}


def matches(pattern: str, host: str) -> bool:
    """Does a site host / alias (possibly `*.example.com`) match a normalised host?"""
    if pattern.startswith("*."):
        first, _, rest = host.partition(".")
        return bool(first) and rest == pattern[2:]
    return pattern == host


def _lookup(table: dict[str, Any], host: str) -> Any:
    host = norm_host(host)
    if host in table:                                 # an exact host wins over a wildcard
        return table[host]
    for pattern, value in table.items():
        if pattern.startswith("*.") and matches(pattern, host):
            return value
    return None


def site_modes(cfg: dict[str, Any]) -> dict[str, Any]:
    """Host patterns -> effective mode (block|monitor|off) and inbound threshold, for labelling log events."""
    hosts: dict[str, str] = {}
    thresholds: dict[str, int] = {}
    for name, s in site_hosts(cfg).items():
        sc = cfg["sites"].get(name) or {}
        mode = sc.get("mode", "inherit")
        for d in s["domains"]:
            if mode in ("block", "monitor", "off"):
                hosts[d] = mode
            if int(sc.get("inbound_threshold") or 0) > 0:
                thresholds[d] = int(sc["inbound_threshold"])
    return {"global": cfg.get("mode", "block"), "hosts": hosts, "thresholds": thresholds,
            "inbound_threshold": int(cfg.get("inbound_threshold") or DEFAULT_THRESHOLD)}


def host_mode(modes: dict[str, Any], host: str) -> str:
    """Effective mode of a host: its site's mode, or the global mode."""
    return _lookup(modes.get("hosts") or {}, host) or modes.get("global", "block")


def host_threshold(modes: dict[str, Any], host: str) -> int:
    return int(_lookup(modes.get("thresholds") or {}, host) or modes.get("inbound_threshold") or DEFAULT_THRESHOLD)
