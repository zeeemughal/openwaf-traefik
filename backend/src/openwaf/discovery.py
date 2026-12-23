# SPDX-License-Identifier: Apache-2.0
"""Optional, read-only site discovery from the Traefik API (`/api/http/routers`): hosts from `Host(...)` rules, and
the OpenWAF plugin middlewares (`/api/http/middlewares`) with their per-app settings (Traefik / Docker labels).

The backend never talks to Docker; Traefik's API (e.g. http://traefik:8080 with `--api.insecure` on an internal
network, or behind basic auth) is enough.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable
from typing import Any, TypedDict

from . import apps

HOST_CALL_RE = re.compile(r"\bHost\(([^)]*)\)", re.I)  # Traefik matcher names are case-insensitive
ARG_RE = re.compile(r"`([^`]*)`|\"([^\"]*)\"")
PAGE_SIZE = 500
MAX_PAGES = 50
TIMEOUT = 5.0
MAX_TEXT_BYTES = 64 << 20  # /api/rawdata of a large Traefik (searched for the engine key)


class Discovered(TypedDict, total=False):
    host: str
    router: str
    entrypoints: list[str]
    provider: str
    status: str
    middlewares: list[str]  # the router's middleware chain in order (entrypoint middlewares first)
    mode: str  # filled in by the service
    labels: dict[str, Any]  # per-app settings of OpenWAF middlewares in the chain (filled in by the service)


Fetch = Callable[..., Any]


def hosts_from_rule(rule: str) -> list[str]:
    """`Host(`a.com`) || Host(`b.com`, `c.com`) && PathPrefix(`/x`)` -> [a.com, b.com, c.com] (HostRegexp/HostSNI
    ignored). Negated hosts are left out: `!Host(a)` serves every host but a. A rule the parser cannot read: its
    Host() calls by text, none at all when it has a negation."""
    values: list[str] = []

    def walk(node: Any, negated: bool) -> None:
        if node[0] == "call":
            if not negated and str(node[1]).lower() == "host":
                values.extend(node[2])
        elif node[0] == "not":
            walk(node[1], not negated)
        else:
            for part in node[1]:
                walk(part, negated)

    try:
        walk(apps.parse_rule((rule or "").strip()), False)
    except (apps.Ambiguous, RecursionError):
        if "!" not in (rule or ""):
            values = [b or q for call in HOST_CALL_RE.findall(rule or "") for b, q in ARG_RE.findall(call)]
    out: list[str] = []
    for value in values:
        host = value.strip().lower()
        if host and host not in out:
            out.append(host)
    return out


def http_get_json(url: str, timeout: float = TIMEOUT, auth: str = "") -> Any:
    headers = {"Accept": "application/json", "User-Agent": "openwaf-traefik"}
    if auth:
        headers["Authorization"] = auth
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # URL from the operator's settings
        return json.loads(response.read().decode("utf-8"))


def http_get_text(url: str, timeout: float = TIMEOUT, auth: str = "") -> str:
    headers = {"Accept": "application/json", "User-Agent": "openwaf-traefik"}
    if auth:
        headers["Authorization"] = auth
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # URL from the operator's settings
        return str(response.read(MAX_TEXT_BYTES).decode("utf-8", "replace"))


def middleware_pages(api_url: str, auth: str = "", fetch: Callable[..., str] | None = None) -> list[str]:
    """The raw text of every page of /api/http/middlewares (to look for a secret in it)."""
    fetch = fetch or http_get_text
    out = []
    for page in range(1, MAX_PAGES + 1):
        text = fetch(f"{api_url.rstrip('/')}/api/http/middlewares?per_page={PAGE_SIZE}&page={page}", auth=auth)
        out.append(text)
        try:
            items = json.loads(text)
        except ValueError:
            break
        if not isinstance(items, list) or len(items) < PAGE_SIZE:
            break
    return out


def _pages(url: str, auth: str, fetch: Fetch) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        items = fetch(f"{url}?per_page={PAGE_SIZE}&page={page}", auth=auth)
        if not isinstance(items, list) or not items:
            break
        out += [item for item in items if isinstance(item, dict)]
        if len(items) < PAGE_SIZE:
            break
    return out


def http_routers(api_url: str, auth: str = "", fetch: Fetch | None = None) -> list[dict[str, Any]]:
    """Every HTTP router as Traefik's API reports it. Raises OSError / ValueError."""
    return _pages(f"{api_url.rstrip('/')}/api/http/routers", auth, fetch or http_get_json)


def truncated(items: list[Any]) -> bool:
    """A read that may have stopped at the page cap (MAX_PAGES x PAGE_SIZE): it may be incomplete."""
    return len(items) >= MAX_PAGES * PAGE_SIZE


def http_middlewares(api_url: str, auth: str = "", fetch: Fetch | None = None) -> list[dict[str, Any]]:
    """Every HTTP middleware as Traefik's API reports it (type, options). Raises OSError / ValueError."""
    return _pages(f"{api_url.rstrip('/')}/api/http/middlewares", auth, fetch or http_get_json)


def http_services(api_url: str, auth: str = "", fetch: Fetch | None = None) -> list[dict[str, Any]]:
    """Every HTTP service (server URLs, usedBy) as Traefik's API reports it. Raises OSError / ValueError."""
    return _pages(f"{api_url.rstrip('/')}/api/http/services", auth, fetch or http_get_json)


def tcp_routers(api_url: str, auth: str = "", fetch: Fetch | None = None) -> list[dict[str, Any]]:
    """Every TCP router (never inspected by the HTTP plugin). Raises OSError / ValueError."""
    return _pages(f"{api_url.rstrip('/')}/api/tcp/routers", auth, fetch or http_get_json)


def flatten(routers: list[dict[str, Any]]) -> list[Discovered]:
    """[{host, router, entrypoints, provider, status, middlewares}] per router and host, sorted by host (routers
    without a Host() rule are left out)."""
    out: list[Discovered] = []
    for router in routers:
        for host in hosts_from_rule(router.get("rule", "")):
            out.append(
                {
                    "host": host,
                    "router": router.get("name", ""),
                    "entrypoints": router.get("entryPoints") or [],
                    "provider": router.get("provider", ""),
                    "status": router.get("status", ""),
                    "middlewares": [str(m) for m in router.get("middlewares") or []],
                }
            )
    return sorted(out, key=lambda found: (found["host"], found["router"]))


def discover(api_url: str, auth: str = "", fetch: Fetch | None = None) -> list[Discovered]:
    """[{host, router, entrypoints, provider, status}] sorted by host. Raises OSError / ValueError on failures."""
    return flatten(http_routers(api_url, auth, fetch))


# options that identify an OpenWAF plugin instance, whatever name the plugin has in Traefik's static configuration
OPENWAF_KEYS = {"wafurl", "settingsonly"}


def openwaf_middlewares(api_url: str, auth: str = "", fetch: Fetch | None = None) -> dict[str, dict[str, Any]]:
    """{middleware name: plugin options} of every OpenWAF plugin instance (recognised by its wafUrl / settingsOnly
    option). Values are as Traefik reports them (label values are strings). Raises OSError / ValueError."""
    fetch = fetch or http_get_json
    out: dict[str, dict[str, Any]] = {}
    for page in range(1, MAX_PAGES + 1):
        items = fetch(f"{api_url.rstrip('/')}/api/http/middlewares?per_page={PAGE_SIZE}&page={page}", auth=auth)
        if not isinstance(items, list) or not items:
            break
        for item in items:
            plugin = item.get("plugin") if isinstance(item, dict) else None
            if not isinstance(plugin, dict):
                continue
            for options in plugin.values():
                if isinstance(options, dict) and OPENWAF_KEYS & {str(k).lower() for k in options}:
                    out[str(item.get("name", ""))] = options
        if len(items) < PAGE_SIZE:
            break
    return out
