# SPDX-License-Identifier: Apache-2.0
"""Optional, read-only site discovery from the Traefik API (`/api/http/routers`): hosts from `Host(...)` rules.

The backend never talks to Docker; Traefik's API (e.g. http://traefik:8080 with `--api.insecure` on an internal
network, or behind basic auth) is enough.
"""

from __future__ import annotations

import json
import re
import urllib.request

HOST_CALL_RE = re.compile(r"\bHost\(([^)]*)\)")
ARG_RE = re.compile(r"`([^`]*)`|\"([^\"]*)\"")


def hosts_from_rule(rule: str) -> list[str]:
    """`Host(`a.com`) || Host(`b.com`, `c.com`) && PathPrefix(`/x`)` -> [a.com, b.com, c.com] (HostRegexp/HostSNI ignored)."""
    out = []
    for call in HOST_CALL_RE.findall(rule or ""):
        for a, b in ARG_RE.findall(call):
            h = (a or b).strip().lower()
            if h and h not in out:
                out.append(h)
    return out


def http_get_json(url: str, timeout: float = 5.0, auth: str = ""):
    headers = {"Accept": "application/json", "User-Agent": "openwaf-traefik"}
    if auth:
        headers["Authorization"] = auth
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - URL from the operator's settings
        return json.loads(r.read().decode("utf-8"))


def discover(api_url: str, auth: str = "", fetch=None) -> list[dict]:
    """[{host, router, entrypoints, provider, status}] sorted by host. Raises on connection errors."""
    fetch = fetch or http_get_json
    out = []
    page = 1
    while page <= 50:
        routers = fetch(f"{api_url.rstrip('/')}/api/http/routers?per_page=500&page={page}", auth=auth)
        if not isinstance(routers, list) or not routers:
            break
        for r in routers:
            for h in hosts_from_rule(r.get("rule", "")):
                out.append(
                    {
                        "host": h,
                        "router": r.get("name", ""),
                        "entrypoints": r.get("entryPoints") or [],
                        "provider": r.get("provider", ""),
                        "status": r.get("status", ""),
                    }
                )
        if len(routers) < 500:
            break
        page += 1
    return sorted(out, key=lambda x: (x["host"], x["router"]))
