# SPDX-License-Identifier: Apache-2.0
"""Apps: one configuration per app (a group of routes). Membership only - read-only towards Traefik.

A route is one host plus an optional path prefix, as a Traefik router rule `Host(h)` or `Host(h) && PathPrefix(p)`
names it. Pure ORs of hosts (`Host(a) || Host(b)`, optionally `&& PathPrefix(p)`) are expanded to one route per host;
any other rule (HostRegexp, Path, PathRegexp, headers, methods, negations, ...) gives no route here.

Which app a route belongs to (claims, strongest first):
1. anchor: the route is listed under the app's `routes:` in openwaf.yml;
2. file option: an OpenWAF middleware of Traefik's file provider (`@file`, written by the admin) in the route's router
   chain has the option `app: <name>`;
3. automatic (`auto_join: true`, the default), against the routers of the app's anchors - never by IP address:
   a) same backend URL: every server URL of the router's service is a host NAME (not an IP literal) and the URL set
      equals the one of an anchor router's service (a Dokploy Application: `http://<appName>:<port>` for every
      domain);
   b) same Dokploy app: only when Dokploy is detected (its own service `dokploy-service-app@file` is in Traefik's
      API), a Dokploy router name (`<appName>-router[-websecure]-K@file`, `<appName>-K-<entrypoint>@docker|swarm`)
      with the same appName as an anchor router (Dokploy Compose and stacks, whose URLs are container IPs);
   c) same Traefik service as an anchor router (two routers, one service).
   An `app:` option on a middleware of another provider (Docker labels) counts as automatic too, and only while
   openwaf.yml `labels: allowed` is on.
Each router of a route resolves to the app of its strongest claim; two apps at that level -> conflict. When the
routers of one route (web + websecure) resolve to different apps, that is a conflict too. A route in conflict joins
NO app and gets, per setting, the strictest of the claimants and its own settings.

Settings per setting (mode block > monitor > off, paranoia higher, inbound threshold lower, body bytes / args lower):
anchors and file options take the app's settings (they may loosen); an automatic member keeps its own value for
every setting where it is stricter than the app's ("pending": the admin confirms the loosening by adding the route
as an anchor). NOTE: until app settings are enforced (config.APP_SETTINGS_ENFORCED) nothing here is enforced: the
generated engine rules still apply
the per-host settings of `sites:` (see config.APP_SETTINGS_ENFORCED). The settings are computed so the planned
result and the pending loosenings can be shown and confirmed before enforcement arrives.

Last-known membership is kept in <data>/state/apps.json: a member whose routers disappear from Traefik (a redeploy)
or that stops being claimed stays a member for GRACE_SECONDS, then leaves; joins and leaves go to the audit trail.
When Traefik's API cannot be read the last-known membership is reported unchanged and the state is not touched.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.parse
from collections.abc import Iterator
from typing import Any, TypedDict

from . import config as configmod
from .config import (
    HOST_RE,
    PATH_SAFE_RE,
    Config,
    check_app_name,
    route_key,
)
from .discovery import ARG_RE
from .hostgroups import _balanced, branches
from .sites import matches
from .util import norm_host

GRACE_SECONDS = 600.0
STATE_FILE = "apps.json"
STATE_VERSION = 1
MAX_STATE_ROUTES = 5000
DOKPLOY_MARKER = "dokploy-service-app@file"  # Dokploy's own panel service (dynamic/dokploy.yml), always present
APP_OPTION = "app"  # the OpenWAF middleware option that names an app (read from Traefik's API)

ANCHOR, FILE_OPTION, AUTO = 1, 2, 3  # claim levels, strongest first
VIA = {ANCHOR: "anchor", FILE_OPTION: "file option", AUTO: "automatic"}
SETTINGS = ("mode", "paranoia", "inbound_threshold", "body_bytes", "args")
MODE_RANK = {"off": 0, "monitor": 1, "block": 2}
NOT_ENFORCED_NOTE = (
    "Apps only group routes until app settings are enforced: the engine still applies the per-host settings of "
    "sites: (and the global settings). App settings are refused until then."
)


class Claim(TypedDict):
    app: str
    level: int
    why: str


class RouteInfo(TypedDict, total=False):
    route: str  # host or host/path
    host: str
    path: str
    status: str  # member | conflict | none
    app: str  # member only
    via: str  # anchor | file option | automatic
    why: list[str]  # why it is a member (or the claims of a conflict)
    claimants: list[str]  # conflict: the apps claiming it
    routers: list[str]
    stale: bool  # kept from the last-known membership (grace period)
    since: float  # member since
    last_seen: float
    own: dict[str, Any]  # its own settings (sites: / global) - what the engine applies today
    settings: dict[str, Any]  # the settings it gets as an app member (planned; not enforced yet)
    pending: list[str]  # settings the app would loosen - confirm by adding the route as an anchor


class AppInfo(TypedDict):
    name: str
    auto_join: bool
    anchors: list[str]
    routes: list[str]  # current members (anchors included)
    settings: dict[str, Any]  # the app's settings (inherited values resolved)
    possible_members: list[dict[str, Any]]  # same backend IP right now: never automatic, a suggestion only


class Suggestion(TypedDict):
    id: str
    name: str
    routes: list[str]
    why: list[str]
    command: str


class Membership(TypedDict):
    enforced: bool
    note: str
    discovery: str  # ok | off | error: ... | unverified (Traefik not readable: last-known membership)
    dokploy: bool
    grace_seconds: float
    apps: list[AppInfo]
    routes: list[RouteInfo]
    conflicts: list[RouteInfo]
    suggestions: list[Suggestion]
    unsupported: list[dict[str, str]]  # routers with a host whose rule gives no route (regex, Path, headers, ...)
    events: list[dict[str, str]]  # joins / leaves recorded by this computation


# ------------------------------------------------------------------ rules -> routes
def _split_and(text: str) -> list[str] | None:
    """Top-level `&&` parts of a rule (None: cannot be read)."""
    out, depth, start, quote = [], 0, 0, ""
    for i, char in enumerate(text):
        if quote:
            quote = "" if char == quote else quote
        elif char in '`"':
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return None
        elif char == "&" and depth == 0 and text[i : i + 2] == "&&":
            out.append(text[start:i])
            start = i + 2
    if depth or quote:
        return None
    out.append(text[start:])
    parts = []
    for part in out:
        part = part.strip().lstrip("&").strip()
        while part.startswith("(") and part.endswith(")") and _balanced(part[1:-1]):
            part = part[1:-1].strip()
        parts.append(part)
    return parts


CALL_RE = re.compile(r"\A(Host|PathPrefix)\(\s*((?:`[^`]*`|\"[^\"]*\")(?:\s*,\s*(?:`[^`]*`|\"[^\"]*\"))*)\s*\)\Z")


def _call(text: str, name: str) -> list[str] | None:
    found = CALL_RE.match(text.strip())
    if not found or found.group(1) != name:
        return None
    return [backtick or quoted for backtick, quoted in ARG_RE.findall(found.group(2))]


def _hosts(text: str) -> list[str] | None:
    """`Host(a)`, `Host(a) || Host(b)`, `Host(a, b)` -> [a, b]; anything else None."""
    parts = branches(text)
    if not parts:
        return None
    out: list[str] = []
    for part in parts:
        args = _call(part, "Host")
        if not args:
            return None
        for arg in args:
            host = norm_host(arg)
            if not HOST_RE.match(host) or host.startswith("*."):
                return None
            if host not in out:
                out.append(host)
    return out


def expand_rule(rule: str) -> list[tuple[str, str]] | None:
    """The routes (host, path) of a rule that is a pure OR of hosts, optionally AND one PathPrefix; None for any other
    rule. PathPrefix(`/`) is the whole host (path "")."""
    parts = _split_and((rule or "").strip())
    if not parts or len(parts) > 2:
        return None
    path = ""
    host_part = parts[0]
    if len(parts) == 2:
        prefixes = [p for p in parts if _call(p, "PathPrefix") is not None]
        if len(prefixes) != 1:
            return None
        args = _call(prefixes[0], "PathPrefix") or []
        if len(args) != 1:
            return None
        path = args[0]
        if path == "/":
            path = ""
        elif not PATH_SAFE_RE.match(path):
            return None
        host_part = parts[1] if prefixes[0] is parts[0] else parts[0]
    hosts = _hosts(host_part)
    if not hosts:
        return None
    return [(host, path) for host in hosts]


# ------------------------------------------------------------------ Traefik facts
def _qualified(service: str, provider: str) -> str:
    """A router's service as services[].name has it: `x` from provider p -> `x@p`."""
    if not service or "@" in service:
        return service
    return f"{service}@{provider}" if provider else service


def server_urls(service: dict[str, Any]) -> list[str]:
    """The server URLs of a load-balancer service ([] for weighted / mirroring / failover services)."""
    balancer = service.get("loadBalancer")
    if not isinstance(balancer, dict):
        return []
    return [str(s.get("url", "")) for s in balancer.get("servers") or [] if isinstance(s, dict) and s.get("url")]


IP_LIKE_RE = re.compile(r"\A(?:[0-9.]+|0x[0-9a-f.x]+|\[.*\])\Z", re.I)


def url_host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip_host(host: str) -> bool:
    """An IP literal (or anything that a resolver would read as one: 10.1, 0x0a000001, [::1])."""
    if not host:
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(IP_LIKE_RE.match(host))


def name_urls(urls: list[str]) -> frozenset[str] | None:
    """The URL set of a service for rule a: only when every server URL has a host name (never an IP)."""
    if not urls or any(is_ip_host(url_host(url)) for url in urls):
        return None
    return frozenset(urls)


def ip_urls(urls: list[str]) -> set[str]:
    """The `ip:port` backends of a service (possible members: shown, never automatic)."""
    out = set()
    for url in urls:
        host = url_host(url)
        if host and is_ip_host(host):
            try:
                port = urllib.parse.urlsplit(url).port
            except ValueError:
                port = None
            out.add(f"{host}:{port or ''}")
    return out


def dokploy_app(router: dict[str, Any]) -> str:
    """The Dokploy appName in a router name ("" when it is not one of Dokploy's)."""
    name = str(router.get("name", ""))
    base, _, provider = name.rpartition("@")
    if provider == "file":
        found = re.fullmatch(r"(.+)-router-(?:websecure-)?\d+", base)
        return found.group(1) if found else ""
    if provider in ("docker", "swarm"):
        for entrypoint in router.get("entryPoints") or []:
            suffix = f"-{entrypoint}"
            if base.endswith(suffix):
                found = re.fullmatch(r"(.+)-\d+", base[: -len(suffix)])
                if found:
                    return found.group(1)
    return ""


def dokploy_detected(services: list[dict[str, Any]]) -> bool:
    """Dokploy writes its own panel service into the file provider (dynamic/dokploy.yml) - the file provider is the
    admin's (Docker labels can only make `...@docker` names)."""
    return any(s.get("name") == DOKPLOY_MARKER and s.get("provider", "file") == "file" for s in services)


class _Router(TypedDict):
    name: str
    routes: list[tuple[str, str]]
    service: str
    name_urls: frozenset[str] | None
    ip_urls: set[str]
    dokploy: str
    options: list[tuple[str, bool]]  # (app named by an OpenWAF middleware option, from the file provider)


def _option_apps(router: dict[str, Any], middlewares: dict[str, dict[str, Any]]) -> list[tuple[str, bool]]:
    out = []
    for name in router.get("middlewares") or []:
        options = middlewares.get(str(name))
        if not options:
            continue
        value = next((v for k, v in options.items() if str(k).lower() == APP_OPTION), None)
        if value is None or not str(value).strip():
            continue
        out.append((str(value).strip(), str(name).endswith("@file")))
    return out


def _routers(
    routers: list[dict[str, Any]],
    services: list[dict[str, Any]],
    middlewares: dict[str, dict[str, Any]],
    dokploy: bool,
) -> tuple[list[_Router], list[dict[str, str]]]:
    by_service = {str(s.get("name", "")): server_urls(s) for s in services}
    out: list[_Router] = []
    unsupported = []
    for item in routers:
        if item.get("status") == "disabled" or item.get("provider") == "internal":
            continue
        rule = str(item.get("rule", ""))
        routes = expand_rule(rule)
        if routes is None:
            if "Host(" in rule:
                unsupported.append({"router": str(item.get("name", "")), "rule": rule})
            continue
        service = _qualified(str(item.get("service", "")), str(item.get("provider", "")))
        urls = by_service.get(service, [])
        out.append(
            {
                "name": str(item.get("name", "")),
                "routes": routes,
                "service": service,
                "name_urls": name_urls(urls),
                "ip_urls": ip_urls(urls),
                "dokploy": dokploy_app(item) if dokploy else "",
                "options": _option_apps(item, middlewares),
            }
        )
    return out, unsupported


# ------------------------------------------------------------------ settings
def strictest(name: str, values: list[Any]) -> Any:
    if name == "mode":
        return max(values, key=lambda v: MODE_RANK.get(v, 0))
    if name == "paranoia":
        return max(values)
    return min(values)  # inbound_threshold, body_bytes, args: lower is stricter


def stricter(name: str, a: Any, b: Any) -> bool:
    """Is a stricter than b?"""
    return a != b and strictest(name, [a, b]) == a


def host_settings(cfg: Config, host: str) -> dict[str, Any]:
    """What the engine applies to a host today: its `sites:` entry (exact host or alias first, then a wildcard),
    else the global settings."""
    site = None
    for name, entry in cfg.sites.items():
        if host in (name, *entry.aliases):
            site = entry
            break
    if site is None:
        for name, entry in cfg.sites.items():
            if any(p.startswith("*.") and matches(p, host) for p in (name, *entry.aliases)):
                site = entry
                break
    out = global_settings(cfg)
    if site is not None:
        if site.mode != "inherit":
            out["mode"] = site.mode
        out["paranoia"] = site.paranoia or out["paranoia"]
        out["inbound_threshold"] = site.inbound_threshold or out["inbound_threshold"]
        out["body_bytes"] = site.limits.body_bytes or out["body_bytes"]
        out["args"] = site.limits.args or out["args"]
    return out


def global_settings(cfg: Config) -> dict[str, Any]:
    return {
        "mode": cfg.mode,
        "paranoia": cfg.paranoia,
        "inbound_threshold": cfg.inbound_threshold,
        "body_bytes": cfg.limits.body_bytes,
        "args": cfg.limits.args,
    }


def app_settings(cfg: Config, name: str) -> dict[str, Any]:
    """An app's settings, inherited values resolved from the global settings."""
    app = cfg.apps[name]
    out = global_settings(cfg)
    if app.mode != "inherit":
        out["mode"] = app.mode
    out["paranoia"] = app.paranoia or out["paranoia"]
    out["inbound_threshold"] = app.inbound_threshold or out["inbound_threshold"]
    out["body_bytes"] = app.limits.body_bytes or out["body_bytes"]
    out["args"] = app.limits.args or out["args"]
    return out


def resolve_settings(
    own: dict[str, Any], status: str, via: str, apps: list[dict[str, Any]]
) -> tuple[dict[str, Any], list[str]]:
    """(settings, pending) of a route: see the module docstring. `apps` = the settings of its app (member) or of the
    claimants (conflict)."""
    if status == "member" and via in (VIA[ANCHOR], VIA[FILE_OPTION]):
        return dict(apps[0]), []
    if status == "member":
        settings, pending = {}, []
        for name in SETTINGS:
            settings[name] = strictest(name, [apps[0][name], own[name]])
            if stricter(name, own[name], apps[0][name]):
                pending.append(name)
        return settings, pending
    if status == "conflict":
        return {name: strictest(name, [own[name], *(a[name] for a in apps)]) for name in SETTINGS}, []
    return dict(own), []


# ------------------------------------------------------------------ membership
def _claims(cfg: Config, routers: list[_Router], dokploy: bool) -> dict[str, list[Claim]]:
    """Claims per router name (anchors are handled per route)."""
    anchors = {name: {r.key for r in app.routes} for name, app in cfg.apps.items()}
    facts: dict[str, dict[str, set[Any]]] = {}
    for name in cfg.apps:
        mine = [r for r in routers if any(route_key(*route) in anchors[name] for route in r["routes"])]
        facts[name] = {
            "services": {r["service"] for r in mine if r["service"]},
            "urls": {r["name_urls"] for r in mine if r["name_urls"]},
            "dokploy": {r["dokploy"] for r in mine if r["dokploy"]},
        }
    out: dict[str, list[Claim]] = {}
    for router in routers:
        claims: list[Claim] = []
        for option, from_file in router["options"]:
            if option not in cfg.apps:
                continue
            if from_file:
                claims.append(
                    {"app": option, "level": FILE_OPTION, "why": f"app option on a file middleware ({option})"}
                )
            elif cfg.labels.allowed:
                claims.append({"app": option, "level": AUTO, "why": f"app option from labels ({option})"})
        for name, app in cfg.apps.items():
            if not app.auto_join:
                continue
            known = facts[name]
            if router["service"] and router["service"] in known["services"]:
                claims.append({"app": name, "level": AUTO, "why": f"same Traefik service {router['service']}"})
            if router["name_urls"] and router["name_urls"] in known["urls"]:
                urls = ", ".join(sorted(router["name_urls"]))
                claims.append({"app": name, "level": AUTO, "why": f"same backend URL {urls}"})
            if dokploy and router["dokploy"] and router["dokploy"] in known["dokploy"]:
                claims.append({"app": name, "level": AUTO, "why": f"same Dokploy app {router['dokploy']}"})
        out[router["name"]] = claims
    return out


def _resolve_router(claims: list[Claim]) -> tuple[set[str], int]:
    """The apps of a router's strongest claims and their level (empty set: no claim)."""
    if not claims:
        return set(), 0
    level = min(c["level"] for c in claims)
    return {c["app"] for c in claims if c["level"] == level}, level


def _live(cfg: Config, routers: list[_Router], dokploy: bool) -> dict[str, RouteInfo]:
    """Membership from what Traefik reports now (before the grace period is applied)."""
    claims = _claims(cfg, routers, dokploy)
    anchor_of = {r.key: name for name, app in cfg.apps.items() for r in app.routes}
    by_route: dict[str, list[_Router]] = {}
    places: dict[str, tuple[str, str]] = {}
    for router in routers:
        for host, path in router["routes"]:
            key = route_key(host, path)
            by_route.setdefault(key, []).append(router)
            places[key] = (host, path)
    for app in cfg.apps.values():  # anchors without a router are listed too
        for route in app.routes:
            places.setdefault(route.key, (route.host, route.path))
            by_route.setdefault(route.key, [])
    out: dict[str, RouteInfo] = {}
    for key in sorted(places):
        host, path = places[key]
        mine = by_route[key]
        info: RouteInfo = {"route": key, "host": host, "path": path, "routers": sorted({r["name"] for r in mine})}
        if key in anchor_of:
            info.update(
                {"status": "member", "app": anchor_of[key], "via": VIA[ANCHOR], "why": ["anchor (openwaf.yml)"]}
            )
            others = sorted({c["app"] for r in mine for c in claims[r["name"]] if c["app"] != anchor_of[key]})
            if others:
                info["why"].append(f"also claimed by {', '.join(others)} (ignored: an anchor wins)")
            if not mine:
                info["why"].append("no Traefik router has this rule right now")
            out[key] = info
            continue
        resolved: list[tuple[set[str], int]] = [_resolve_router(claims[r["name"]]) for r in mine]
        winners = [apps_ for apps_, _ in resolved if apps_]
        every = set().union(*winners) if winners else set()
        whys = sorted({c["why"] for r in mine for c in claims[r["name"]] if c["app"] in every})
        if not every:
            info.update({"status": "none", "why": []})
        elif len(every) == 1:
            level = min(level for apps_, level in resolved if apps_)
            info.update({"status": "member", "app": next(iter(every)), "via": VIA[level], "why": whys})
        else:
            info.update({"status": "conflict", "claimants": sorted(every), "why": whys})
        out[key] = info
    return out


# ------------------------------------------------------------------ state (last-known membership)
def state_path(state_dir: str) -> str:
    return os.path.join(state_dir, STATE_FILE)


def load_state(state_dir: str) -> dict[str, dict[str, Any]]:
    """{route: {app, via, since, last_seen}}; anything unreadable or malformed = empty (membership is recomputed
    from Traefik; anchors are in openwaf.yml)."""
    try:
        with open(state_path(state_dir), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    routes = data.get("routes") if isinstance(data, dict) else None
    if not isinstance(routes, dict):
        return {}
    out = {}
    for key, entry in list(routes.items())[:MAX_STATE_ROUTES]:
        if (
            isinstance(key, str)
            and isinstance(entry, dict)
            and isinstance(entry.get("app"), str)
            and isinstance(entry.get("last_seen"), (int, float))
        ):
            out[key] = {
                "app": entry["app"],
                "via": str(entry.get("via", "")),
                "since": float(entry.get("since") or entry["last_seen"]),
                "last_seen": float(entry["last_seen"]),
            }
            if isinstance(entry.get("missing_since"), (int, float)):
                out[key]["missing_since"] = float(entry["missing_since"])
    return out


def save_state(state_dir: str, routes: dict[str, dict[str, Any]]) -> None:
    os.makedirs(state_dir, exist_ok=True)
    path = state_path(state_dir)
    tmp = path + ".tmp"
    items = dict(sorted(routes.items(), key=lambda kv: -kv[1]["last_seen"])[:MAX_STATE_ROUTES])
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": STATE_VERSION, "routes": items}, f, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


@contextlib.contextmanager
def state_lock(state_dir: str) -> Iterator[None]:
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, STATE_FILE + ".lock"), "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def apply_grace(
    cfg: Config,
    live: dict[str, RouteInfo],
    previous: dict[str, dict[str, Any]],
    now: float,
    grace: float = GRACE_SECONDS,
) -> tuple[dict[str, RouteInfo], dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Combine the live membership with the last-known one: (routes, new state, events). A route that was a member
    of an app (that still exists) and is not one now - its routers are gone, or it is no longer claimed - stays a
    member (`stale`) until `grace` seconds after it was first SEEN missing (`missing_since`, a successful read of
    Traefik): a Traefik outage or a long gap between reads never shortens the grace period. Moving to another app or
    into a conflict is immediate (a conflict gets the strictest settings)."""
    routes = dict(live)
    state: dict[str, dict[str, Any]] = {}
    events: list[dict[str, str]] = []
    for key, info in live.items():
        if info["status"] != "member" or info["via"] == VIA[ANCHOR]:
            continue  # anchors are in openwaf.yml (their changes are audited as config changes)
        before = previous.get(key)
        since = before["since"] if before and before["app"] == info["app"] else now
        state[key] = {"app": info["app"], "via": info["via"], "since": since, "last_seen": now}
        info["since"], info["last_seen"] = since, now
        if not before or before["app"] != info["app"]:
            events.append({"route": key, "app": info["app"], "change": "joined", "why": "; ".join(info["why"])})
            if before:
                events.append({"route": key, "app": before["app"], "change": "left", "why": f"now in {info['app']}"})
    for key, before in previous.items():
        if key in state:
            continue
        current = live.get(key)
        if current and current["status"] == "member":
            continue  # now an anchor (e.g. confirmed): no longer tracked here
        if current and current["status"] == "conflict":
            events.append(
                {
                    "route": key,
                    "app": before["app"],
                    "change": "left",
                    "why": "conflict: " + ", ".join(current.get("claimants", [])),
                }
            )
            continue
        if before["app"] not in cfg.apps:
            events.append({"route": key, "app": before["app"], "change": "left", "why": "the app was removed"})
            continue
        missing = before.get("missing_since") or now
        if now - missing < grace:
            state[key] = {**before, "missing_since": missing}
            host, _, rest = key.partition("/")
            kept: RouteInfo = {
                "route": key,
                "host": host,
                "path": "/" + rest if rest else "",
                "status": "member",
                "app": before["app"],
                "via": before["via"],
                "why": [
                    f"missing for {int(now - missing)} s, last seen as a member {int(now - before['last_seen'])} s "
                    f"ago (kept for {int(grace)} s: a redeploy, or Traefik's service briefly missing)"
                ],
                "routers": current["routers"] if current else [],
                "stale": True,
                "since": before["since"],
                "last_seen": before["last_seen"],
            }
            routes[key] = kept
        else:
            why = "missing for longer than the grace period"
            events.append({"route": key, "app": before["app"], "change": "left", "why": why})
    return routes, state, events


# ------------------------------------------------------------------ suggestions / possible members
def _suggestion_name(cfg: Config, group: list[_Router], routes: list[str], taken: set[str]) -> str:
    names = {r["dokploy"] for r in group if r["dokploy"]}
    if len(names) == 1:
        base = next(iter(names))
    else:
        base = routes[0].split("/")[0].split(".")[0]
    base = re.sub(r"[^a-z0-9_-]+", "-", base.lower()).strip("-_")[:63].strip("-_") or "app"
    name, n = base, 2
    while name in cfg.apps or name in taken:
        name = f"{base[:58]}-{n}"
        n += 1
    try:
        return check_app_name(name)
    except ValueError:
        return f"app-{n}"


def suggestions(cfg: Config, routers: list[_Router], routes: dict[str, RouteInfo], dokploy: bool) -> list[Suggestion]:
    """Groups of unclaimed routes that rules a/b/c would put together (shown as suggested apps; `openwaf app
    configure <id>` creates the app with all of them as anchors - never automatic)."""
    free = {key for key, info in routes.items() if info["status"] == "none"}
    candidates = [r for r in routers if any(route_key(*route) in free for route in r["routes"])]
    parent = list(range(len(candidates)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    whys: dict[int, set[str]] = {}
    for i, a in enumerate(candidates):
        for j in range(i + 1, len(candidates)):
            b = candidates[j]
            why = ""
            if a["service"] and a["service"] == b["service"]:
                why = f"same Traefik service {a['service']}"
            elif a["name_urls"] and a["name_urls"] == b["name_urls"]:
                why = "same backend URL " + ", ".join(sorted(a["name_urls"]))
            elif dokploy and a["dokploy"] and a["dokploy"] == b["dokploy"]:
                why = f"same Dokploy app {a['dokploy']}"
            if why:
                parent[find(i)] = find(j)
                whys.setdefault(j, set()).add(why)
    groups: dict[int, list[int]] = {}
    for i in range(len(candidates)):
        groups.setdefault(find(i), []).append(i)
    out: list[Suggestion] = []
    taken: set[str] = set()
    for members in groups.values():
        group = [candidates[i] for i in members]
        keys = sorted({route_key(*route) for r in group for route in r["routes"] if route_key(*route) in free})
        if len(keys) < 2:
            continue
        reasons = sorted({w for i in members for w in whys.get(i, set())})
        name = _suggestion_name(cfg, group, keys, taken)
        taken.add(name)
        digest = hashlib.sha256("\n".join(keys).encode()).hexdigest()[:12]
        out.append(
            {
                "id": digest,
                "name": name,
                "routes": keys,
                "why": reasons,
                "command": f"openwaf app configure {digest} --name {name}",
            }
        )
    return sorted(out, key=lambda s: s["routes"][0])


def possible_members(routers: list[_Router], routes: dict[str, RouteInfo], app: str) -> list[dict[str, Any]]:
    """Unclaimed routes whose backend has the same IP:port as one of the app's members right now. IPs are reused
    and swapped between containers, so this is only shown - adding it is the admin's choice."""
    mine = {key for key, info in routes.items() if info.get("app") == app and info["status"] == "member"}
    backends: set[str] = set()
    for router in routers:
        if any(route_key(*route) in mine for route in router["routes"]):
            backends |= router["ip_urls"]
    out: list[dict[str, Any]] = []
    for router in routers:
        shared = sorted(router["ip_urls"] & backends)
        if not shared:
            continue
        for route in router["routes"]:
            key = route_key(*route)
            if routes.get(key, {}).get("status") == "none" and all(o["route"] != key for o in out):
                out.append({"route": key, "backend": ", ".join(shared), "router": router["name"]})
    return sorted(out, key=lambda o: str(o["route"]))


# ------------------------------------------------------------------ everything
def compute(
    cfg: Config,
    routers: list[dict[str, Any]],
    services: list[dict[str, Any]],
    middlewares: dict[str, dict[str, Any]],
    previous: dict[str, dict[str, Any]],
    now: float | None = None,
    grace: float = GRACE_SECONDS,
) -> tuple[Membership, dict[str, dict[str, Any]]]:
    """Membership from Traefik's routers / services / OpenWAF middlewares and the last-known state. Pure: returns
    the result and the new state (the caller saves it and records the events)."""
    now = time.time() if now is None else now
    dokploy = dokploy_detected(services)
    parsed, unsupported = _routers(routers, services, middlewares, dokploy)
    live = _live(cfg, parsed, dokploy)
    routes, state, events = apply_grace(cfg, live, previous, now, grace)
    result = _result(cfg, routes, parsed, dokploy)
    result["unsupported"] = unsupported
    result["events"] = events
    return result, state


def last_known(cfg: Config, previous: dict[str, dict[str, Any]], discovery: str) -> Membership:
    """Traefik could not be read: the anchors and the last-known members, unchanged (nothing is saved)."""
    routes: dict[str, RouteInfo] = {}
    for name, app in cfg.apps.items():
        for route in app.routes:
            routes[route.key] = {
                "route": route.key,
                "host": route.host,
                "path": route.path,
                "status": "member",
                "app": name,
                "via": VIA[ANCHOR],
                "why": ["anchor (openwaf.yml)"],
                "routers": [],
            }
    for key, before in previous.items():
        if key in routes or before["app"] not in cfg.apps:
            continue
        host, _, rest = key.partition("/")
        routes[key] = {
            "route": key,
            "host": host,
            "path": "/" + rest if rest else "",
            "status": "member",
            "app": before["app"],
            "via": before["via"],
            "routers": [],
            "stale": True,
            "since": before["since"],
            "last_seen": before["last_seen"],
            "why": ["last-known membership (Traefik's API could not be read)"],
        }
    result = _result(cfg, routes, [], False)
    result["discovery"] = discovery
    return result


def _result(cfg: Config, routes: dict[str, RouteInfo], parsed: list[_Router], dokploy: bool) -> Membership:
    settings_of = {name: app_settings(cfg, name) for name in cfg.apps}
    for info in routes.values():
        own = host_settings(cfg, info["host"])
        info["own"] = own
        claim_apps = (
            [settings_of[info["app"]]]
            if info["status"] == "member"
            else [settings_of[a] for a in info.get("claimants", []) if a in settings_of]
        )
        info["settings"], info["pending"] = resolve_settings(own, info["status"], info.get("via", ""), claim_apps)
    apps: list[AppInfo] = []
    for name, app in cfg.apps.items():
        apps.append(
            {
                "name": name,
                "auto_join": app.auto_join,
                "anchors": [r.key for r in app.routes],
                "routes": sorted(k for k, i in routes.items() if i["status"] == "member" and i.get("app") == name),
                "settings": settings_of[name],
                "possible_members": possible_members(parsed, routes, name),
            }
        )
    ordered = [routes[k] for k in sorted(routes)]
    return {
        "enforced": configmod.APP_SETTINGS_ENFORCED,
        "note": "" if configmod.APP_SETTINGS_ENFORCED else NOT_ENFORCED_NOTE,
        "discovery": "ok",
        "dokploy": dokploy,
        "grace_seconds": GRACE_SECONDS,
        "apps": apps,
        "routes": ordered,
        "conflicts": [r for r in ordered if r["status"] == "conflict"],
        "suggestions": suggestions(cfg, parsed, routes, dokploy) if parsed else [],
        "unsupported": [],
        "events": [],
    }
