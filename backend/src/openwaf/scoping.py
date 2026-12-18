# SPDX-License-Identifier: Apache-2.0
"""Where app settings apply: the scoping plan the generator turns into engine rules (0.1.4 A2).

The plan says, per host that has an app route, which settings a request gets - in a way that is never looser than
the settings of the route Traefik actually routes the request to. One rule for every decision: a match that LOOSENS
must be a subset of Traefik's match, a match that TIGHTENS a superset; anything uncertain gets the host's strictest.

Per host H (a host with at least one route that is an app member or in a conflict):
- base: H's own settings (`sites:` / global) for every request to H (the normalised host, like the site rules).
- prefixes, in ascending length (the engine runs them in order: the longest matching prefix is applied last): for
  every route prefix P of H, the strictest - per setting - of the routes Traefik picks for a path whose longest route
  prefix is P, on each entrypoint where H has routers (the engine cannot see the entrypoint). Traefik picks by router
  priority; the candidates on an entrypoint are H's routes whose prefix is a prefix of P. A prefix rule matches only
  when the raw Host header is H (any case, an optional port, at most one trailing dot - exactly the requests Traefik
  routes to H's routers: checked live) and the raw path begins with P (case-sensitive, as Traefik's PathPrefix).
- unclean: a raw path a decoder or path normaliser could read as another path (generator.PATH_CONFUSION_RX, or the
  gate's X-OpenWAF-Raw-Path is not `clean`) gets the strictest of all H's prefixes and its own settings.
- ambiguous host: Traefik's choice cannot be predicted with certainty - an explicit router priority, two overlapping
  routes of H with the same priority on one entrypoint, a router naming H whose rule is not Host() [&& PathPrefix()]
  (apps.expand_rule), or a router without a fixed host (catch-all, PathPrefix-only, HostRegexp matching H) that can
  win on an entrypoint of H. Every request to H gets the strictest of H's routes, its own and the global settings.

Stale members (grace period) and conflicts only tighten. Without a fresh Traefik snapshot (never read, or older
than the grace period) every host with an anchor is ambiguous (strictest of its apps, own and global settings).
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from typing import Any, TypedDict

from . import apps
from .config import Config, route_key
from .discovery import hosts_from_rule
from .hostgroups import _regex_matches, host_free_branches
from .util import norm_host

SETTINGS = apps.SETTINGS
PLAN_VERSION = 1
# a request target a decoder or path normaliser could read as another path (the same as generator.PATH_CONFUSION_RX)
PATH_CONFUSION_RX = r"^[^?]*(?:%|\\|;|//|/\.\.?(?:[/?]|$))"
PATH_CONFUSION_RE = re.compile(PATH_CONFUSION_RX)


class Prefix(TypedDict):
    path: str
    settings: dict[str, Any]


class HostPlan(TypedDict):
    host: str
    ambiguous: str  # "" or why
    base: dict[str, Any]  # every request to the host (ambiguous: the strictest)
    prefixes: list[Prefix]  # ascending length (not ambiguous)
    unclean: dict[str, Any]  # an unclean raw path (not ambiguous)


class Plan(TypedDict):
    version: int
    source: str  # traefik | anchors (no fresh Traefik snapshot) | none (no apps)
    hosts: list[HostPlan]


def empty() -> Plan:
    return {"version": PLAN_VERSION, "source": "none", "hosts": []}


def strictest(settings: list[dict[str, Any]]) -> dict[str, Any]:
    return {name: apps.strictest(name, [s[name] for s in settings]) for name in SETTINGS}


def _route_settings(info: apps.RouteInfo) -> dict[str, Any]:
    """The settings a route gets. A stale member (grace period) only tightens: strictest of the app's and its own."""
    settings = dict(info["settings"])
    if info.get("stale"):
        settings = strictest([settings, info["own"]])
    return settings


def _anchors_plan(cfg: Config) -> Plan:
    """No (fresh) Traefik snapshot: every anchored host is ambiguous."""
    by_host: dict[str, list[dict[str, Any]]] = {}
    for name, app in cfg.apps.items():
        for route in app.routes:
            by_host.setdefault(route.host, []).append(apps.app_settings(cfg, name))
    hosts: list[HostPlan] = []
    for host in sorted(by_host):
        settings = strictest([*by_host[host], apps.host_settings(cfg, host), apps.global_settings(cfg)])
        hosts.append({"host": host, "ambiguous": "no fresh routing information from Traefik", "base": settings,
                      "prefixes": [], "unclean": settings})  # fmt: skip
    return {"version": PLAN_VERSION, "source": "anchors", "hosts": hosts}


def _unhosted(routers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Active, non-internal routers that can take requests for any host (or a HostRegexp's hosts)."""
    out = []
    for item in routers:
        if item.get("status") == "disabled" or item.get("provider") == "internal":
            continue
        rule = str(item.get("rule", ""))
        if apps.expand_rule(rule) is not None:
            continue
        free = host_free_branches(rule)
        if free is None or free or not hosts_from_rule(rule) or "hostregexp(" in rule.lower():
            out.append(item)
    return out


def _ambiguity(host: str, mine: list[tuple[str, apps._Router]], routers: list[dict[str, Any]]) -> str:
    for _path, router in mine:
        if router["explicit"]:
            return f"router {router['name']} has an explicit priority"
    for item in routers:  # a rule naming the host that gives no route
        if item.get("status") == "disabled" or item.get("provider") == "internal":
            continue
        rule = str(item.get("rule", ""))
        if apps.expand_rule(rule) is None and host in [norm_host(h) for h in hosts_from_rule(rule)]:
            return f"router {item.get('name', '')} names the host with a rule that is not Host() [&& PathPrefix()]"
    for i, (path_a, a) in enumerate(mine):
        for path_b, b in mine[i + 1 :]:
            overlap = path_a.startswith(path_b) or path_b.startswith(path_a)
            same_route = path_a == path_b
            if overlap and not same_route and a["priority"] == b["priority"]:
                if set(a["entrypoints"]) & set(b["entrypoints"]):
                    return f"routers {a['name']} and {b['name']} have the same priority"
    for item in _unhosted(routers):
        rule = str(item.get("rule", ""))
        free = host_free_branches(rule)
        only_regexp = "hostregexp(" in rule.lower() and free == [] and not hosts_from_rule(rule)
        if only_regexp and not _regex_matches(rule, host):  # unreadable regexes match (conservative)
            continue
        priority = apps.router_priority(item)
        for entrypoint in item.get("entryPoints") or item.get("entrypoints") or []:
            on = [r for _p, r in mine if entrypoint in r["entrypoints"]]
            if not on or any(r["priority"] <= priority for r in on):
                return f"router {item.get('name', '')} (no fixed host) can take requests for the host on {entrypoint}"
    return ""


def build_plan(
    cfg: Config,
    snapshot: dict[str, Any] | None,
    previous: dict[str, dict[str, Any]],
    now: float | None = None,
    grace: float = apps.GRACE_SECONDS,
) -> Plan:
    """The plan from openwaf.yml, the last Traefik snapshot ({time, routers, services, middlewares}) and the
    last-known membership. Pure: reads nothing, saves nothing."""
    now = time.time() if now is None else now
    if not cfg.apps:
        return empty()
    if not snapshot or now - float(snapshot.get("time") or 0) > grace:
        return _anchors_plan(cfg)
    routers = [r for r in snapshot.get("routers") or [] if isinstance(r, dict)]
    result, _state, parsed = apps.compute_details(
        cfg, routers, list(snapshot.get("services") or []), dict(snapshot.get("middlewares") or {}), previous, now
    )
    infos = {r["route"]: r for r in result["routes"]}
    plan_hosts = sorted({r["host"] for r in result["routes"] if r["status"] in ("member", "conflict")})
    glob = apps.global_settings(cfg)
    hosts: list[HostPlan] = []
    for host in plan_hosts:
        own = apps.host_settings(cfg, host)
        mine = [(path, r) for r in parsed for h, path in r["routes"] if h == host]
        settings_of = {path: _route_settings(infos[route_key(host, path)]) for path, _r in mine}
        everything = strictest([*settings_of.values(), own, glob])
        why = _ambiguity(host, mine, routers)
        if why:
            hosts.append({"host": host, "ambiguous": why, "base": everything, "prefixes": [], "unclean": everything})
            continue
        entrypoints = sorted({e for _p, r in mine for e in r["entrypoints"]})
        prefixes: list[Prefix] = []
        for prefix in sorted({path for path, _r in mine}, key=lambda p: (len(p), p)):
            winners = []
            for entrypoint in entrypoints:
                candidates = [(r["priority"], path) for path, r in mine
                              if entrypoint in r["entrypoints"] and prefix.startswith(path)]  # fmt: skip
                if candidates:
                    winners.append(settings_of[max(candidates)[1]])
            if winners:
                prefixes.append({"path": prefix, "settings": strictest(winners)})
        unclean = strictest([*(p["settings"] for p in prefixes), own])
        hosts.append({"host": host, "ambiguous": "", "base": own, "prefixes": prefixes, "unclean": unclean})
    return {"version": PLAN_VERSION, "source": "traefik", "hosts": hosts}


# ------------------------------------------------------------------ the model of the generated rules
RAW_HOST_RE = r"(?::[0-9]+)?$"


def raw_host_matches(host: str, raw: str) -> bool:
    """The raw Host header names the host the way Traefik's Host() matches it: any case, an optional port, at most
    one trailing dot."""
    return re.fullmatch(re.escape(host) + r"\.?(?::[0-9]+)?", raw or "", re.I) is not None


def engine_host(raw: str) -> str:
    """The host the engine's site rules use (generator.HOST_NORMALISER): lower-case, no port, no trailing dots."""
    found = re.match(r"^(\[[0-9a-f:.]+\]|[^:]*?)\.*(?::[0-9]+)?$", (raw or "").lower())
    return found.group(1) if found else ""


def effective(plan: Plan, raw_host: str, raw_uri: str, raw_clean: bool = True) -> dict[str, Any] | None:
    """The settings the generated rules give a request (None: the host has no plan - its site / global settings
    apply as before). The same order as the engine: base, prefixes ascending, then unclean."""
    host = engine_host(raw_host)
    hp = next((h for h in plan["hosts"] if h["host"] == host), None)
    if hp is None:
        return None
    settings = hp["base"]
    if hp["ambiguous"]:
        return settings
    if raw_host_matches(hp["host"], raw_host):
        for prefix in hp["prefixes"]:
            if raw_uri.startswith(prefix["path"] or "/"):
                settings = prefix["settings"]
    if not raw_clean or PATH_CONFUSION_RE.search(raw_uri):
        settings = hp["unclean"]
    return settings


def threshold(plan: Plan | None, raw_host: str, raw_uri: str, default: int) -> int:
    """The inbound threshold the engine applied (collector): the plan's, else `default` (site / global)."""
    if not plan:
        return default
    settings = effective(plan, raw_host, raw_uri)
    return int(settings["inbound_threshold"]) if settings else default


# ------------------------------------------------------------------ persisted inputs and outputs
SNAPSHOT_FILE = "traefik-snapshot.json"
APPLIED_FILE = "apps-plan.json"
MAX_SNAPSHOT_ITEMS = 20000


def _write(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _read(path: str) -> Any:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_snapshot(
    state_dir: str,
    routers: list[dict[str, Any]],
    services: list[dict[str, Any]],
    middlewares: dict[str, dict[str, Any]],
    now: float | None = None,
) -> None:
    """The last successful read of Traefik's API (apps.Service.apps): what generate() plans from."""
    keep = ("name", "rule", "service", "provider", "status", "priority", "entryPoints", "middlewares")
    _write(
        os.path.join(state_dir, SNAPSHOT_FILE),
        {
            "time": time.time() if now is None else now,
            "routers": [{k: r[k] for k in keep if k in r} for r in routers[:MAX_SNAPSHOT_ITEMS]],
            "services": [
                {k: s[k] for k in ("name", "provider", "loadBalancer") if k in s} for s in services[:MAX_SNAPSHOT_ITEMS]
            ],
            "middlewares": dict(list(middlewares.items())[:MAX_SNAPSHOT_ITEMS]),
        },
    )


def load_snapshot(state_dir: str) -> dict[str, Any] | None:
    """The snapshot, or None (missing, damaged: every anchored host then gets its strictest)."""
    data = _read(os.path.join(state_dir, SNAPSHOT_FILE))
    if not isinstance(data, dict):
        return None
    when = data.get("time")
    if isinstance(when, bool) or not isinstance(when, (int, float)) or not math.isfinite(when):
        return None
    if not isinstance(data.get("routers"), list) or not isinstance(data.get("services"), list):
        return None
    if not isinstance(data.get("middlewares"), dict):
        return None
    return data


def save_applied(state_dir: str, plan: Plan) -> None:
    _write(os.path.join(state_dir, APPLIED_FILE), plan)


def load_applied(state_dir: str) -> Plan | None:
    """The plan of the rules the engine runs (the collector's thresholds), None if unknown or damaged."""
    data = _read(os.path.join(state_dir, APPLIED_FILE))
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        return None
    try:
        for hp in data["hosts"]:
            for settings in (hp["base"], hp["unclean"], *(p["settings"] for p in hp["prefixes"])):
                int(settings["inbound_threshold"])
            str(hp["host"])
            [str(p["path"]) for p in hp["prefixes"]]
    except (KeyError, TypeError, ValueError):
        return None
    return data  # type: ignore[return-value]
