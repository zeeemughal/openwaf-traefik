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
from collections.abc import Mapping
from typing import Any, TypedDict

from . import apps
from .config import Config, route_key
from .util import norm_host

SETTINGS = apps.SETTINGS
PLAN_VERSION = 1
CLOCK_SKEW = 60.0  # a snapshot dated further in the future than this is not used (a clock step back)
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


def _anchors_plan(
    cfg: Config, previous: dict[str, dict[str, Any]], why: str, conflicts: dict[str, list[str]] | None = None
) -> Plan:
    """No usable Traefik snapshot: every host with an anchor or a last-known member is ambiguous (its strictest:
    its apps', its own and the global settings - tighten only)."""
    by_host: dict[str, list[dict[str, Any]]] = {}
    for name, app in cfg.apps.items():
        for route in app.routes:
            by_host.setdefault(route.host, []).append(apps.app_settings(cfg, name))
    for key, entry in previous.items():
        if entry.get("app") in cfg.apps:
            by_host.setdefault(key.split("/", 1)[0], []).append(apps.app_settings(cfg, entry["app"]))
    for key, claimants in (conflicts or {}).items():  # routes two apps claimed in the last read (R3)
        for name in claimants:
            if name in cfg.apps:
                by_host.setdefault(key.split("/", 1)[0], []).append(apps.app_settings(cfg, name))
    hosts: list[HostPlan] = []
    for host in sorted(by_host):
        settings = strictest([*by_host[host], apps.host_settings(cfg, host), apps.global_settings(cfg)])
        hosts.append({"host": host, "ambiguous": why, "base": settings, "prefixes": [], "unclean": settings})
    return {"version": PLAN_VERSION, "source": "anchors", "hosts": hosts}


# middleware types (Traefik API `type`, lower-case) that never change the path or the Host header of a request
# before it reaches a later OpenWAF middleware; anything else (stripPrefix, replacePath, addPrefix, regex variants,
# chains, unknown plugins, a headers middleware that sets Host) may rewrite it
SAFE_MIDDLEWARE_TYPES = frozenset({
    "buffering", "ipallowlist", "ipwhitelist", "ratelimit", "inflightreq", "basicauth", "digestauth", "forwardauth",
    "compress", "retry", "circuitbreaker", "contenttype", "passtlsclientcert", "redirectscheme", "redirectregex",
    "errors", "grpcweb", "headers",
})  # fmt: skip
# RE2 syntax Python's re reads differently (POSIX classes, \z, \pN, \C, flags other than (?i)): such a HostRegexp
# may match - never evaluated
UNSAFE_REGEXP_RE = re.compile(r"\[:|\\[zpPCQE]|\(\?[^:P]")


# POSIX classes inside a bracket expression that Python can read as plain ranges (RE2 has the same sets; the
# pattern is compiled case-insensitively anyway, so [[:lower:]] matching upper case too only over-matches)
POSIX_CLASSES = {"alpha": "A-Za-z", "digit": "0-9", "alnum": "A-Za-z0-9", "lower": "a-z", "upper": "A-Z",
                 "xdigit": "0-9A-Fa-f"}  # fmt: skip
POSIX_RE = re.compile(r"\[:([a-z]+):\]")


def translate_posix(pattern: str) -> str:
    """[[:alpha:]] -> [A-Za-z] and the other classes of POSIX_CLASSES; unknown classes are left (the pattern then
    stays unsafe: may match)."""
    return POSIX_RE.sub(lambda m: POSIX_CLASSES.get(m.group(1), m.group(0)), pattern)


def regexp_may_match(pattern: str, host: str) -> bool:
    """Can a Traefik HostRegexp match the host? True unless Python reads the pattern exactly like RE2 and it does not
    match the host (any case, with or without one trailing dot). Known POSIX classes are translated first. Fails
    closed."""
    pattern = translate_posix(pattern)
    if UNSAFE_REGEXP_RE.search(pattern):
        return True
    try:
        exact = re.compile(pattern)  # Traefik: case-sensitive, on the lower-cased host
        folded = re.compile(pattern, re.I)  # ... and any case: the union only over-matches ([^A-Z] stays right)
    except re.error:
        return True
    hosts = (host.lower(), host.lower() + ".")
    return any(compiled.search(h) for compiled in (exact, folded) for h in hosts)


class _RuleInfo(TypedDict):
    named: set[str]  # hosts its Host() calls name
    regexps: list[str]  # its HostRegexp patterns
    any_host: bool  # a branch without a host condition, or a rule that cannot be read


def _rule_info(rule: str, cache: dict[str, _RuleInfo]) -> _RuleInfo:
    if rule in cache:
        return cache[rule]
    info: _RuleInfo = {"named": set(), "regexps": [], "any_host": False}
    try:
        conjunctions = apps._dnf(apps.parse_rule(rule))
    except (apps.Ambiguous, RecursionError):
        info["any_host"] = True  # unreadable (also a negation): it may match any host
        conjunctions = []
    for conj in conjunctions:
        names = [c[1].lower() for c in conj]
        if "host" not in names and "hostregexp" not in names:
            info["any_host"] = True
        for call in conj:
            if call[1].lower() == "host":
                info["named"] |= {norm_host(a.split(":")[0]) for a in call[2]}
            elif call[1].lower() == "hostregexp":
                info["regexps"] += list(call[2]) or [".*"]
    cache[rule] = info
    return info


def _channels(router: Mapping[str, Any]) -> set[tuple[str, bool]]:
    """(entrypoint, TLS) pairs a router serves: Traefik keeps TLS and plain routers of an entrypoint apart."""
    entrypoints = router.get("entryPoints") or router.get("entrypoints") or []
    return {(str(e), router.get("tls") not in (None, False)) for e in entrypoints}


# middleware types that never contain an OpenWAF middleware (the plugin's own instances are told apart by their
# options, `openwaf`; a `chain` is resolved; every other type - plugins, unknown - may be one)
NOT_OPENWAF_TYPES = SAFE_MIDDLEWARE_TYPES | frozenset({
    "stripprefix", "stripprefixregex", "replacepath", "replacepathregex", "addprefix",
})  # fmt: skip
MAX_CHAIN_DEPTH = 8
MAX_CHAIN_MEMBERS = 256  # middlewares (chains included) walked for one router when chains are resolved


def expand_chain(chain: list[str], types: dict[str, dict[str, Any]] | None = None) -> tuple[list[str], bool]:
    """The middlewares a router runs, in order, with every `chain` middleware replaced by its members (Traefik runs
    them in its place). Complete False - and the list stops there: a chain whose members are unknown, a cycle, a
    nesting deeper than MAX_CHAIN_DEPTH or more than MAX_CHAIN_MEMBERS middlewares walked (chains included)."""
    out: list[str] = []
    steps = [0]  # every middleware walked, chains included

    def walk(names: list[str], path: tuple[str, ...]) -> bool:
        for name in names:
            steps[0] += 1
            if steps[0] > MAX_CHAIN_MEMBERS:
                return False
            kind = (types or {}).get(name) or {}
            if kind.get("type") != "chain":
                out.append(name)
                continue
            members = kind.get("members")
            if name in path or len(path) >= MAX_CHAIN_DEPTH or not isinstance(members, list):
                out.append(name)
                return False
            if not walk([str(m) for m in members], (*path, name)):
                return False
        return True

    complete = walk(chain, ())
    return out, complete


def _inspects(options: dict[str, Any]) -> bool:
    """An OpenWAF middleware that asks the engine (not a settingsOnly instance)."""
    return str(next((v for k, v in options.items() if str(k).lower() == "settingsonly"), "")).lower() != "true"


def inspected(chain: list[str], openwaf: dict[str, Any], types: dict[str, dict[str, Any]] | None = None) -> bool:
    """Could an inspecting OpenWAF middleware be in the router's chain (entrypoint ones first)? Fails closed: False
    only when every middleware is a known type that is not OpenWAF; `chain` middlewares are resolved (an unknown
    member, a cycle or too deep: inspected)."""
    names, complete = expand_chain(chain, types)
    if not complete:
        return True
    for name in names:
        options = openwaf.get(name)
        if options is not None:
            if _inspects(options):
                return True
            continue
        kind = (types or {}).get(name)
        if not kind or kind.get("type") not in NOT_OPENWAF_TYPES:
            return True  # unknown middleware, a plugin or a type OpenWAF does not know: may be (or contain) one
    return False


def _rewrites_before_waf(chain: list[str], openwaf: dict[str, Any], types: dict[str, dict[str, Any]]) -> bool:
    """Could a middleware before the first inspecting OpenWAF middleware change the path or Host the engine sees?"""
    for name in chain:
        options = openwaf.get(name)
        if options is not None:
            if _inspects(options):
                return False  # the first inspecting OpenWAF middleware: what runs after it does not matter
            continue
        kind = types.get(name)
        if not kind or kind.get("type") not in SAFE_MIDDLEWARE_TYPES or kind.get("sets_host"):
            return True
    return False  # not inspected at all: nothing to scope


def build_plan(
    cfg: Config,
    snapshot: dict[str, Any] | None,
    previous: dict[str, dict[str, Any]],
    now: float | None = None,
    grace: float = apps.GRACE_SECONDS,
    conflicts: dict[str, list[str]] | None = None,
) -> Plan:
    """The plan from openwaf.yml, the last Traefik snapshot ({time, complete, routers, services, middlewares,
    middleware_types}) and the last-known membership. Pure: reads nothing, saves nothing."""
    now = time.time() if now is None else now
    if not cfg.apps:
        return empty()
    when = float(snapshot.get("time") or 0) if snapshot else 0.0
    if not snapshot or now - when > grace or when > now + CLOCK_SKEW:
        return _anchors_plan(cfg, previous, "no fresh routing information from Traefik", conflicts)
    if snapshot.get("complete") is False:
        return _anchors_plan(cfg, previous, "Traefik's routers were not read completely", conflicts)
    routers = [r for r in snapshot.get("routers") or [] if isinstance(r, dict)]
    openwaf = dict(snapshot.get("middlewares") or {})
    types = dict(snapshot.get("middleware_types") or {})
    result, _state, parsed = apps.compute_details(cfg, routers, list(snapshot.get("services") or []), openwaf,
                                                  previous, now)  # fmt: skip
    infos = {r["route"]: r for r in result["routes"]}
    routes_by_host: dict[str, list[apps.RouteInfo]] = {}
    for info in result["routes"]:
        routes_by_host.setdefault(info["host"], []).append(info)
    plan_hosts = sorted({r["host"] for r in result["routes"] if r["status"] in ("member", "conflict")})
    glob = apps.global_settings(cfg)
    # once per build (F6): rule classification, the routers per host, the routers without a fixed host
    cache: dict[str, _RuleInfo] = {}
    by_host: dict[str, list[tuple[str, apps._Router]]] = {}
    for router in parsed:
        for h, path in router["routes"]:
            by_host.setdefault(h, []).append((path, router))
    unsupported: list[tuple[dict[str, Any], _RuleInfo]] = []
    for item in routers:
        if item.get("status") == "disabled" or item.get("provider") == "internal":
            continue
        if apps.expand_rule(str(item.get("rule", ""))) is None:
            unsupported.append((item, _rule_info(str(item.get("rule", "")), cache)))
    hosts: list[HostPlan] = []
    for host in plan_hosts:
        own = apps.host_settings(cfg, host)
        mine = by_host.get(host, [])
        settings_of = {path: _route_settings(infos[route_key(host, path)]) for path, _r in mine}
        ghosts = {
            r["path"]: strictest([_route_settings(r), own])
            for r in routes_by_host.get(host, [])
            if r["status"] in ("member", "conflict") and r["path"] not in settings_of
        }
        everything = strictest([*settings_of.values(), *ghosts.values(), own, glob])
        why, catchers = _ambiguity(host, mine, unsupported, openwaf, types)
        if why:
            hosts.append({"host": host, "ambiguous": why, "base": everything, "prefixes": [], "unclean": everything})
            continue
        channels = {c for _p, r in mine for c in _channels(r)} | {c for item in catchers for c in _channels(item)}
        prefixes: list[Prefix] = []
        for prefix in sorted({*settings_of, *ghosts}, key=lambda p: (len(p), p)):
            contributions = []
            for channel in sorted(channels):
                candidates = [(r["priority"], path) for path, r in mine
                              if channel in _channels(r) and prefix.startswith(path)]  # fmt: skip
                # no route of the host for this path on this channel: a catch-all there (or nothing) serves it
                # with the host's own settings (F2)
                contributions.append(settings_of[max(candidates)[1]] if candidates else own)
            if prefix in ghosts:  # an app route whose router is gone right now: only tightens (F5)
                contributions.append(ghosts[prefix])
            prefixes.append({"path": prefix, "settings": strictest(contributions or [own])})
        unclean = strictest([*(p["settings"] for p in prefixes), own])
        hosts.append({"host": host, "ambiguous": "", "base": own, "prefixes": prefixes, "unclean": unclean})
    return {"version": PLAN_VERSION, "source": "traefik", "hosts": hosts}


def _ambiguity(
    host: str,
    mine: list[tuple[str, apps._Router]],
    unsupported: list[tuple[dict[str, Any], _RuleInfo]],
    openwaf: dict[str, Any],
    types: dict[str, dict[str, Any]],
) -> tuple[str, list[dict[str, Any]]]:
    """(why the host is ambiguous or "", the routers without a fixed host that can take its requests but only lose
    to it - they serve the paths no route of the host has)."""
    for _path, router in mine:
        if router["explicit"]:
            return f"router {router['name']} has an explicit priority", []
        if _rewrites_before_waf(router["middlewares"], openwaf, types):
            return (f"router {router['name']} has a middleware before OpenWAF that may change the path or Host "
                    "(stripPrefix, replacePath, addPrefix, ...)"), []  # fmt: skip
    catchers = []
    for item, info in unsupported:
        if host in info["named"]:
            return f"router {item.get('name', '')} names the host with a rule that is not Host() [&& PathPrefix()]", []
        if not (info["any_host"] or any(regexp_may_match(p, host) for p in info["regexps"])):
            continue
        if not inspected([str(m) for m in item.get("middlewares") or []], openwaf, types):
            continue  # no OpenWAF inspects what it takes: the engine never sees those requests (R1)
        priority = apps.router_priority(item)
        for channel in _channels(item):
            if any(r["priority"] <= priority for _p, r in mine if channel in _channels(r)):
                return (f"router {item.get('name', '')} (no fixed host) can take requests for the host on "
                        f"{channel[0]}{' (TLS)' if channel[1] else ''}"), []  # fmt: skip
        catchers.append(item)
    for i, (path_a, a) in enumerate(mine):
        for path_b, b in mine[i + 1 :]:
            overlap = path_a.startswith(path_b) or path_b.startswith(path_a)
            if overlap and path_a != path_b and a["priority"] == b["priority"] and _channels(a) & _channels(b):
                return f"routers {a['name']} and {b['name']} have the same priority", []
    return "", catchers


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


def threshold(plan: Plan | None, raw_host: str, raw_uri: str, default: int, raw_clean: bool = True) -> int:
    """The inbound threshold the engine applied (collector): the plan's, else `default` (site / global)."""
    if not plan:
        return default
    settings = effective(plan, raw_host, raw_uri, raw_clean)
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


def middleware_types(raw: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """{name: {type, sets_host}} of every HTTP middleware in Traefik's API (scoping: may it rewrite the request
    before OpenWAF sees it?)."""
    out: dict[str, dict[str, Any]] = {}
    for item in raw:
        name = str(item.get("name", ""))
        kind = str(item.get("type", "")).lower()
        headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
        request_headers = headers.get("customRequestHeaders") if isinstance(headers, dict) else None
        sets_host = isinstance(request_headers, dict) and any(str(k).lower() == "host" for k in request_headers)
        out[name] = {"type": kind, "sets_host": sets_host}
        if kind == "chain":  # its members, qualified with the chain's provider (scoping.inspected resolves them)
            chain = item.get("chain") if isinstance(item.get("chain"), dict) else {}
            provider = name.rpartition("@")[2] if "@" in name else ""
            members = chain.get("middlewares") if isinstance(chain, dict) else None
            out[name]["members"] = (
                [str(m) if "@" in str(m) or not provider else f"{m}@{provider}" for m in members]
                if isinstance(members, list)
                else None
            )
    return out


def save_snapshot(
    state_dir: str,
    routers: list[dict[str, Any]],
    services: list[dict[str, Any]],
    middlewares: dict[str, dict[str, Any]],
    now: float | None = None,
    types: dict[str, dict[str, Any]] | None = None,
    complete: bool = True,
) -> None:
    """The last successful read of Traefik's API (apps.Service.apps): what generate() plans from. `complete` False
    (a read that hit a page / size cap): the plan does not trust it (every app host gets its strictest)."""
    keep = ("name", "rule", "service", "provider", "status", "priority", "entryPoints", "middlewares", "tls")
    lists = (routers, services, list(middlewares), list((types or {}).items()))
    complete = complete and all(len(x) <= MAX_SNAPSHOT_ITEMS for x in lists)
    _write(
        os.path.join(state_dir, SNAPSHOT_FILE),
        {
            "time": time.time() if now is None else now,
            "complete": complete,
            "routers": [{k: r[k] for k in keep if k in r} for r in routers[:MAX_SNAPSHOT_ITEMS]],
            "services": [
                {k: s[k] for k in ("name", "provider", "loadBalancer") if k in s} for s in services[:MAX_SNAPSHOT_ITEMS]
            ],
            "middlewares": dict(list(middlewares.items())[:MAX_SNAPSHOT_ITEMS]),
            "middleware_types": dict(list((types or {}).items())[:MAX_SNAPSHOT_ITEMS]),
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
