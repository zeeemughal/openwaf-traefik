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
import logging
import math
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
from .sites import matches

log = logging.getLogger(__name__)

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
    settings: dict[str, Any]  # the settings it gets as an app member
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
    route_reasons: dict[str, list[str]]  # route -> why it is in the group (and through which router)
    label_only: list[str]  # routes whose only evidence is a Docker / Swarm router named like a Dokploy app (labels)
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
# A router rule is parsed like Traefik v3 does (vulcand/predicate on Go's expression parser): `!` binds tightest,
# then `&&`, then `||`; parentheses group. `Host(a) || Host(b) && PathPrefix(/x)` is a (every path) OR b under /x -
# checked against a live Traefik (tests/fixtures/traefik_rule_precedence.json). The rule is brought into a
# disjunction of conjunctions; every conjunction must be exactly one Host() (one or more hosts) and at most one
# PathPrefix(). Anything the parser cannot classify with certainty - negations, other matchers, two Host() or two
# PathPrefix() in one conjunction, escapes in quoted strings, a nesting deeper than MAX_RULE_DEPTH, a rule longer
# than MAX_RULE_LENGTH, more than MAX_RULE_TERMS conjunctions - is ambiguous: no route (never a guess).
MAX_RULE_LENGTH = 4096
MAX_RULE_DEPTH = 32
MAX_RULE_TERMS = 256
MAX_HOST_LENGTH = 253
HOST_PORT_NEVER_MATCHES = True  # set from the live Traefik run (fixture)
TOKEN_RE = re.compile(r"\s*(?:(\|\|)|(&&)|(!)|(\()|(\))|(,)|([A-Za-z][A-Za-z0-9]*)|`([^`]*)`|\"([^\"\\]*)\")")


class Ambiguous(ValueError):
    """The rule cannot be classified with certainty."""


def _tokens(rule: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos, text = 0, rule.rstrip()
    while pos < len(text):
        found = TOKEN_RE.match(text, pos)
        if not found or found.end() == pos:
            raise Ambiguous(f"cannot read the rule at {pos}")
        kinds = ("or", "and", "not", "(", ")", ",", "name", "str", "str")
        index = next(i for i, g in enumerate(found.groups()) if g is not None)
        out.append((kinds[index], found.group(index + 1)))
        pos = found.end()
    return out


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens, self.pos = tokens, 0

    def peek(self) -> str:
        return self.tokens[self.pos][0] if self.pos < len(self.tokens) else ""

    def take(self, kind: str) -> str:
        if self.peek() != kind:
            raise Ambiguous(f"expected {kind}")
        self.pos += 1
        return self.tokens[self.pos - 1][1]

    def expr(self, depth: int) -> Any:
        if depth > MAX_RULE_DEPTH:
            raise Ambiguous("nested too deeply")
        parts = [self.conj(depth)]
        while self.peek() == "or":
            self.pos += 1
            parts.append(self.conj(depth))
        return ("or", parts) if len(parts) > 1 else parts[0]

    def conj(self, depth: int) -> Any:
        parts = [self.unary(depth)]
        while self.peek() == "and":
            self.pos += 1
            parts.append(self.unary(depth))
        return ("and", parts) if len(parts) > 1 else parts[0]

    def unary(self, depth: int) -> Any:
        if depth > MAX_RULE_DEPTH:
            raise Ambiguous("nested too deeply")
        if self.peek() == "not":
            self.pos += 1
            return ("not", self.unary(depth + 1))
        if self.peek() == "(":
            self.pos += 1
            inner = self.expr(depth + 1)
            self.take(")")
            return inner
        name = self.take("name")
        self.take("(")
        args: list[str] = []
        if self.peek() != ")":
            args.append(self.take("str"))
            while self.peek() == ",":
                self.pos += 1
                args.append(self.take("str"))
        self.take(")")
        return ("call", name, args)


def parse_rule(rule: str) -> Any:
    """The rule's expression tree. Raises Ambiguous."""
    if not rule or len(rule) > MAX_RULE_LENGTH:
        raise Ambiguous("empty or too long")
    parser = _Parser(_tokens(rule))
    tree = parser.expr(0)
    if parser.pos != len(parser.tokens):
        raise Ambiguous("unexpected text after the rule")
    return tree


def _dnf(node: Any) -> list[list[Any]]:
    """Disjunction of conjunctions of calls. Raises Ambiguous (negations, too many terms)."""
    kind = node[0]
    if kind == "call":
        return [[node]]
    if kind == "not":
        raise Ambiguous("negation")
    if kind == "or":
        out = [conj for part in node[1] for conj in _dnf(part)]
    else:
        out = [[]]
        for part in node[1]:
            out = [a + b for a in out for b in _dnf(part)]
            if len(out) > MAX_RULE_TERMS:
                raise Ambiguous("too many terms")
    if len(out) > MAX_RULE_TERMS:
        raise Ambiguous("too many terms")
    return out


def _rule_host(value: str) -> str:
    """A Host() value as a route host. Traefik compares the request's host (port and trailing dot removed,
    case-insensitive) with the rule's value lower-cased; see tests/fixtures/traefik_rule_precedence.json."""
    host = value.strip().lower()
    if HOST_PORT_NEVER_MATCHES and ":" in host:
        raise Ambiguous("a Host() with a port never matches")
    if host.endswith("."):
        # Traefik matches `Host(a.)` also for a request host `a..`, `Host(a..)` for `a.` (checked live): a rule
        # value with a trailing dot covers more than the route - never classified
        raise Ambiguous("a trailing dot in the rule")
    if not HOST_RE.match(host) or host.startswith("*.") or len(host) > MAX_HOST_LENGTH:
        raise Ambiguous(f"not a plain host: {value!r}")
    return host


def _conjunction(calls: list[Any]) -> list[tuple[str, str]]:
    # Traefik's matcher names are case-insensitive (host(), HOST(), pathprefix(): checked live)
    hosts = [c for c in calls if c[1].lower() == "host"]
    prefixes = [c for c in calls if c[1].lower() == "pathprefix"]
    if len(hosts) != 1 or len(prefixes) > 1 or len(hosts) + len(prefixes) != len(calls) or not hosts[0][2]:
        raise Ambiguous("not Host() [&& PathPrefix()]")
    path = ""
    if prefixes:
        if len(prefixes[0][2]) != 1:
            raise Ambiguous("PathPrefix() takes one path")
        path = prefixes[0][2][0]
        if path == "/":
            path = ""
        elif not PATH_SAFE_RE.match(path) or "%" in path:  # Traefik compares escapes upper-cased (checked live)
            raise Ambiguous("not a plain path")
    return [(_rule_host(value), path) for value in hosts[0][2]]


def expand_rule(rule: str) -> list[tuple[str, str]] | None:
    """The routes (host, path) a rule matches: a disjunction of `Host(...)` [&& one `PathPrefix(...)`] terms, with
    Traefik's precedence; None when the rule is anything else or cannot be classified with certainty. PathPrefix(`/`)
    is the whole host (path "")."""
    try:
        out: list[tuple[str, str]] = []
        for conj in _dnf(parse_rule((rule or "").strip())):
            for route in _conjunction(conj):
                if route not in out:
                    out.append(route)
        return out or None
    except (Ambiguous, RecursionError):
        return None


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


# digits, hex digits, x and dots starting with a digit (10.1, 0x0a000001, 127.0x0.0.1, 0177.1), or [v6]: read as an
# IP by some resolvers - treated as IPs (never a name for rule a)
IP_LIKE_RE = re.compile(r"\A(?:[0-9][0-9a-fx.]*|\[.*\])\Z", re.I)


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
    provider: str
    routes: list[tuple[str, str]]
    service: str
    name_urls: frozenset[str] | None
    ip_urls: set[str]
    dokploy: str
    options: list[tuple[str, bool]]  # (app named by an OpenWAF middleware option, from the file provider)
    tls: bool  # a TLS router: Traefik serves TLS and plain routers of one entrypoint separately
    middlewares: list[str]  # the router's chain (entrypoint middlewares first)
    priority: int  # Traefik's: the API's priority (the explicit one, else the rule's length)
    explicit: bool  # an explicit priority (not the rule's length)
    entrypoints: list[str]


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
            if "host(" in rule.lower():
                unsupported.append({"router": str(item.get("name", "")), "rule": rule})
            continue
        service = _qualified(str(item.get("service", "")), str(item.get("provider", "")))
        urls = by_service.get(service, [])
        out.append(
            {
                "name": str(item.get("name", "")),
                "provider": str(item.get("provider", "")),
                "routes": routes,
                "service": service,
                "name_urls": name_urls(urls),
                "ip_urls": ip_urls(urls),
                "dokploy": dokploy_app(item) if dokploy else "",
                "options": _option_apps(item, middlewares),
                "tls": item.get("tls") is not None,  # `tls: {}` is a TLS router too
                "middlewares": [str(m) for m in item.get("middlewares") or []],
                "priority": router_priority(item),
                "explicit": router_priority(item) != len(rule),
                "entrypoints": sorted(str(e) for e in item.get("entryPoints") or item.get("entrypoints") or []),
            }
        )
    return out, unsupported


def router_priority(item: dict[str, Any]) -> int:
    """Traefik's priority of a router: the API reports the effective one (explicit, else the rule's length)."""
    try:
        value = int(item.get("priority") or 0)
    except (TypeError, ValueError):
        value = 0
    return value if value > 0 else len(str(item.get("rule", "")))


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
def anchor_routers(cfg: Config, routers: list[_Router], name: str) -> list[_Router]:
    """The routers of an app's anchors: a router whose rule is exactly one of the anchors (`Host(a)` or
    `Host(a) && PathPrefix(p)`, spec v3 #4). A rule that also names other hosts (`Host(a) || Host(evil)`) is not
    an anchor router: its service would otherwise pull unrelated routes into the app."""
    anchors = {r.key for r in cfg.apps[name].routes}
    return [r for r in routers if len(r["routes"]) == 1 and route_key(*r["routes"][0]) in anchors]


def _claims(cfg: Config, routers: list[_Router], dokploy: bool) -> tuple[dict[str, list[Claim]], dict[str, list[str]]]:
    """(claims per router name, notes about ignored claims per router name); anchors are handled per route.

    An `app:` option is authoritative (FILE_OPTION) only on a middleware of the file provider AND a router of the
    file provider - both written by the admin. A Docker / Swarm router that chains an admin's file middleware, or an
    option from labels, is an automatic claim: tighten-only, only for apps with auto_join, and (labels) only while
    `labels: allowed` is on."""
    facts: dict[str, dict[str, set[Any]]] = {}
    owner = {r.key: name for name, app in cfg.apps.items() for r in app.routes}
    by_app: dict[str, list[_Router]] = {name: [] for name in cfg.apps}
    for router in routers:  # one pass (not one per app): the anchor routers of every app
        if len(router["routes"]) == 1 and route_key(*router["routes"][0]) in owner:
            by_app[owner[route_key(*router["routes"][0])]].append(router)
    for name in cfg.apps:
        mine = by_app[name]
        facts[name] = {
            "services": {r["service"] for r in mine if r["service"]},
            "urls": {r["name_urls"] for r in mine if r["name_urls"]},
            "dokploy": {r["dokploy"] for r in mine if r["dokploy"]},
        }
    by_service: dict[str, list[str]] = {}
    by_urls: dict[frozenset[str], list[str]] = {}
    by_dokploy: dict[str, list[str]] = {}
    for name, app in cfg.apps.items():
        if not app.auto_join:
            continue
        for service in sorted(facts[name]["services"]):
            by_service.setdefault(service, []).append(name)
        for urls in facts[name]["urls"]:
            by_urls.setdefault(urls, []).append(name)
        for dokploy_name in sorted(facts[name]["dokploy"]):
            by_dokploy.setdefault(dokploy_name, []).append(name)
    out: dict[str, list[Claim]] = {}
    notes: dict[str, list[str]] = {}
    for router in routers:
        claims: list[Claim] = []
        mine_notes: list[str] = []
        for option, from_file in router["options"]:
            if option not in cfg.apps:
                mine_notes.append(f"app option {option} ignored: no such app")
                continue
            if from_file and router["provider"] == "file":
                claims.append(
                    {"app": option, "level": FILE_OPTION, "why": f"app option on a file middleware ({option})"}
                )
            elif not cfg.apps[option].auto_join:
                mine_notes.append(f"app option {option} on {router['name']} ignored: {option} has auto_join off")
            elif from_file:
                why = f"app option on a file middleware ({option}) of a {router['provider']} router (automatic)"
                claims.append({"app": option, "level": AUTO, "why": why})
            elif cfg.labels.allowed:
                claims.append({"app": option, "level": AUTO, "why": f"app option from labels ({option})"})
            else:
                mine_notes.append(f"app option {option} from labels ignored: labels are not allowed")
        # indexed (not one check per app): the apps whose anchor routers share the service / URLs / Dokploy app
        for name in by_service.get(router["service"], ()) if router["service"] else ():
            claims.append({"app": name, "level": AUTO, "why": f"same Traefik service {router['service']}"})
        for name in by_urls.get(router["name_urls"], ()) if router["name_urls"] else ():
            urls = ", ".join(sorted(router["name_urls"] or ()))
            claims.append({"app": name, "level": AUTO, "why": f"same backend URL {urls}"})
        for name in by_dokploy.get(router["dokploy"], ()) if dokploy and router["dokploy"] else ():
            claims.append({"app": name, "level": AUTO, "why": f"same Dokploy app {router['dokploy']}"})
        out[router["name"]] = claims
        notes[router["name"]] = mine_notes
    return out, notes


def _resolve_router(claims: list[Claim]) -> tuple[set[str], int]:
    """The apps of a router's strongest claims and their level (empty set: no claim)."""
    if not claims:
        return set(), 0
    level = min(c["level"] for c in claims)
    return {c["app"] for c in claims if c["level"] == level}, level


def _live(cfg: Config, routers: list[_Router], dokploy: bool) -> dict[str, RouteInfo]:
    """Membership from what Traefik reports now (before the grace period is applied)."""
    claims, notes = _claims(cfg, routers, dokploy)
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
            info["why"] += sorted({n for r in mine for n in notes[r["name"]]})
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
        ignored = sorted({n for r in mine for n in notes[r["name"]]})
        if ignored:
            info["why"] = [*info["why"], *ignored]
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
    out: dict[str, dict[str, Any]] = {}
    dropped = 0
    for key, entry in list(routes.items())[:MAX_STATE_ROUTES]:
        clean = _state_entry(key, entry)
        if clean is None:
            dropped += 1
        else:
            out[key] = clean
    if dropped:
        log.warning("apps: %d damaged entries in %s ignored (rewritten on the next save)", dropped,
                    state_path(state_dir))  # fmt: skip
    return out


def load_conflicts(state_dir: str) -> dict[str, list[str]]:
    """{route: claimants} of the last read (save_state); anything malformed is left out."""
    try:
        with open(state_path(state_dir), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    conflicts = data.get("conflicts") if isinstance(data, dict) else None
    if not isinstance(conflicts, dict):
        return {}
    out = {}
    for key, claimants in list(conflicts.items())[:MAX_STATE_ROUTES]:
        if isinstance(key, str) and isinstance(claimants, list) and all(isinstance(c, str) for c in claimants):
            out[key] = list(claimants)
    return out


def _number(value: Any) -> float | None:
    """A finite number (not a bool), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def _state_entry(key: Any, entry: Any) -> dict[str, Any] | None:
    """One validated state entry, or None (dropped): every field of the right type, numbers finite."""
    if not isinstance(key, str) or not isinstance(entry, dict) or not isinstance(entry.get("app"), str):
        return None
    last_seen = _number(entry.get("last_seen"))
    via = entry.get("via", "")
    if last_seen is None or not isinstance(via, str):
        return None
    since = _number(entry["since"]) if "since" in entry else last_seen
    if since is None:
        return None
    out: dict[str, Any] = {"app": entry["app"], "via": via, "since": since, "last_seen": last_seen}
    if "missing_since" in entry:
        missing = _number(entry["missing_since"])
        if missing is None:
            return None
        out["missing_since"] = missing
    return out


def save_state(
    state_dir: str, routes: dict[str, dict[str, Any]], conflicts: dict[str, list[str]] | None = None
) -> None:
    """The last-known members (`routes`) and the routes in a conflict ({route: claimants}) of the last read: a stale
    snapshot keeps both strict (scoping._anchors_plan)."""
    os.makedirs(state_dir, exist_ok=True)
    path = state_path(state_dir)
    tmp = path + ".tmp"
    items = dict(sorted(routes.items(), key=lambda kv: -kv[1]["last_seen"])[:MAX_STATE_ROUTES])
    kept = dict(sorted((conflicts or {}).items())[:MAX_STATE_ROUTES])
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": STATE_VERSION, "routes": items, "conflicts": kept}, f, indent=1, sort_keys=True)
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
    kinds: dict[int, set[str]] = {}
    for i, a in enumerate(candidates):
        for j in range(i + 1, len(candidates)):
            b = candidates[j]
            why, kind = "", ""
            if a["service"] and a["service"] == b["service"]:
                why, kind = f"same Traefik service {a['service']}", "service"
            elif a["name_urls"] and a["name_urls"] == b["name_urls"]:
                why, kind = "same backend URL " + ", ".join(sorted(a["name_urls"])), "url"
            elif dokploy and a["dokploy"] and a["dokploy"] == b["dokploy"]:
                why, kind = f"same Dokploy app {a['dokploy']}", "dokploy"
            if why:
                parent[find(i)] = find(j)
                for k in (i, j):
                    whys.setdefault(k, set()).add(why)
                    kinds.setdefault(k, set()).add(kind)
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
        per_route: dict[str, list[str]] = {}
        trusted: set[str] = set()  # routes with evidence that labels cannot forge alone
        for i in members:
            router = candidates[i]
            for route in router["routes"]:
                key = route_key(*route)
                if key not in free:
                    continue
                per_route.setdefault(key, [])
                for why in sorted(whys.get(i, set())):
                    text = f"{why} ({router['name']})"
                    if text not in per_route[key]:
                        per_route[key].append(text)
                if router["provider"] == "file" or kinds.get(i, set()) - {"dokploy"}:
                    trusted.add(key)
        name = _suggestion_name(cfg, group, keys, taken)
        taken.add(name)
        digest = hashlib.sha256("\n".join(keys).encode()).hexdigest()[:12]
        out.append(
            {
                "id": digest,
                "name": name,
                "routes": keys,
                "why": reasons,
                "route_reasons": per_route,
                "label_only": sorted(k for k in keys if k not in trusted),
                "command": f"openwaf app configure {digest} --name {name}",
            }
        )
    return sorted(out, key=lambda s: s["routes"][0])


def possible_members(routers: list[_Router], routes: dict[str, RouteInfo], app: str) -> list[dict[str, Any]]:
    """Unclaimed routes whose backend has the same IP:port as one of the app's members right now. IPs are reused
    and swapped between containers, so this is only shown - adding it is the admin's choice."""
    return all_possible_members(routers, routes).get(app, [])


def all_possible_members(routers: list[_Router], routes: dict[str, RouteInfo]) -> dict[str, list[dict[str, Any]]]:
    """possible_members of every app, in one pass over the routers (indexed by backend IP:port)."""
    backends: dict[str, set[str]] = {}  # app -> IP:port backends of its members
    by_ip: dict[str, list[_Router]] = {}
    for router in routers:
        for ip in router["ip_urls"]:
            by_ip.setdefault(ip, []).append(router)
        for route in router["routes"]:
            info = routes.get(route_key(*route))
            if info and info["status"] == "member" and info.get("app") and router["ip_urls"]:
                backends.setdefault(str(info["app"]), set()).update(router["ip_urls"])
    out: dict[str, list[dict[str, Any]]] = {}
    for app, ips in backends.items():
        found: dict[str, dict[str, Any]] = {}
        for ip in ips:
            for router in by_ip.get(ip, []):
                shared = ", ".join(sorted(router["ip_urls"] & ips))
                for route in router["routes"]:
                    key = route_key(*route)
                    if routes.get(key, {}).get("status") == "none" and key not in found:
                        found[key] = {"route": key, "backend": shared, "router": router["name"]}
        out[app] = [found[k] for k in sorted(found)]
    return out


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
    result, state, _parsed = compute_details(cfg, routers, services, middlewares, previous, now, grace)
    return result, state


def compute_details(
    cfg: Config,
    routers: list[dict[str, Any]],
    services: list[dict[str, Any]],
    middlewares: dict[str, dict[str, Any]],
    previous: dict[str, dict[str, Any]],
    now: float | None = None,
    grace: float = GRACE_SECONDS,
) -> tuple[Membership, dict[str, dict[str, Any]], list[_Router]]:
    """compute() plus the parsed routers (priorities, entrypoints: scoping.build_plan)."""
    now = time.time() if now is None else now
    dokploy = dokploy_detected(services)
    parsed, unsupported = _routers(routers, services, middlewares, dokploy)
    live = _live(cfg, parsed, dokploy)
    routes, state, events = apply_grace(cfg, live, previous, now, grace)
    result = _result(cfg, routes, parsed, dokploy)
    result["unsupported"] = unsupported
    result["events"] = events
    return result, state, parsed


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
    members: dict[str, list[str]] = {}
    for key in sorted(routes):
        info = routes[key]
        if info["status"] == "member" and info.get("app"):
            members.setdefault(str(info["app"]), []).append(key)
    possible = all_possible_members(parsed, routes)
    for name, app in cfg.apps.items():
        apps.append(
            {
                "name": name,
                "auto_join": app.auto_join,
                "anchors": [r.key for r in app.routes],
                "routes": members.get(name, []),
                "settings": settings_of[name],
                "possible_members": possible.get(name, []),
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
