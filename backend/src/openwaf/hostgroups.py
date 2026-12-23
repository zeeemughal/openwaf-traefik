# SPDX-License-Identifier: Apache-2.0
"""Discovered Traefik routers grouped by host (`openwaf sites`: CLI, MCP, REST API, UI) - read-only.

Traefik reports one router per entrypoint when an entrypoint has middlewares (`web-app@docker`, `websecure-app@docker`)
and Dokploy creates one router per entrypoint itself, so one app shows up as several routers. A site here is one host
with all its routers and a worst-case summary: a host is only "inspected" when every router for it goes through an
inspecting OpenWAF middleware.

The options of the OpenWAF middlewares (failOpen, timeoutMillis, ... of the shared entrypoint instance) are reported
once per middleware, not as per-app settings of every router: a router's label settings are only what its own
settingsOnly instances ask for (and app instances that are skipped because the request was inspected earlier).

Routers without a fixed host (HostRegexp, PathPrefix-only, catch-all rules) are listed separately. Such a router R
that no OpenWAF middleware inspects can take requests for a host unchecked. For every entrypoint E of an enabled,
uninspected R that can match the host (no host constraint, or a HostRegexp that matches the host - a regex Python
cannot read counts as matching), the host is affected on E when
- it has no enabled router on E: its requests on E fall through to R (e.g. plain HTTP on `web` when the app has a
  router on `websecure` only), or
- none of its enabled routers on E covers every request for it - only a plain Host(...) rule (or Host(a) ||
  Host(b)) does; `Host(x) && PathPrefix(/api)`, methods, headers, a rule that cannot be read cover only part, or
- every covering router on E could lose to R: Traefik tries routers by priority, the explicit `priority` or else the
  rule's length - R wins when its priority is higher or equal (equal = undefined order, counted).
A rule mixing host and host-free branches (`Host(a) || PathPrefix(/x)`) is also treated as a router without a fixed
host (its host-free branch takes requests for every host), except for its own hosts. A negated matcher is no host
condition: `!Host(a)` serves every host but a, so it is a router without a fixed host and is not listed under a
(`!HostRegexp(...)` likewise - never evaluated as the regex it negates).
A router's OpenWAF middleware may come through a `chain` middleware: chains are resolved into their members as the
scoping plan does (scoping.expand_chain), so such a router is inspected. A chain that cannot be resolved inspects
nothing here (cautious: it is reported).
An affected host is at most `partial` and lists {router, entrypoint, reason} in `uninspected_catch_all`. Traefik's
own routers (provider `internal`: API, dashboard, ACME challenge, entrypoint redirections) are listed but do not
count. Disabled routers serve nothing and do not count
either. TCP routers are never seen by the HTTP plugin: they are listed as not inspected.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, TypedDict

from . import apps, labels, scoping, sites
from .config import Config
from .discovery import ARG_RE, Discovered, hosts_from_rule
from .util import norm_host

# Dokploy / Traefik "auto" domains: wildcard DNS services that resolve a name to the IP inside it
AUTO_DOMAIN_SUFFIXES = (".sslip.io", ".traefik.me", ".nip.io")
NOT_INSPECTED = "none"  # the mode of a router (or a host) whose requests no OpenWAF middleware inspects
MIXED = "mixed"
UNKNOWN = "unknown"  # the OpenWAF middlewares could not be read from Traefik's API
DISABLED = "disabled"


class Router(TypedDict, total=False):
    name: str
    provider: str
    entrypoints: list[str]
    status: str  # enabled | warning | disabled (Traefik's)
    middlewares: list[str]  # the router's chain in order (entrypoint middlewares first)
    inspected: bool | None  # an inspecting OpenWAF middleware is in the chain (None: middlewares unknown)
    inspected_by: str
    mode: str  # block | monitor | off, "none" when not inspected, "unknown"
    labels: labels.ChainLabels  # per-app settings of this router (settingsOnly instances / skipped app instances)
    # routers without a fixed host only:
    priority: int  # Traefik's: the explicit priority, else the rule's length
    covers_host: bool  # a plain Host(...) rule: matches every request for its hosts (routers with a host only)
    rule: str
    kind: str  # HostRegexp | path | catch-all | other
    internal: bool  # Traefik's own router (provider internal): does not count


class TcpRouter(TypedDict):
    name: str
    provider: str
    rule: str
    entrypoints: list[str]
    status: str


class CatchAll(TypedDict):
    router: str
    entrypoint: str
    reason: str  # "no router on the entrypoint" | "higher priority than <router>"


class Site(TypedDict):
    host: str
    auto_domain: bool  # a wildcard-DNS name such as Dokploy's *.sslip.io / *.traefik.me
    config_mode: str  # the mode openwaf.yml gives this host (its site's mode, else the global mode)
    inspected: str  # yes | partial | no | unknown
    uninspected_routers: list[str]  # its own active routers that are not inspected
    uninspected_catch_all: list[CatchAll]  # uninspected routers without a fixed host that can take its requests
    mode: str  # the mode of every inspected router, "mixed", or "none" (nothing inspects)
    modes: dict[str, int]  # inspected routers per mode
    routers: list[Router]


class Middleware(TypedDict, total=False):
    provider: str
    settings_only: bool  # passes its settings on, does not ask the engine
    waf_url: str
    fail_open: bool
    error_status: int
    timeout_millis: int
    max_body_bytes: int
    skip_static_files: bool
    engine_key_file: str  # a path inside the Traefik container (the key itself is never reported)
    inline_engine_key: bool  # an inline engineKey option (refused by the plugin; its value is never reported)
    settings: labels.Settings  # mode / paranoia / excludeRules / failOpen / skipStaticFiles it asks for
    ignored: list[labels.Ignored]  # its own settings the engine rules ignore (openwaf.yml `labels:`, engine key)
    routers: int  # discovered routers with this middleware in their chain


class Grouped(TypedDict):
    discovered: list[Site]
    unhosted_routers: list[Router]
    tcp_routers: list[TcpRouter]
    middlewares: dict[str, Middleware]


def auto_domain(host: str) -> bool:
    return host.endswith(AUTO_DOMAIN_SUFFIXES)


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def strip_userinfo(url: str) -> str:
    """http://user:secret@engine:8080/x -> http://engine:8080/x (credentials never leave the backend)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    if "@" not in parts.netloc:
        return url
    return urllib.parse.urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))


BARE_HOST_RE = re.compile(r"Host\([^()]*\)", re.I)  # matcher names are case-insensitive in Traefik


def branches(rule: str) -> list[str] | None:
    """The top-level `||` branches of a rule, outer parentheses removed (None: unbalanced, cannot be read)."""
    text = (rule or "").strip()
    while text.startswith("(") and text.endswith(")") and _balanced(text[1:-1]):
        text = text[1:-1].strip()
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
        elif char == "|" and depth == 0 and text[i : i + 2] == "||":
            out.append(text[start:i])
            start = i + 2
    if depth or quote:
        return None
    out.append(text[start:])
    stripped = []
    for branch in out:
        branch = branch.strip().lstrip("|").strip()
        while branch.startswith("(") and branch.endswith(")") and _balanced(branch[1:-1]):
            branch = branch[1:-1].strip()
        stripped.append(branch)
    return stripped


def _balanced(text: str) -> bool:
    depth = 0
    for char in text:
        depth += {"(": 1, ")": -1}.get(char, 0)
        if depth < 0:
            return False
    return depth == 0


def covers_host(rule: str) -> bool:
    """Does the rule match every request for its hosts: Host(...) only, or Host(...) || Host(...)? Anything else
    (&& PathPrefix, Method, Header, Query, ClientIP, ...; a rule that cannot be read) covers only part of it."""
    parts = branches(rule)
    return bool(parts) and all(BARE_HOST_RE.fullmatch(part) for part in parts or [])


def _requires_host(node: Any) -> bool:
    """Does a parsed rule (apps.parse_rule) match only requests whose host a Host() or HostRegexp() names? A
    negation never does: `!Host(a)` matches every host but a."""
    if node[0] == "call":
        return str(node[1]).lower() in ("host", "hostregexp") and bool(node[2])
    if node[0] == "not":
        return False
    parts = [_requires_host(part) for part in node[1]]
    return any(parts) if node[0] == "and" else all(parts)


def _host_free(branch: str) -> bool:
    try:
        return not _requires_host(apps.parse_rule(branch))
    except (apps.Ambiguous, RecursionError):  # cannot be read: by text, a negation counts as host-free
        lower = branch.lower()
        return "!" in branch or ("host(" not in lower and "hostregexp(" not in lower)


def host_free_branches(rule: str) -> list[str] | None:
    """`Host(a) || PathPrefix(/x)`, `!Host(a)`: the branches without a Host condition, which match every host ([]
    when every branch has one; None when the rule cannot be read - treated as matching every host). A negated host
    is no host condition."""
    parts = branches(rule)
    if parts is None:
        return None
    return [part for part in parts if _host_free(part)]


def rule_kind(rule: str) -> str:
    """What a router without a fixed host matches: HostRegexp, path (PathPrefix / Path / PathRegexp only),
    catch-all (no rule, PathPrefix(`/`)), other (headers, methods, client IPs, negations, ...)."""
    text = (rule or "").strip()
    if "!" in text:  # a negation (`!Host(a)`, `!HostRegexp(...)`): never read as the host or path it negates
        return "other"
    if "hostregexp(" in text.lower():
        return "HostRegexp"
    if not text or re.fullmatch(r"PathPrefix\(\s*[`\"]/[`\"]\s*\)", text, re.I):
        return "catch-all"
    calls = set(re.findall(r"\b([A-Za-z]+)\(", text))
    if calls and {c.lower() for c in calls} <= {"path", "pathprefix", "pathregexp"}:
        return "path"
    return "other"


def describe_middleware(name: str, options: dict[str, Any]) -> Middleware:
    """The options of one OpenWAF middleware worth showing (an allow list: an inline engineKey must never leak)."""
    out: Middleware = {
        "provider": name.rpartition("@")[2] if "@" in name else "",
        "settings_only": labels._bool(labels._option(options, "settingsOnly")),
    }
    if not out["settings_only"]:
        out["waf_url"] = strip_userinfo(str(labels._option(options, "wafUrl") or ""))
        out["fail_open"] = labels._bool(labels._option(options, "failOpen"))
        out["skip_static_files"] = labels._bool(labels._option(options, "skipStaticFiles"))
        for option, key in (("errorStatus", "error_status"), ("timeoutMillis", "timeout_millis")):
            number = _int(labels._option(options, option))
            if number is not None:
                out[key] = number  # type: ignore[literal-required]
        number = _int(labels._option(options, "maxBodyBytes"))
        if number is not None:
            out["max_body_bytes"] = number
        out["engine_key_file"] = str(labels._option(options, "engineKeyFile") or "")
        out["inline_engine_key"] = bool(labels._option(options, "engineKey"))
    out["settings"] = labels.settings_of(options)
    return out


def _router_labels(
    chain: labels.ChainLabels, middlewares: dict[str, dict[str, Any]]
) -> tuple[labels.ChainLabels, list[labels.Ignored]]:
    """The per-app part of a chain analysis: the settings of settingsOnly instances, not the inspecting instance's
    own options (those are the middleware's configuration, reported once in `middlewares`). Attribution is by source:
    failOpen from a settingsOnly instance is a per-app setting, failOpen of the inspecting instance is not. Returns
    the router's labels and the ignored entries about the inspecting instance's own options (for `middlewares`)."""
    sources = [
        name
        for name in chain["settings_from"]
        if labels._bool(labels._option(middlewares.get(name) or {}, "settingsOnly"))
    ]
    keys = {key for name in sources for key in labels.settings_of(middlewares[name])}
    # "order" (an app instance skipped) and "chain" (nothing inspects) are about this router; a policy / key / note
    # entry is about the router's labels when a settings instance asked for that setting, else about the inspecting
    # instance's own option
    own = [i for i in chain["ignored"] if i["kind"] not in ("order", "chain") and i["setting"] not in keys]
    return {
        "inspected_by": chain["inspected_by"],
        "settings_from": sources,
        "requested": {k: v for k, v in chain["requested"].items() if k in keys},  # type: ignore[typeddict-item]
        "applied": {k: v for k, v in chain["applied"].items() if k in keys},  # type: ignore[typeddict-item]
        "ignored": [i for i in chain["ignored"] if i not in own],
    }, own


def _router(
    item: dict[str, Any],
    host: str,
    middlewares: dict[str, dict[str, Any]],
    known: bool,
    cfg: Config,
    modes: sites.SiteModes,
    key_sha1: str | None,
    used: dict[str, set[str]],
    own_ignored: dict[str, list[labels.Ignored]],
    types: dict[str, dict[str, Any]],
) -> Router:
    chain_names = [str(m) for m in item.get("middlewares") or []]
    # what Traefik runs: `chain` middlewares replaced by their members, as the scoping plan resolves them
    # (scoping.inspected); an unresolvable chain stays as it is (not an OpenWAF middleware: cautious)
    resolved, _complete = scoping.expand_chain(chain_names, types)
    router: Router = {
        "name": str(item.get("name", "")),
        "provider": str(item.get("provider", "")),
        "entrypoints": [str(e) for e in item.get("entryPoints") or item.get("entrypoints") or []],
        "status": str(item.get("status", "")),
        "middlewares": chain_names,
        "inspected": False if known else None,
        "inspected_by": "",
        "mode": NOT_INSPECTED if known else UNKNOWN,
        "priority": priority(item),
    }
    for name in resolved:
        if name in middlewares:
            used.setdefault(name, set()).add(router["name"])
    if not known:
        return router
    chain = labels.analyse(resolved, middlewares, cfg.labels, key_sha1)
    if chain is not None:
        router["labels"], own = _router_labels(chain, middlewares)
        if own:
            seen = own_ignored.setdefault(chain["inspected_by"], [])
            seen += [entry for entry in own if entry not in seen]
        if chain["inspected_by"]:
            router["inspected"] = True
            router["inspected_by"] = chain["inspected_by"]
            config_mode = sites.host_mode(modes, host) if host else modes["global_mode"]
            router["mode"] = labels.effective_mode(config_mode, chain["applied"])
    return router


def _active(router: Router) -> bool:
    return router.get("status") != DISABLED


def _regex_matches(rule: str, host: str) -> bool:
    """Does a HostRegexp(...) in the rule match the host? Unreadable regexes match (conservative)."""
    for call in re.findall(r"\bHostRegexp\(([^)]*)\)", rule, re.I):
        for backtick, quoted in ARG_RE.findall(call):
            try:
                if re.search(backtick or quoted, host, re.IGNORECASE):
                    return True
            except re.error:
                return True
    return False


def priority(item: dict[str, Any]) -> int:
    """Traefik's router priority: the explicit one, else the length of the rule."""
    try:
        explicit = int(item.get("priority") or 0)
    except (TypeError, ValueError):
        explicit = 0
    return explicit if explicit > 0 else len(str(item.get("rule", "")))


def _matches_host(router: Router, host: str) -> bool:
    if router.get("kind") == "HostRegexp":
        return _regex_matches(router.get("rule", ""), host)
    return True  # no host constraint


def _catch_all(router: Router, host: str, own: list[Router]) -> list[CatchAll]:
    """Where an uninspected router without a fixed host can take this host's requests: on an entrypoint where the
    host has no router, where none of its routers covers every request (a plain Host() rule), or where every
    covering router has a priority lower than or equal to the router's (Traefik tries higher priorities first)."""
    if not _matches_host(router, host) or any(r["name"] == router["name"] for r in own):
        return []
    out: list[CatchAll] = []
    mine = router.get("priority", 0)
    for entrypoint in router["entrypoints"]:
        on_entrypoint = [r for r in own if _active(r) and entrypoint in r["entrypoints"]]
        covering = [r for r in on_entrypoint if r.get("covers_host")]
        if not on_entrypoint:
            reason = "no router on the entrypoint"
        elif not covering:
            reason = f"{on_entrypoint[0]['name']} only covers part of the host (path / method / header condition)"
        elif all(r.get("priority", 0) <= mine for r in covering):
            reason = f"higher priority than {covering[0]['name']}"
        else:
            continue  # a plain Host() router of the host is tried first and takes every request
        out.append({"router": router["name"], "entrypoint": entrypoint, "reason": reason})
    return out


def _counts(router: Router) -> bool:
    """An unhosted router that can take requests for other hosts unchecked."""
    return _active(router) and router["inspected"] is False and not router.get("internal")


def group(
    found: list[Discovered],
    middlewares: dict[str, dict[str, Any]],
    cfg: Config,
    key_sha1: str | None = None,
    http_routers: list[dict[str, Any]] | None = None,
    tcp_routers: list[dict[str, Any]] | None = None,
    known: bool = True,
    types: dict[str, dict[str, Any]] | None = None,
) -> Grouped:
    """Discovered routers (one entry per router and host, discovery.flatten) -> one site per host, sorted by host;
    the routers without a fixed host (from `http_routers`, every HTTP router as Traefik reports it), the TCP routers,
    and the OpenWAF middlewares with their options and how many routers use them. known=False: the middlewares
    could not be read (every verdict is "unknown"). `types` (scoping.middleware_types): every middleware's type and a
    chain's members - a router whose OpenWAF middleware comes through a `chain` is inspected."""
    modes = sites.site_modes(cfg)
    by_host: dict[str, list[Router]] = {}
    used: dict[str, set[str]] = {}
    own_ignored: dict[str, list[labels.Ignored]] = {}
    args = (middlewares, known, cfg, modes, key_sha1, used, own_ignored, types or {})
    raw_by_name = {str(r.get("name", "")): r for r in http_routers or []}
    for item in found:
        host = norm_host(item.get("host"))
        if not host:
            continue
        raw: dict[str, Any] = {
            **raw_by_name.get(item.get("router", ""), {}),
            **item,
            "name": item.get("router", ""),
            "entryPoints": item.get("entrypoints") or [],
        }
        router = _router(raw, host, *args)
        router["covers_host"] = covers_host(str(raw.get("rule", "")))
        routers = by_host.setdefault(host, [])
        if not any(r["name"] == router["name"] for r in routers):  # one router with Host(`a`) || Host(`A.`)
            routers.append(router)
    unhosted: list[Router] = []
    for entry in http_routers or []:
        rule = str(entry.get("rule", ""))
        free = host_free_branches(rule)
        if hosts_from_rule(rule) and "hostregexp(" not in rule.lower() and free == []:
            continue  # a fixed host in every branch: grouped above
        router = _router(entry, "", *args)
        router["rule"] = rule
        # Host(a) || PathPrefix(/x), HostRegexp(a) || !Host(b): the branches without a host take requests for every
        # host - they decide the kind
        router["kind"] = rule_kind(" || ".join(free) if free else rule)
        router["internal"] = router["provider"] == "internal" or router["name"].endswith("@internal")
        unhosted.append(router)
    unhosted.sort(key=lambda r: r["name"])
    out: list[Site] = []
    for host in sorted(by_host):
        routers = sorted(by_host[host], key=lambda r: r["name"])
        active = [r for r in routers if _active(r)]
        catch_all = [entry for r in unhosted if _counts(r) for entry in _catch_all(r, host, routers)]
        counts: dict[str, int] = {}
        for router in active:
            if router["inspected"]:
                counts[router["mode"]] = counts.get(router["mode"], 0) + 1
        uninspected = [r["name"] for r in active if r["inspected"] is False]
        if not known:
            inspected, mode = UNKNOWN, UNKNOWN
        else:
            inspected = "no" if not counts else "partial" if uninspected or catch_all else "yes"
            mode = NOT_INSPECTED if not counts else next(iter(counts)) if len(counts) == 1 else MIXED
        out.append(
            {
                "host": host,
                "auto_domain": auto_domain(host),
                "config_mode": sites.host_mode(modes, host),
                "inspected": inspected,
                "uninspected_routers": uninspected,
                "uninspected_catch_all": catch_all,
                "mode": mode,
                "modes": counts,
                "routers": routers,
            }
        )
    described = {}
    for name, options in sorted(middlewares.items()):
        info = describe_middleware(name, options)
        info["routers"] = len(used.get(name, ()))
        info["ignored"] = own_ignored.get(name, [])
        described[name] = info
    tcp: list[TcpRouter] = [
        {
            "name": str(item.get("name", "")),
            "provider": str(item.get("provider", "")),
            "rule": str(item.get("rule", "")),
            "entrypoints": [str(e) for e in item.get("entryPoints") or []],
            "status": str(item.get("status", "")),
        }
        for item in tcp_routers or []
    ]
    return {
        "discovered": out,
        "unhosted_routers": unhosted,
        "tcp_routers": sorted(tcp, key=lambda r: r["name"]),
        "middlewares": described,
    }
