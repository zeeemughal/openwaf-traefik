# SPDX-License-Identifier: Apache-2.0
"""Discovered Traefik routers grouped by host (`openwaf sites`: CLI, MCP, REST API, UI) - read-only.

Traefik reports one router per entrypoint when an entrypoint has middlewares (`web-app@docker`, `websecure-app@docker`)
and Dokploy creates one router per entrypoint itself, so one app shows up as several routers. A site here is one host
with all its routers and a worst-case summary: a host is only "inspected" when every router for it goes through an
inspecting OpenWAF middleware.

The options of the OpenWAF middlewares (failOpen, timeoutMillis, ... of the shared entrypoint instance) are reported
once per middleware, not as per-app settings of every router: a router's label settings are only what its own
settingsOnly instances ask for (and app instances that are skipped because the request was inspected earlier).
"""

from __future__ import annotations

from typing import Any, TypedDict

from . import labels, sites
from .config import Config
from .discovery import Discovered
from .util import norm_host

# Dokploy / Traefik "auto" domains: wildcard DNS services that resolve a name to the IP inside it
AUTO_DOMAIN_SUFFIXES = (".sslip.io", ".traefik.me", ".nip.io")
NOT_INSPECTED = "none"  # the mode of a router (or a host) whose requests no OpenWAF middleware inspects
MIXED = "mixed"


class Router(TypedDict, total=False):
    name: str
    provider: str
    entrypoints: list[str]
    status: str
    middlewares: list[str]  # the router's chain in order (entrypoint middlewares first)
    inspected: bool  # an inspecting OpenWAF middleware is in the chain
    inspected_by: str
    mode: str  # block | monitor | off, "none" when not inspected
    labels: labels.ChainLabels  # per-app settings of this router (settingsOnly instances / skipped app instances)


class Site(TypedDict):
    host: str
    auto_domain: bool  # a wildcard-DNS name such as Dokploy's *.sslip.io / *.traefik.me
    config_mode: str  # the mode openwaf.yml gives this host (its site's mode, else the global mode)
    inspected: str  # yes | partial | no
    uninspected_routers: list[str]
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


def auto_domain(host: str) -> bool:
    return host.endswith(AUTO_DOMAIN_SUFFIXES)


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def describe_middleware(name: str, options: dict[str, Any]) -> Middleware:
    """The options of one OpenWAF middleware worth showing (an allow list: an inline engineKey must never leak)."""
    out: Middleware = {
        "provider": name.rpartition("@")[2] if "@" in name else "",
        "settings_only": labels._bool(labels._option(options, "settingsOnly")),
    }
    if not out["settings_only"]:
        out["waf_url"] = str(labels._option(options, "wafUrl") or "")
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


def group(
    found: list[Discovered],
    middlewares: dict[str, dict[str, Any]],
    cfg: Config,
    key_sha1: str | None = None,
) -> tuple[list[Site], dict[str, Middleware]]:
    """Discovered routers (one entry per router and host, discovery.discover) -> one site per host, sorted by host,
    and the OpenWAF middlewares with their options and how many routers use them."""
    modes = sites.site_modes(cfg)
    by_host: dict[str, list[Router]] = {}
    used: dict[str, set[str]] = {}
    own_ignored: dict[str, list[labels.Ignored]] = {}
    for item in found:
        host = norm_host(item.get("host"))
        if not host:
            continue
        chain_names = list(item.get("middlewares") or [])
        router: Router = {
            "name": item.get("router", ""),
            "provider": item.get("provider", ""),
            "entrypoints": list(item.get("entrypoints") or []),
            "status": item.get("status", ""),
            "middlewares": chain_names,
            "inspected": False,
            "inspected_by": "",
            "mode": NOT_INSPECTED,
        }
        for name in chain_names:
            if name in middlewares:
                used.setdefault(name, set()).add(router["name"])
        chain = labels.analyse(chain_names, middlewares, cfg.labels, key_sha1)
        if chain is not None:
            router["labels"], own = _router_labels(chain, middlewares)
            if own:
                seen = own_ignored.setdefault(chain["inspected_by"], [])
                seen += [item for item in own if item not in seen]
            if chain["inspected_by"]:
                router["inspected"] = True
                router["inspected_by"] = chain["inspected_by"]
                router["mode"] = labels.effective_mode(sites.host_mode(modes, host), chain["applied"])
        routers = by_host.setdefault(host, [])
        if not any(r["name"] == router["name"] for r in routers):  # one router with Host(`a`) || Host(`A.`)
            routers.append(router)
    out: list[Site] = []
    for host in sorted(by_host):
        routers = sorted(by_host[host], key=lambda r: r["name"])
        counts: dict[str, int] = {}
        for router in routers:
            if router["inspected"]:
                counts[router["mode"]] = counts.get(router["mode"], 0) + 1
        uninspected = [r["name"] for r in routers if not r["inspected"]]
        out.append(
            {
                "host": host,
                "auto_domain": auto_domain(host),
                "config_mode": sites.host_mode(modes, host),
                "inspected": "no" if len(uninspected) == len(routers) else "partial" if uninspected else "yes",
                "uninspected_routers": uninspected,
                "mode": NOT_INSPECTED if not counts else next(iter(counts)) if len(counts) == 1 else MIXED,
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
    return out, described
