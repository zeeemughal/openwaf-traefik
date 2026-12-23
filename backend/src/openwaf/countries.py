# SPDX-License-Identifier: Apache-2.0
"""Country rules: a global rule plus per-site settings with inheritance ("inherit plus changes").

Global rule  countries.mode / countries.list
Per site     countries.sites[host].setting:

  default  follow the global rule (also used when a site has no entry)
  changes  global list plus `add`, minus `remove`. The changes were made for one global mode (`base_mode`); if the
           global mode is switched between block and allow later, they would flip meaning ("also block XX" ->
           "also allow XX"), so they are ignored and the site falls back to the global rule with stale=True.
  own      own rule (`own_mode` block|allow, `own_list`), ignores the global rule
  off      no country rule for this site (the rest of the WAF still applies)
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypedDict

from .config import Config


class Effective(TypedDict):
    mode: str  # off | block | allow
    list: list[str]
    source: str  # global | site | none
    stale: bool


def _codes(codes: Iterable[str]) -> list[str]:
    return sorted({c.upper() for c in codes})


def global_rule(cfg: Config) -> tuple[str, list[str]]:
    """(mode, codes) of the global rule; ("off", []) when it is off or has no codes."""
    codes = _codes(cfg.countries.list)
    if cfg.countries.mode not in ("block", "allow") or not codes:
        return "off", []
    return cfg.countries.mode, codes


def change_base(cfg: Config) -> str:
    """The mode that 'changes' are expressed in right now: block (also when the global rule is off) or allow."""
    global_mode, _ = global_rule(cfg)
    return "allow" if global_mode == "allow" else "block"


def _off(source: str = "site") -> Effective:
    return {"mode": "off", "list": [], "source": source, "stale": False}


def effective(cfg: Config, site: str) -> Effective:
    """The country rule that applies to a site."""
    global_mode, global_codes = global_rule(cfg)
    inherit: Effective = {
        "mode": global_mode,
        "list": global_codes,
        "source": "global" if global_mode != "off" else "none",
        "stale": False,
    }
    setting = cfg.countries.sites.get(site)
    if setting is None or setting.setting == "default":
        return inherit
    if setting.setting == "off":
        return _off()
    if setting.setting == "own":
        codes = _codes(setting.own_list)
        if not codes:
            return _off()
        return {"mode": setting.own_mode, "list": codes, "source": "site", "stale": False}
    # changes
    if setting.base_mode != change_base(cfg):
        return {**inherit, "stale": True}
    codes = sorted((set(global_codes) | set(_codes(setting.add))) - set(_codes(setting.remove)))
    if not codes:
        return _off()
    return {"mode": setting.base_mode, "list": codes, "source": "site", "stale": False}


def watched(cfg: Config) -> tuple[set[str], set[str]]:
    """(countries some rule allows only, countries some rule blocks): the global rule and every site's rule - the
    countries whose networks the generated rules use (a country can be in both). The country database update checks
    these countries (lists.geo_problem)."""
    allow: set[str] = set()
    block: set[str] = set()
    rules = [global_rule(cfg)]
    for site in set(cfg.sites) | set(cfg.countries.sites):
        rule = effective(cfg, site)
        rules.append((rule["mode"], rule["list"]))
    for mode, codes in rules:
        if mode == "allow":
            allow.update(codes)
        elif mode == "block":
            block.update(codes)
    return allow, block


def site_overrides(cfg: Config, sites: Iterable[str]) -> dict[str, Effective]:
    """{site: effective} for the sites whose effective rule differs from the global rule."""
    global_mode, global_codes = global_rule(cfg)
    out = {}
    for name in sorted(sites):
        rule = effective(cfg, name)
        if (rule["mode"], rule["list"]) != (global_mode, global_codes):
            out[name] = rule
    return out
