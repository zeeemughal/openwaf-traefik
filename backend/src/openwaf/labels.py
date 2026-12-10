# SPDX-License-Identifier: Apache-2.0
"""Per-app settings from Traefik / Docker labels, as the backend sees them through the Traefik API.

The plugin options mode, paranoia, excludeRules, failOpen and skipStaticFiles of OpenWAF middleware instances are
per-app settings. This module works out, for one router's middleware chain, what the plugin does with them (which
instance inspects, whose settings reach the engine) and what the engine rules let through (openwaf.yml `labels:`),
the same way the plugin and the generated rules decide. Used by `openwaf sites` (CLI, MCP, REST API) - read-only.
"""

from __future__ import annotations

import re
from typing import Any, TypedDict

from . import enginekey
from .config import Labels

NO_KEY = (
    "no engine key: the engine ignores per-app settings that relax protection - run `openwaf labels key` in the "
    "backend and set the key as engineKey on the inspecting middleware"
)


class Settings(TypedDict, total=False):
    mode: str
    paranoia: int
    exclude_rules: list[str]
    fail_open: bool
    skip_static_files: bool


class Ignored(TypedDict):
    setting: str
    value: Any
    reason: str
    # why, for code (reasons are for people): "order" (inspected earlier in the chain), "chain" (nothing inspects),
    # "policy" (openwaf.yml labels:), "note" (applies only partly), "key" (needs the right engine key)
    kind: str


class ChainLabels(TypedDict):
    inspected_by: str  # the OpenWAF middleware that asks the engine ("" = none: requests are not inspected)
    settings_from: list[str]  # middlewares whose per-app settings reach the engine
    requested: Settings  # what those middlewares ask for
    applied: Settings  # what the engine rules / the plugin apply within openwaf.yml `labels:`
    ignored: list[Ignored]


def _option(options: dict[str, Any], name: str) -> Any:
    lowered = name.lower()
    for key, value in options.items():
        if str(key).lower() == lowered:
            return value
    return None


def _bool(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "on", "yes")


def settings_of(options: dict[str, Any]) -> Settings:
    """Per-app settings of one middleware's plugin options (Traefik reports label values as strings)."""
    out: Settings = {}
    mode = str(_option(options, "mode") or "").strip().lower()
    if mode:
        out["mode"] = "monitor" if mode == "detect" else mode
    try:
        paranoia = int(str(_option(options, "paranoia") or 0))
    except ValueError:
        paranoia = 0
    if paranoia:
        out["paranoia"] = paranoia
    exclude = _option(options, "excludeRules")
    items = exclude if isinstance(exclude, list) else [exclude] if exclude else []
    refs = [ref for item in items for ref in re.split(r"[\s,]+", str(item)) if ref]
    if refs:
        out["exclude_rules"] = refs
    if _bool(_option(options, "failOpen")):
        out["fail_open"] = True
    if _bool(_option(options, "skipStaticFiles")):
        out["skip_static_files"] = True
    return out


def key_problem(options: dict[str, Any], name: str, key_sha1: str | None) -> str:
    """Why the engine would ignore per-app settings from the inspecting middleware `name` ("" = the key is right).
    key_sha1: the backend's engine key digest ("" = none; None = not checked). Never returns the key."""
    if key_sha1 is None:
        return ""
    if not key_sha1:
        return NO_KEY
    sent = str(_option(options, "engineKey") or "")
    if not sent:
        return (
            f"{name} has no engineKey: the engine ignores per-app settings that relax protection "
            "(`openwaf labels key` prints the key)"
        )
    if enginekey.digest(sent) != key_sha1:
        return (
            f"the engineKey of {name} is not the backend's engine key (rotated?): per-app settings that relax "
            "protection are ignored"
        )
    return ""


def analyse(
    chain: list[str], middlewares: dict[str, dict[str, Any]], policy: Labels, key_sha1: str | None = None
) -> ChainLabels | None:
    """What happens to the per-app settings on a router whose middleware chain is `chain` (None: no OpenWAF
    middleware on it). Mirrors the plugin: settingsOnly instances before the first inspecting instance contribute
    settings (later ones win); the first inspecting instance inspects with its own settings overlaid by them;
    every later instance is skipped. With `key_sha1` (the backend's engine key digest, "" = none), settings the
    engine would ignore because the inspecting middleware lacks the right engineKey are reported as ignored.
    plugin/testdata/label-chains.json holds cases both this function and the plugin's tests run."""
    present = [name for name in chain if name in middlewares]
    if not present:
        return None
    out: ChainLabels = {"inspected_by": "", "settings_from": [], "requested": {}, "applied": {}, "ignored": []}
    pending: list[str] = []
    for name in present:
        options = middlewares[name]
        own = settings_of(options)
        if out["inspected_by"]:
            if own:
                out["ignored"].append(
                    {
                        "setting": name,
                        "value": dict(own),
                        "reason": f"request already inspected by {out['inspected_by']} (earlier in the chain, e.g. "
                        "the entrypoint): set this app's settings in openwaf.yml `sites:` or use a settingsOnly "
                        "instance before an inspecting one",
                        "kind": "order",
                    }
                )
            continue
        if _bool(_option(options, "settingsOnly")):
            if own:
                pending.append(name)
            continue
        out["inspected_by"] = name
        merged: Settings = {**own}
        relaxed_by_settings: set[str] = set()
        for source in pending:
            later = settings_of(middlewares[source])
            for key, value in later.items():
                merged[key] = value  # type: ignore[literal-required]
                if key in ("fail_open", "skip_static_files") and not own.get(key):
                    relaxed_by_settings.add(key)
        out["settings_from"] = [*pending, *([name] if own else [])]
        out["requested"] = merged
        problem = key_problem(options, name, key_sha1)
        out["applied"], ignored = _apply_policy(merged, relaxed_by_settings, policy)
        if problem and policy.allowed and not policy.stricter_only:
            # without the right key only what tightens protection applies (as with stricter_only): what the key
            # would add is reported as a key problem; everything else keeps its own reason
            strict, strict_ignored = _apply_policy(merged, relaxed_by_settings, Labels(stricter_only=True))
            lost: list[Ignored] = [
                {"setting": key, "value": value, "reason": problem, "kind": "key"}
                for key, value in out["applied"].items()
                if strict.get(key) != value
            ]
            notes = [item for item in strict_ignored if item["kind"] == "note"]
            out["applied"], ignored = strict, [*lost, *ignored, *notes]
        out["ignored"] = ignored
    if not out["inspected_by"] and pending:
        out["settings_from"] = pending
        out["ignored"].append(
            {
                "setting": ", ".join(pending),
                "value": None,
                "reason": "no inspecting OpenWAF middleware after the settingsOnly instance: requests on this router "
                "are not inspected",
                "kind": "chain",
            }
        )
    return out


def _apply_policy(requested: Settings, from_settings: set[str], policy: Labels) -> tuple[Settings, list[Ignored]]:
    """Split requested settings into applied / ignored, like the generated engine rules and the plugin do."""
    applied: Settings = {}
    ignored: list[Ignored] = []

    def ignore(setting: str, value: Any, reason: str, kind: str = "policy") -> None:
        ignored.append({"setting": setting, "value": value, "reason": reason, "kind": kind})

    for key in ("fail_open", "skip_static_files"):  # plugin-side: an inspecting instance's own options always apply
        if requested.get(key):
            if key in from_settings and (not policy.allowed or policy.stricter_only):
                ignore(key, True, "relaxes protection: needs labels.allowed and labels.stricter_only: false")
            else:
                applied[key] = True
    engine_side = {k: v for k, v in requested.items() if k in ("mode", "paranoia", "exclude_rules")}
    if not policy.allowed:
        for key, value in engine_side.items():
            ignore(key, value, "labels.allowed is false")
        return applied, ignored
    mode = requested.get("mode")
    if mode:
        if mode == "block" or not policy.stricter_only:
            applied["mode"] = mode
        else:
            ignore("mode", mode, "labels.stricter_only: only block")
    paranoia = requested.get("paranoia")
    if paranoia:
        if policy.stricter_only and paranoia == 1:
            ignore("paranoia", paranoia, "labels.stricter_only: only a higher level")
        else:
            applied["paranoia"] = paranoia
            if policy.stricter_only:  # the engine rule raises the level only
                ignore(
                    "paranoia", paranoia, "labels.stricter_only: applies only where the site's level is lower", "note"
                )
    refs = requested.get("exclude_rules") or []
    if refs and policy.stricter_only:
        ignore("exclude_rules", refs, "labels.stricter_only: no exclusions")
    elif refs:
        allowed = [ref for ref in refs if ref in policy.exclude_rules]
        if allowed:
            applied["exclude_rules"] = allowed
        rest = [ref for ref in refs if ref not in policy.exclude_rules]
        if rest:
            ignore("exclude_rules", rest, "not listed in labels.exclude_rules")
    return applied, ignored


def effective_mode(config_mode: str, applied: Settings) -> str:
    """The mode a host is in, given its configured mode and the applied label mode (sites switched off in
    openwaf.yml stay off: that rule runs before the label rules)."""
    label = applied.get("mode", "")
    if not label or config_mode == "off":
        return config_mode
    return label
