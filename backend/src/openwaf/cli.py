# SPDX-License-Identifier: Apache-2.0
"""`openwaf` command line. Every command works on the same core (service.Service) as the MCP server and the REST API.

Exit codes: 0 ok, 1 operation failed (e.g. the engine rejected the rules - previous rules restored), 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from typing import Any

import yaml

from . import __version__
from . import config as configmod
from .choices import (
    DEFAULT_AUDIT_ENTRIES,
    DEFAULT_LOG_LIMIT,
    GLOBAL_MODES,
    IP_LISTS,
    IP_OPS,
    LOG_ACTIONS,
    LOG_NETWORKS,
    MATCH_TYPES,
    MAX_ARGS,
    MAX_BODY_BYTES,
    MAX_LOG_LIMIT,
    RATE_ACTIONS,
    RATE_PRESETS,
    RATE_WINDOWS,
    SITE_MODES,
)
from .config import ConfigError
from .generator import GenerateError
from .service import OpError, Service
from .settings import configure_logging

TAIL_INTERVAL = 2.0  # seconds between polls for `logs --tail`
TAIL_BATCH = 200

Handler = Callable[[Service, argparse.Namespace], int]


def emit(value: Any) -> None:
    """Print a value as indented JSON."""
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def event_answer(event: dict[str, Any]) -> str:
    """The status column: the engine's answer, except "pass" for a request the engine let through to the app (not
    blocked, status below 400) - the app's own answer is never seen by the engine (the stored status is then the
    engine's "allowed", 200). A non-blocked 4xx (e.g. 408: the body never arrived) keeps its number."""
    passed = event["action"] != "blocked" and int(event["status"] or 0) < 400
    return "pass" if passed else str(event["status"])


def format_event(event: dict[str, Any]) -> str:
    tags = event.get("tags") or []
    context = f" ({', '.join(tags)})" if tags else ""  # network / country / list rules the request also hit
    return (
        f"{event['time']}  {event['action']:<9} {event_answer(event):>4}  {event['site'] or '-':<24} {event['ip']:<15} "
        f"{event['method']} {event['uri'][:60]}  [{event['rule_id']}] {event['category']}{context} "
        f"{event['unique_id']}"
    )


def render_status(status: dict[str, Any]) -> str:
    engine = status["engine"]
    lines = [f"engine:     {engine.get('result')} ({str(engine.get('message', ''))[:120]})"]
    if status.get("config_error"):
        warnings = [f"WARNING:    {warning}" for warning in status.get("warnings") or []]
        update = ["update:     " + render_update(status["update"])] if status.get("update") else []
        return "\n".join([*lines, "config:     INVALID", status["config_error"], *update, *warnings])
    lines.append(
        f"config:     {status['config_file']}  mode={status['mode']} paranoia={status['paranoia']} "
        f"threshold={status['inbound_threshold']}"
    )
    lines.append(
        f"rules:      {'in sync with config' if status.get('rules_in_sync') else 'NOT in sync - run `openwaf apply`'}"
    )
    lines += [f"site:       {host}: {mode}" for host, mode in sorted(status["sites"].items())]
    counts = status["counts"]
    lines.append(
        f"lists:      allow={counts['ip_allow']} block={counts['ip_block']} exclusions={counts['exclusions']} "
        f"access_rules={counts['access_rules']} url_allow={counts['url_allow']} "
        f"custom_rules={'yes' if counts['custom_rules'] else 'no'}"
    )
    collected = status["collector"]
    lines += render_limits(status.get("limits") or {}, header="limits:     ")
    lines.append(f"logs:       {collected['events']} events, {collected.get('blocked_24h', 0)} blocked in 24 h")
    lines.append("lists:      " + render_lists_auto(status.get("lists_auto") or {}))
    if status.get("update"):
        lines.append("update:     " + render_update(status["update"]))
    if not status.get("engine_key"):
        lines.append("engine key: MISSING - the engine refuses every request (`openwaf apply` creates it)")
    elif status.get("engine_key_rotation"):
        until = _when(status["engine_key_rotation"].get("previous_until"))
        lines.append(f"engine key: set; rotation in progress - the previous key is accepted until {until}")
    else:
        lines.append("engine key: set")
    auth = status.get("engine_auth")
    if auth:
        lines.append({"enforced": "engine auth: enforced", "unknown": "engine auth: UNKNOWN (engine unreachable)"}.get(
            auth, "engine auth: NOT ENFORCED (see WARNING)"))  # fmt: skip
    lines += [f"WARNING:    {warning}" for warning in status.get("warnings") or []]
    return "\n".join(lines)


def size(value: int) -> str:
    """Bytes for people: 131072 -> 128 KiB."""
    for unit, factor in (("MiB", 1048576), ("KiB", 1024)):
        if value >= factor and value % factor == 0:
            return f"{value // factor} {unit}"
    return f"{value} bytes"


def render_limits(limits: dict[str, Any], header: str = "") -> list[str]:
    """Request body limits (Service.limits / status["limits"])."""
    if not limits:
        return []
    ceil = limits["ceilings"]
    indent = " " * len(header)
    lines = [
        f"{header}body {size(limits['body_bytes'])}, {limits['args']} fields (engine ceilings: "
        f"{size(ceil['body_bytes'])}, {ceil['args']} fields)"
    ]
    for host, site in limits.get("sites", {}).items():
        origin = site.get("from") or {}
        note = ", ".join(f"{name} from {where}" for name, where in origin.items() if where != "site")
        lines.append(f"{indent}{host}: body {size(site['body_bytes'])}, {site['args']} fields"
                     + (f" ({note})" if note else ""))  # fmt: skip
        for rule in site.get("paths", []):
            parts = []
            if rule["body_bytes"]:
                parts.append(f"body {size(rule['body_bytes'])}")
            if rule["args"]:
                parts.append(f"{rule['args']} fields")
            lines.append(f"{indent}  {rule['path']} ({rule['match']}): {', '.join(parts)}")
    return lines


def parse_size(text: str) -> int:
    """argparse type for sizes: bytes, or with a k / m suffix (KiB / MiB): 64k = 65536."""
    value = text.strip().lower().removesuffix("ib").removesuffix("b")
    factor = {"k": 1024, "m": 1048576}.get(value[-1:], 1)
    try:
        number = int(value[:-1] if factor > 1 else value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid size {text!r} (e.g. 65536, 64k, 1m)") from None
    return number * factor


def _when(timestamp: Any) -> str:
    try:
        stamp = int(float(timestamp or 0))
    except (TypeError, ValueError):  # a damaged state file
        return "unknown"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp)) if stamp else "never"


def render_lists_auto(auto: dict[str, Any]) -> str:
    if not auto.get("enabled"):
        return "automatic updates off (OPENWAF_LISTS_UPDATE_INTERVAL=0)"
    text = f"automatic updates every {auto['interval'] / 3600:g} h, last {_when(auto.get('last_run'))}"
    if auto.get("last_run"):
        text += " ok" if auto.get("ok") else f" ERROR: {str(auto.get('error', ''))[:160]}"
        if auto.get("changed") and isinstance(auto["changed"], list):
            text += f" (changed: {', '.join(map(str, auto['changed']))})"
    if auto.get("next_run"):
        text += f", next {_when(auto['next_run'])}"
    return text


def render_update(update: dict[str, Any]) -> str:
    """The update notice line: off, not checked yet, a newer release, up to date, or could not check."""
    if update.get("reason") == "config_invalid":
        return "check skipped: openwaf.yml invalid"
    if not update.get("enabled"):
        return "check off (update_check: false in openwaf.yml)"
    current = update.get("current") or "unknown"
    if update.get("update_available"):
        text = f"OpenWAF {update['latest']} is available (you run {current}) - release notes {update['release_url']}"
        if update.get("upgrade_command"):
            text += f"; upgrade on the host: {update['upgrade_command']}"
    elif not update.get("checked_at"):
        return f"not checked yet (you run {current}; `openwaf serve` checks once a day, `openwaf update-check` now)"
    elif update.get("latest") and update.get("note"):
        text = f"latest release {update['latest']} ({update['note']})"
    elif update.get("latest"):
        text = f"up to date (you run {current}, latest release {update['latest']})"
    else:
        text = f"latest release unknown (you run {current})"
    if not update.get("ok"):
        text += f"; could not check {_when(update.get('checked_at'))}: {str(update.get('error', ''))[:160]}"
    else:
        text += f", checked {_when(update.get('checked_at'))}"
    return text


def _setting_text(settings: dict[str, Any]) -> str:
    return " ".join(f"{k}={','.join(v) if isinstance(v, list) else v}" for k, v in settings.items())


def render_labels(labels: dict[str, Any], indent: str = "    ") -> list[str]:
    """A router's per-app settings (its settingsOnly instances): applied, ignored and why."""
    lines = []
    if labels.get("settings_from") and labels.get("inspected_by"):
        settings = _setting_text(labels.get("applied") or {})
        lines.append(f"{indent}labels from {', '.join(labels['settings_from'])}: applied {settings or '-'}")
    for item in labels.get("ignored") or []:
        lines.append(f"{indent}labels: ignored {item['setting']}={item['value']}: {item['reason']}")
    return lines


def render_host_mode(site: dict[str, Any]) -> str:
    """`block`, `mixed (block 1, monitor 1)`, `none`."""
    modes = site.get("modes") or {}
    if site["mode"] == "mixed":
        return "mixed (" + ", ".join(f"{mode} {count}" for mode, count in sorted(modes.items())) + ")"
    return str(site["mode"])


def render_inspection(site: dict[str, Any]) -> str:
    count = len(site["routers"])
    routers = f"{count} router{'s' if count != 1 else ''}"
    if site["inspected"] == "yes":
        return f"{routers}, all inspected"
    if site["inspected"] == "no":
        return f"{routers}, NOT INSPECTED"
    if site["inspected"] == "unknown":
        return f"{routers}, inspection UNKNOWN (OpenWAF middlewares not readable)"
    names = [*site.get("uninspected_routers", [])]
    names += [f"{c['router']} ({c['entrypoint']}: {c['reason']})" for c in site.get("uninspected_catch_all") or []]
    return f"{routers}, PARTIAL: not inspected: {', '.join(names)}"


def render_router(router: dict[str, Any], indent: str = "    ") -> str:
    if router.get("inspected") is None:
        state = "inspection unknown"
    else:
        state = router["mode"] if router.get("inspected") else "NOT INSPECTED"
    by = f" by {router['inspected_by']}" if router.get("inspected_by") else ""
    status = router.get("status") or "?"
    return (
        f"{indent}router {router['name']} entrypoints={','.join(router.get('entrypoints') or [])} "
        f"status={status}: {state}{by}"
    )


def render_middleware(name: str, info: dict[str, Any]) -> str:
    used = f"{info.get('routers', 0)} router{'s' if info.get('routers', 0) != 1 else ''}"
    if info.get("settings_only"):
        return f"  {name}: settingsOnly {_setting_text(info.get('settings') or {}) or '-'} ({used})"
    options = [f"failOpen={str(bool(info.get('fail_open'))).lower()}"]
    options += [
        f"{option}={info[key]}"
        for key, option in (
            ("error_status", "errorStatus"),
            ("timeout_millis", "timeoutMillis"),
            ("max_body_bytes", "maxBodyBytes"),
        )
        if key in info
    ]
    if info.get("skip_static_files"):
        options.append("skipStaticFiles=true")
    own = {k: v for k, v in (info.get("settings") or {}).items() if k not in ("fail_open", "skip_static_files")}
    if own:
        options.append(_setting_text(own))
    if info.get("inline_engine_key"):
        options.append("INLINE engineKey (refused)")
    elif not info.get("engine_key_file"):
        options.append("NO engineKeyFile")
    return f"  {name}: inspects {' '.join(options)} ({used})"


def render_sites(result: dict[str, Any]) -> str:
    lines = [f"global mode: {result['global_mode']}", "configured:"]
    for host, site in sorted(result["configured"].items()):
        extra = "".join(f" {key}={value}" for key, value in site.items() if key != "mode" and value)
        lines.append(f"  {host:<32} {site['mode']}{extra}")
    lines.append(f"discovered from Traefik ({result['discovery']}):")
    for site in result["discovered"]:
        auto = " (auto domain)" if site.get("auto_domain") else ""
        lines.append(f"  {site['host']:<32} {render_host_mode(site):<8} {render_inspection(site)}{auto}")
        for router in site["routers"]:
            lines.append(render_router(router))
            lines += render_labels(router.get("labels") or {}, indent="      ")
    unhosted = result.get("unhosted_routers") or []
    if unhosted:
        lines.append("routers without a fixed host (they can take requests for any host on their entrypoints):")
        for router in unhosted:
            kind = "Traefik internal" if router.get("internal") else router.get("kind", "")
            lines.append(render_router(router, indent="  ") + f" [{kind}] rule={router.get('rule') or '-'}")
            lines += render_labels(router.get("labels") or {}, indent="    ")
    tcp = result.get("tcp_routers") or []
    if tcp:
        lines.append("TCP routers (not inspected by OpenWAF: the plugin sees HTTP only):")
        lines += [
            f"  {r['name']} entrypoints={','.join(r.get('entrypoints') or [])} status={r.get('status') or '?'} "
            f"rule={r.get('rule') or '-'}"
            for r in tcp
        ]
    middlewares = result.get("middlewares") or {}
    if middlewares:
        lines.append("OpenWAF middlewares in Traefik (their own options, for every router they are on):")
        for name, info in sorted(middlewares.items()):
            lines.append(render_middleware(name, info))
            lines += [
                f"    ignored {item['setting']}={item['value']}: {item['reason']}" for item in info.get("ignored") or []
            ]
    policy = result.get("labels_policy") or {}
    if policy:
        lines.append(
            f"labels policy: allowed={policy.get('allowed')} stricter_only={policy.get('stricter_only')} "
            f"exclude_rules={','.join(policy.get('exclude_rules') or []) or '-'}"
        )
    return "\n".join(lines)


def _settings_text(settings: dict[str, Any]) -> str:
    return " ".join(f"{key}={value}" for key, value in settings.items())


def render_apps(result: dict[str, Any]) -> str:
    lines = []
    if not result.get("enforced"):
        lines.append("NOTE: " + result.get("note", ""))
    lines.append(f"discovery: {result['discovery']}" + (" (Dokploy detected)" if result.get("dokploy") else ""))
    routes = {r["route"]: r for r in result["routes"]}
    for app in result["apps"]:
        auto = "auto_join" if app["auto_join"] else "anchors only"
        lines.append(f"app {app['name']} ({auto}): {_settings_text(app['settings'])}")
        for key in app["routes"]:
            info = routes.get(key, {})
            flags = " [stale]" if info.get("stale") else ""
            lines.append(f"  {key:<40} {info.get('via', '')}{flags}: {'; '.join(info.get('why') or [])}")
            if info.get("pending"):
                lines.append(
                    f"    pending: the app would loosen {', '.join(info['pending'])} - the route keeps its own value; "
                    f"confirm with: openwaf app confirm {app['name']} {key}"
                )
        for item in app.get("possible_members") or []:
            lines.append(f"  possible member {item['route']} (same backend {item['backend']} right now - never "
                         f"automatic: openwaf app set {app['name']} --route {item['route']})")  # fmt: skip
    plan = result.get("plan") or {}
    if plan.get("hosts"):
        lines.append("where the settings apply (" + str(plan.get("source", "")) + "):")
        for hp in plan["hosts"]:
            if hp.get("ambiguous"):
                lines.append(f"  {hp['host']:<40} ambiguous - every path the strictest ({_settings_text(hp['base'])}): "
                             f"{hp['ambiguous']}")  # fmt: skip
                continue
            for prefix in hp.get("prefixes") or []:
                lines.append(f"  {hp['host'] + (prefix['path'] or '/'):<40} {_settings_text(prefix['settings'])}")
    for info in result.get("conflicts") or []:
        lines.append(
            f"conflict: {info['route']} claimed by {', '.join(info.get('claimants') or [])} - joins none, gets the "
            f"strictest settings ({'; '.join(info.get('why') or [])})"
        )
    for item in result.get("suggestions") or []:
        lines.append(f"suggested app {item['name']}: {', '.join(item['routes'])} ({'; '.join(item['why'])})")
        lines.append(f"  {item['command']}")
    for item in result.get("unsupported") or []:
        lines.append(f"no route (rule is not Host[ || Host] [&& PathPrefix]): {item['router']} {item['rule']}")
    others = [r["route"] for r in result["routes"] if r["status"] == "none"]
    if others:
        lines.append(f"routes in no app ({len(others)}): {', '.join(others)}")
    return "\n".join(lines)


def render_explain(event: dict[str, Any]) -> str:
    lines = [format_event(event), f"request: {event['request'].get('request_line', '')}"]
    for message in event["messages"]:
        lines.append(f"  rule {message['id'] or '-':<8} {message['severity']:<9} {message['msg'][:90]}")
        if message["data"]:
            lines.append(f"           {message['data'][:140]}")
    suggestions = event.get("suggested_exclusions") or []
    if suggestions:
        lines.append("if this request was legitimate (a false positive), the narrowest exclusions that let it through:")
        lines += [f"  {suggestion['command']}" for suggestion in suggestions]
    return "\n".join(lines)


def _changed(result: dict[str, Any], args: argparse.Namespace, text: str) -> int:
    if args.json:
        emit(result)
    else:
        outcome = result.get("apply")
        print(text + (f" - rules {outcome['result']}" if outcome else " - saved (not applied)"))
        for warning in result.get("warnings") or []:
            print("WARNING: " + warning, file=sys.stderr)
    return 0


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- commands
def cmd_status(service: Service, args: argparse.Namespace) -> int:
    status = service.status()
    if args.json:
        emit(status)
    else:
        print(render_status(dict(status)))
    return 1 if status.get("config_error") else 0


def cmd_validate(service: Service, args: argparse.Namespace) -> int:
    result = service.validate(_read_text(args.file) if args.file else None)
    if args.json:
        emit(result)
    else:
        print("OK - config valid, rules generated and linted: " + ", ".join(sorted(result["files"])))
    return 0


def cmd_apply(service: Service, args: argparse.Namespace) -> int:
    result = service.apply()
    if args.json:
        emit(result)
    else:
        print(f"{result['result']}: {result.get('message') or 'ok'}")
    return 0


def cmd_config(service: Service, args: argparse.Namespace) -> int:
    if args.json:
        emit(service.show_config())
    else:
        print(configmod.dumps(service.load()), end="")
    return 0


def cmd_sites(service: Service, args: argparse.Namespace) -> int:
    result = service.sites()
    if args.json:
        emit(result)
    else:
        print(render_sites(dict(result)))
    return 0


def cmd_app_list(service: Service, args: argparse.Namespace) -> int:
    result = service.apps()
    if args.json:
        emit(result)
    else:
        print(render_apps(dict(result)))
    return 0


def cmd_app_set(service: Service, args: argparse.Namespace) -> int:
    auto_join = None if args.auto_join is None else args.auto_join == "on"
    settings = {"mode": args.mode, "paranoia": args.paranoia, "inbound_threshold": args.threshold,
                "body_bytes": args.body_bytes, "args": args.args}  # fmt: skip
    if not args.route and not args.remove_route and auto_join is None and all(v is None for v in settings.values()):
        print("nothing to change: give --route, --remove-route, --auto-join or a setting", file=sys.stderr)
        return 2
    result = service.app_set(args.name, args.route, args.remove_route, auto_join, apply_now=not args.no_apply,
                             settings=settings, confirm_looser=args.confirm_looser)  # fmt: skip
    change = result["change"]
    for host, moved in (change.get("moved_from_sites") or {}).items():
        print(f"moved the sites: settings of {host} into the app: "
              + ", ".join(f"{k} {v[0]} / {v[1]} -> {v[2]}" for k, v in moved.items()))  # fmt: skip
    return _changed(dict(result), args, f"app {change['app']}: routes {', '.join(change['routes'])}")


def cmd_app_remove(service: Service, args: argparse.Namespace) -> int:
    service.app_remove(args.name, apply_now=not args.no_apply, confirm_looser=args.confirm_looser)
    if args.json:
        emit({"ok": True, "removed": args.name})
    else:
        print(f"app {args.name} removed")
    return 0


def cmd_app_configure(service: Service, args: argparse.Namespace) -> int:
    result = service.app_configure(args.suggestion, args.name or "", apply_now=not args.no_apply,
                                   confirm_looser=args.confirm_looser)  # fmt: skip
    change = result["change"]
    return _changed(dict(result), args, f"app {change['app']} created: routes {', '.join(change['routes'])}")


def cmd_app_confirm(service: Service, args: argparse.Namespace) -> int:
    result = service.app_confirm(args.name, args.route, apply_now=not args.no_apply,
                                 confirm_looser=args.confirm_looser)  # fmt: skip
    return _changed(dict(result), args, f"app {args.name}: {args.route} is now an anchor (takes the app's settings)")


def cmd_site_set(service: Service, args: argparse.Namespace) -> int:
    if args.mode is None and args.paranoia is None and args.threshold is None:
        print("nothing to change: give --mode, --paranoia or --threshold", file=sys.stderr)
        return 2
    result = service.site_set(args.host, args.mode, args.paranoia, args.threshold, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"site {result['change']['site']}: mode={result['change']['mode']}")


def cmd_site_remove(service: Service, args: argparse.Namespace) -> int:
    result = service.site_remove(args.host, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"site {result['change']['removed']}: settings removed")


def cmd_mode_set(service: Service, args: argparse.Namespace) -> int:
    result = service.set_mode(args.mode, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"global mode: {args.mode}")


def cmd_ip(service: Service, args: argparse.Namespace) -> int:
    result = service.ip(args.list, args.op, args.ip, apply_now=not args.no_apply)
    change = result["change"]
    verb = "added to" if args.op == "add" else "removed from"
    return _changed(dict(result), args, f"{change['ip']} {verb} the {args.list} list")


def cmd_exclusion_list(service: Service, args: argparse.Namespace) -> int:
    exclusions = service.show_config()["exclusions"]
    if args.json:
        emit(exclusions)
        return 0
    for index, exclusion in enumerate(exclusions):
        print(
            f"#{index}: rules={','.join(exclusion['rules'])} site={exclusion['site'] or '*'} "
            f"path={exclusion['path'] or '*'} target={exclusion['target'] or '*'} {exclusion['comment']}"
        )
    return 0


def cmd_exclusion_add(service: Service, args: argparse.Namespace) -> int:
    result = service.exclusion_add(
        args.rule, args.site, args.path, args.match, args.target, args.comment, apply_now=not args.no_apply
    )
    return _changed(dict(result), args, f"exclusion #{result['change']['index']} added")


def cmd_exclusion_del(service: Service, args: argparse.Namespace) -> int:
    expected = {"rules": args.rules} if args.rules else None
    result = service.exclusion_remove(args.index, expected, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"exclusion #{args.index} removed")


def cmd_custom_show(service: Service, args: argparse.Namespace) -> int:
    print(service.load().custom_rules, end="")
    return 0


def cmd_custom_set(service: Service, args: argparse.Namespace) -> int:
    text = _read_text(args.file)
    result = service.custom_rules_set(text, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"custom rules set ({len(text)} bytes)")


def cmd_rate_list(service: Service, args: argparse.Namespace) -> int:
    rules = service.rate_list()
    if args.json:
        emit(rules)
        return 0
    for rule in rules:
        scope = " ".join(
            x
            for x in (
                f"site={rule['site']}" if rule["site"] else "",
                f"path={rule['path']} ({rule['match']})" if rule["path"] else "",
                f"methods={','.join(rule['methods'])}" if rule["methods"] else "",
                "static files counted" if rule["count_static"] else "",
            )
            if x
        )
        ban = f" ban {rule['penalty']} s" if rule["penalty"] else ""
        print(
            f"#{rule['index']}: {rule['name']} [{'on' if rule['enabled'] else 'off'}] {rule['limit']} per "
            f"{rule['window']} s -> {rule['action']} {rule['status'] if rule['action'] == 'block' else ''}{ban} "
            f"{scope or 'all requests'}"
        )
    if not rules:
        print("no rate limits", file=sys.stderr)
    return 0


def cmd_rate_add(service: Service, args: argparse.Namespace) -> int:
    rule = {
        "name": args.name,
        "enabled": not args.disabled,
        "site": args.site,
        "path": args.path,
        "match": args.match,
        "methods": args.methods,
        "count_static": args.count_static,
        "limit": args.limit,
        "window": args.window,
        "action": args.action,
        "penalty": args.penalty,
        "status": args.status,
    }
    result = service.rate_add(rule, replace=args.replace, apply_now=not args.no_apply)
    verb = "replaced" if result["change"]["replaced"] else "added"
    return _changed(dict(result), args, f"rate limit {args.name!r} {verb}")


def cmd_rate_preset(service: Service, args: argparse.Namespace) -> int:
    result = service.rate_preset(args.preset, args.site, args.name, replace=args.replace, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"rate limit {result['change']['rule']['name']!r} added")


def cmd_rate_del(service: Service, args: argparse.Namespace) -> int:
    result = service.rate_remove(args.name, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"rate limit {result['change']['removed']['name']!r} removed")


def _on_off(value: str | None) -> bool | None:
    return None if value is None else value == "on"


def cmd_labels_set(service: Service, args: argparse.Namespace) -> int:
    if args.allowed is None and args.stricter_only is None and args.exclude_rules is None:
        print("nothing to change: give --allowed, --stricter-only or --exclude-rules", file=sys.stderr)
        return 2
    result = service.labels_set(
        _on_off(args.allowed), _on_off(args.stricter_only), args.exclude_rules, apply_now=not args.no_apply
    )
    policy = result["change"]
    return _changed(
        dict(result),
        args,
        f"labels: allowed={policy['allowed']} stricter_only={policy['stricter_only']} "
        f"exclude_rules={policy['exclude_rules'] or '-'}",
    )


def cmd_limits_show(service: Service, args: argparse.Namespace) -> int:
    limits = service.limits()
    if args.json:
        emit(limits)
    else:
        print("\n".join(render_limits(limits)))
    return 0


def cmd_limits_set(service: Service, args: argparse.Namespace) -> int:
    if args.body_bytes is None and args.args is None:
        print("nothing to change: give --body-bytes and / or --args", file=sys.stderr)
        return 2
    result = service.limits_set(args.site or "", args.body_bytes, args.args, apply_now=not args.no_apply)
    change = result["change"]
    where = f"site {change['site']}" if change["site"] else "global"
    return _changed(dict(result), args, f"limits ({where}): body_bytes={change['body_bytes']} args={change['args']}")


def cmd_limits_path_add(service: Service, args: argparse.Namespace) -> int:
    if not args.body_bytes and not args.args:
        print("nothing to set: give --body-bytes and / or --args", file=sys.stderr)
        return 2
    result = service.limit_path_add(args.site, args.path, args.match, args.body_bytes or 0, args.args or 0,
                                    args.comment, args.replace, apply_now=not args.no_apply)  # fmt: skip
    change = result["change"]
    return _changed(dict(result), args, f"path limit {change['site']} {change['path']} ({change['match']}) "
                    f"{'replaced' if change['replaced'] else 'added'}")  # fmt: skip


def cmd_limits_path_del(service: Service, args: argparse.Namespace) -> int:
    result = service.limit_path_remove(args.site, args.path, args.match, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"path limit {result['change']['site']} {args.path} removed")


def cmd_key(service: Service, args: argparse.Namespace) -> int:
    """The engine key file: created when missing, replaced with --rotate. Never prints the key (the plugin reads the
    file, option engineKeyFile)."""
    result = service.engine_key(new=bool(getattr(args, "rotate", False) or getattr(args, "new", False)))
    if args.json:
        emit(result)
        return 0
    if result["rotated"]:
        until = time.strftime("%H:%M:%S", time.localtime(result.get("previous_until", 0)))
        print(f"engine key replaced in {result['file']}, rules applied; the previous key stays accepted until "
              f"{until} (OPENWAF_KEY_ROTATION_GRACE; the plugin re-reads the file within seconds), then `openwaf "
              "serve` drops it on its own (without serve: any change that applies after that time)")  # fmt: skip
    elif result["created"]:
        print(f"engine key created in {result['file']}, rules applied")
    else:
        print(f"engine key: {result['file']} (unchanged)")
    print("Traefik reads it with the plugin option engineKeyFile (its path inside the Traefik container); the key "
          "is never printed")  # fmt: skip
    return 0


def cmd_labels_show(service: Service, args: argparse.Namespace) -> int:
    policy = service.show_config()["labels"]
    if args.json:
        emit(policy)
    else:
        print(yaml.safe_dump({"labels": policy}, sort_keys=False), end="")
    return 0


def cmd_logs(service: Service, args: argparse.Namespace) -> int:
    filters = {"site": args.site or "", "ip": args.ip or "", "action": args.action, "rule_id": args.rule or "",
               "category": args.category or "", "network": args.network or ""}  # fmt: skip
    events = service.logs(**filters, hours=args.hours, limit=args.limit)
    if args.json and not args.tail:
        emit(events)
        return 0
    for event in reversed(events):
        print(json.dumps(event, default=str) if args.json else format_event(dict(event)))
    if not args.tail:
        if not events and not args.json:
            print("no events", file=sys.stderr)
        return 0
    last = max([event["id"] for event in events] or [0])
    try:
        while True:
            time.sleep(TAIL_INTERVAL)
            new = [event for event in service.logs(**filters, limit=TAIL_BATCH) if event["id"] > last]
            for event in reversed(new):
                print(json.dumps(event, default=str) if args.json else format_event(dict(event)), flush=True)
                last = max(last, event["id"])
    except KeyboardInterrupt:
        return 0


def cmd_explain(service: Service, args: argparse.Namespace) -> int:
    result = service.explain(args.key)
    if args.json or result["type"] != "event":
        emit(result)
    else:
        print(render_explain(result))
    return 0


def cmd_lists_update(service: Service, args: argparse.Namespace) -> int:
    emit(
        service.lists_update(
            args.names or None, args.force, args.accept_large_change, args.beyond_hard_cap, args.sha256 or ""
        )
    )
    return 0


def cmd_lists_status(service: Service, args: argparse.Namespace) -> int:
    summary = service.lists.summary()
    auto = service.lists_auto_status()
    if args.json:
        emit({**summary, "auto": auto})
        return 0
    for name, item in summary.items():
        info = item.get("source_info") or {}
        state = "available" if item.get("available") else "not downloaded"
        error = f" (last error: {item['error']})" if item.get("error") else ""
        when = f", checked {_when(item['updated'])}" if item.get("updated") else ""
        print(
            f"{name:<11} {state}{when}{error} - {info.get('title', '')}; {info.get('credit', '')}, "
            f"{info.get('license', '')}"
        )
        if item.get("stale_hold"):
            print(f"{'':<11} {item['stale_hold']}")
        held = item.get("refused") if isinstance(item.get("refused"), dict) else None
        if held and held.get("sha256"):  # what an accept is bound to: copy the SHA-256 shown here
            sha = str(held["sha256"])
            print(f"{'':<11} HELD sha256 {sha[:12]} ({sha}): {held.get('problem') or held.get('reason', '')}")
            if held.get("summary"):
                print(f"{'':<11}   changes: {held['summary']}")
            beyond = " --beyond-hard-cap" if held.get("beyond_hard_cap") else ""
            print(f"{'':<11}   accept after review: openwaf lists update {name} --accept-large-change --sha256 {sha}"
                  f"{beyond}")  # fmt: skip
    print("auto:       " + render_lists_auto(auto))
    return 0


def cmd_test(service: Service, args: argparse.Namespace) -> int:
    result = service.canary(args.url or "", args.host or "")
    if args.json:
        emit(result)
    else:
        print("PASS: " + result["message"])
    return 0


def cmd_update_check(service: Service, args: argparse.Namespace) -> int:
    result = service.update_check_now()
    if args.json:
        emit(result)
        return 0
    if result.get("retry_after"):
        print(f"checked less than a minute ago - try again in {result['retry_after']} s; the last check:")
    print("update:     " + render_update(result["update"]))
    return 0


def cmd_audit(service: Service, args: argparse.Namespace) -> int:
    for entry in service.audit_trail(args.n):
        print(json.dumps(entry, ensure_ascii=False, default=str))
    return 0


def cmd_collect(service: Service, args: argparse.Namespace) -> int:
    print(f"stored {service.collect()} events")
    return 0


# The network interfaces are imported only by the commands that run them: importing the MCP SDK, FastAPI and
# uvicorn roughly doubles the start-up time of every other command (measured 0.28 s -> 0.6 s).
def cmd_mcp(service: Service, args: argparse.Namespace) -> int:
    from .mcp_server import run

    run(service.settings, transport=args.transport, host=args.host, port=args.port)
    return 0


def cmd_mcp_check(service: Service, args: argparse.Namespace) -> int:
    from .mcp_check import run

    report = run()
    if args.json:
        emit(report)
    else:
        for check in report["checks"]:
            print(f"{'OK  ' if check['ok'] else 'FAIL'} {check['name']:<7} {check['detail']}")
    return 0 if report["ok"] else 1


def cmd_serve(service: Service, args: argparse.Namespace) -> int:
    from .server import serve

    settings = service.settings
    settings.api_enabled = settings.api_enabled or args.api
    settings.mcp_http_enabled = settings.mcp_http_enabled or args.mcp_http
    if args.host:
        settings.listen_host = settings.mcp_host = args.host
    if args.port:
        settings.listen_port = args.port
    if args.interval:
        settings.collect_interval = args.interval
    return serve(settings)


# ---------------------------------------------------------------- parser
class _Builder:
    def __init__(self, parser: argparse.ArgumentParser) -> None:
        self.sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    @staticmethod
    def common(parser: argparse.ArgumentParser, handler: Handler | None = None, no_apply: bool = False) -> None:
        parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable output")
        if handler:
            parser.set_defaults(handler=handler)
        if no_apply:
            parser.add_argument("--no-apply", action="store_true", help="only save openwaf.yml, do not apply the rules")

    def command(
        self, name: str, help_text: str, handler: Handler | None = None, no_apply: bool = False
    ) -> argparse.ArgumentParser:
        parser = self.sub.add_parser(name, help=help_text, description=help_text)
        self.common(parser, handler, no_apply)
        return parser

    def group(self, name: str, help_text: str) -> argparse._SubParsersAction[argparse.ArgumentParser]:
        parser = self.command(name, help_text)
        return parser.add_subparsers(dest=f"{name}_command", required=True, metavar="SUBCOMMAND")


def _sub(group: argparse._SubParsersAction[argparse.ArgumentParser], name: str, help_text: str, handler: Handler,
         no_apply: bool = False) -> argparse.ArgumentParser:  # fmt: skip
    parser = group.add_parser(name, help=help_text, description=help_text)
    _Builder.common(parser, handler, no_apply)
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="openwaf", description="OpenWAF for Traefik - backend CLI")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    build = _Builder(parser)

    build.command("status", "engine, config, rules and log status", cmd_status)
    build.command(
        "validate", "validate openwaf.yml (or FILE, - = stdin) and the generated rules", cmd_validate
    ).add_argument("file", nargs="?")
    build.command("apply", "generate the rules and load them (previous rules restored on failure)", cmd_apply)
    build.command("config", "print the effective config (all defaults filled in)", cmd_config)
    build.command("sites", "configured sites and hosts discovered from Traefik", cmd_sites)
    build.command(
        "key", "the engine key file Traefik reads (engineKeyFile): created when missing; --rotate replaces it", cmd_key
    ).add_argument("--rotate", action="store_true", help="new key; the previous one stays accepted for a grace period")

    site = build.group("site", "per-site settings (by host)")
    site_set = _sub(site, "set", "set mode / paranoia / threshold for a host", cmd_site_set, no_apply=True)
    site_set.add_argument("host")
    site_set.add_argument("--mode", choices=SITE_MODES)
    site_set.add_argument("--paranoia", type=int, choices=[0, 1, 2, 3, 4], help="0 = inherit")
    site_set.add_argument("--threshold", type=int, help="inbound anomaly threshold, 0 = inherit")
    _sub(
        site, "remove", "remove a host's settings (it follows the global settings)", cmd_site_remove, True
    ).add_argument("host")

    app = build.group("app", "apps: groups of routes (host or host/path) with one configuration")
    _sub(app, "list", "apps, their routes and why each is a member; conflicts and suggested apps", cmd_app_list)
    app_set = _sub(app, "set", "create an app or change its routes / auto_join", cmd_app_set, no_apply=True)
    app_set.add_argument("name")
    app_set.add_argument("--route", action="append", default=[], help="add a route: host or host/path (repeatable)")
    app_set.add_argument("--remove-route", action="append", default=[], help="remove a route (repeatable)")
    app_set.add_argument("--auto-join", choices=["on", "off"], help="add routes on the same backend automatically")
    app_set.add_argument("--mode", choices=SITE_MODES, help="the app's mode (inherit = the global mode)")
    app_set.add_argument("--paranoia", type=int, choices=[0, 1, 2, 3, 4], help="0 = inherit")
    app_set.add_argument("--threshold", type=int, help="inbound anomaly threshold, 0 = inherit")
    app_set.add_argument("--body-bytes", type=parse_size, help="non-file body limit: bytes or 64k / 1m (0 = global)")
    app_set.add_argument("--args", type=int, help="field limit (0 = global)")
    app_set.add_argument("--confirm-looser", action="store_true", help="go ahead although routes get less strict")
    app_remove = _sub(app, "remove", "remove an app (its routes follow their own settings)", cmd_app_remove, True)
    app_remove.add_argument("name")
    app_remove.add_argument("--confirm-looser", action="store_true", help="go ahead although routes get less strict")
    app_configure = _sub(app, "configure", "create a suggested app (all its routes as anchors)", cmd_app_configure,
                         no_apply=True)  # fmt: skip
    app_configure.add_argument("suggestion", help="the suggestion id from `openwaf app list`")
    app_configure.add_argument("--name", help="app name (default: the suggested one)")
    app_configure.add_argument("--confirm-looser", action="store_true", help="go ahead although routes get less strict")
    app_confirm = _sub(app, "confirm", "confirm the app's settings for a route that joined automatically (written "
                       "as an anchor)", cmd_app_confirm, no_apply=True)  # fmt: skip
    app_confirm.add_argument("name")
    app_confirm.add_argument("route", help="host or host/path")
    app_confirm.add_argument("--confirm-looser", action="store_true",
                             help="also when other routes get less strict")  # fmt: skip

    mode = build.group("mode", "global mode")
    _sub(mode, "set", "set the global mode", cmd_mode_set, no_apply=True).add_argument("mode", choices=GLOBAL_MODES)

    ip = build.command("ip", "global IP allow / block lists", cmd_ip, no_apply=True)
    ip.add_argument("list", choices=IP_LISTS)
    ip.add_argument("op", choices=IP_OPS)
    ip.add_argument("ip", help="IP address or CIDR")

    exclusion = build.group("exclusion", "rule exclusions (false positives)")
    _sub(exclusion, "list", "list exclusions", cmd_exclusion_list)
    add = _sub(exclusion, "add", "add an exclusion", cmd_exclusion_add, no_apply=True)
    add.add_argument("--rule", required=True, help="ids / ranges / tag:..., comma separated (942100,941100-941999)")
    add.add_argument("--site", default="")
    add.add_argument("--path", default="")
    add.add_argument("--match", choices=MATCH_TYPES, default="prefix")
    add.add_argument("--target", default="", help="only for this variable, e.g. ARGS:comment")
    add.add_argument("--comment", default="")
    exclusion_del = _sub(exclusion, "del", "remove exclusion number N", cmd_exclusion_del, no_apply=True)
    exclusion_del.add_argument("index", type=int)
    exclusion_del.add_argument(
        "--rules", help="only if exclusion N has exactly these rules (the list may have changed)"
    )

    custom = build.group("custom-rules", "custom ModSecurity rules")
    _sub(custom, "show", "print the custom rules", cmd_custom_show)
    _sub(custom, "set", "replace the custom rules with FILE (- = stdin)", cmd_custom_set, no_apply=True).add_argument(
        "file"
    )

    rate = build.group("rate", "rate limits per client IP (AWS WAF style)")
    _sub(rate, "list", "list the rate limits", cmd_rate_list)
    rate_add = _sub(rate, "add", "add a rate limit (--replace: change the one with that name)", cmd_rate_add, True)
    rate_add.add_argument("--name", required=True)
    rate_add.add_argument("--limit", type=int, required=True, help="requests per window and client IP")
    defaults = configmod.RATE_DEFAULTS
    rate_add.add_argument("--window", type=int, default=defaults["window"], choices=RATE_WINDOWS,
                          help=f"seconds (default {defaults['window']})")  # fmt: skip
    rate_add.add_argument("--site", default=defaults["site"], help="host (default: all sites)")
    rate_add.add_argument("--path", default=defaults["path"])
    rate_add.add_argument("--match", choices=MATCH_TYPES, default=defaults["match"])
    rate_add.add_argument("--methods", default="", help="e.g. POST or GET,POST (default: all)")
    rate_add.add_argument("--count-static", action="store_true", help="also count static files (css, js, images)")
    rate_add.add_argument("--action", choices=RATE_ACTIONS, default=defaults["action"], help="count = log only")
    rate_add.add_argument("--penalty", type=int, default=defaults["penalty"],
                          help="ban seconds once over the limit (block only)")  # fmt: skip
    rate_add.add_argument("--status", type=int, default=defaults["status"])
    rate_add.add_argument("--disabled", action="store_true")
    rate_add.add_argument("--replace", action="store_true")
    preset = _sub(rate, "preset", "add a preset: login (brute force, with a ban) or api", cmd_rate_preset, True)
    preset.add_argument("preset", choices=sorted(RATE_PRESETS))
    preset.add_argument("--site", default="", help="only for this host")
    preset.add_argument("--name", default="")
    preset.add_argument("--replace", action="store_true")
    _sub(rate, "del", "remove a rate limit by name (or number, if no rule has that name)", cmd_rate_del,
         no_apply=True).add_argument("name")  # fmt: skip

    labels = build.group("labels", "what per-app settings from Traefik / Docker labels may do")
    _sub(labels, "show", "print the labels policy (openwaf.yml labels:)", cmd_labels_show)
    labels_key = _sub(labels, "key", "same as `openwaf key` (kept for scripts)", cmd_key)
    labels_key.add_argument("--new", action="store_true", help="same as `openwaf key --rotate`")
    labels_set = _sub(labels, "set", "change the labels policy", cmd_labels_set, no_apply=True)
    labels_set.add_argument("--allowed", choices=["on", "off"], help="off: label settings are ignored")
    labels_set.add_argument("--stricter-only", choices=["on", "off"], help="on: labels may only tighten protection")
    labels_set.add_argument("--exclude-rules", help="rule refs apps may exclude, comma separated ('' = none)")

    limits = build.group("limits", "request body limits: non-file body bytes and fields, global / per site / per path")
    _sub(limits, "show", "effective limits, per site, and the engine ceilings", cmd_limits_show)
    limits_set = _sub(limits, "set", "set the global limits, or a site's with --site", cmd_limits_set, no_apply=True)
    limits_set.add_argument("--site", default="", help="host (default: the global limits)")
    limits_set.add_argument(
        "--body-bytes",
        type=parse_size,
        help=f"non-file body: bytes or 64k / 1m (site: 0 = global; max {MAX_BODY_BYTES})",
    )
    limits_set.add_argument(
        "--args", type=int, help=f"fields: query + body arguments (site: 0 = global; max {MAX_ARGS})"
    )
    path_add = _sub(limits, "path-add", "limits for a path of a site (--replace: change the existing one)",
                    cmd_limits_path_add, no_apply=True)  # fmt: skip
    path_add.add_argument("site", help="host")
    path_add.add_argument("path")
    path_add.add_argument("--match", choices=MATCH_TYPES, default="prefix")
    path_add.add_argument("--body-bytes", type=parse_size, help="non-file body: bytes or 64k / 1m (0 = the site's)")
    path_add.add_argument("--args", type=int, help="fields (0 = the site's)")
    path_add.add_argument("--comment", default="")
    path_add.add_argument("--replace", action="store_true")
    path_del = _sub(limits, "path-del", "remove a site's path limit", cmd_limits_path_del, no_apply=True)
    path_del.add_argument("site", help="host")
    path_del.add_argument("path")
    path_del.add_argument("--match", choices=MATCH_TYPES, help="only the one with this match type")

    logs = build.command("logs", "WAF events (collected from the engine's audit log)", cmd_logs)
    logs.add_argument("--tail", action="store_true", help="keep following new events")
    logs.add_argument("--site", help="host")
    logs.add_argument("--ip")
    logs.add_argument("--rule", help="rule id")
    logs.add_argument(
        "--action", default="attacks", choices=LOG_ACTIONS, help="attacks = blocked + monitored + counted"
    )
    logs.add_argument("--category", help='event category, e.g. "SQL injection" (the attack type)')
    logs.add_argument("--network", choices=LOG_NETWORKS, help="only events from Tor / VPN / datacenter networks")
    logs.add_argument("--hours", type=float, default=0, help="only the last N hours (0 = all)")
    logs.add_argument("--limit", type=int, default=DEFAULT_LOG_LIMIT, help=f"max events (up to {MAX_LOG_LIMIT})")

    build.command("explain", "explain an event (unique id or number) or an IP address", cmd_explain).add_argument("key")

    lists_group = build.group("lists", "country / Tor / VPN / datacenter / crawler / iCloud relay lists")
    _sub(lists_group, "update", "download lists (default: the ones the config uses)", cmd_lists_update).add_argument(
        "names", nargs="*", help="geo, tor, vpn, datacenter, crawlers, relay"
    )
    lists_group.choices["update"].add_argument("--force", action="store_true", help="download even when unchanged")
    lists_group.choices["update"].add_argument(
        "--accept-large-change",
        action="store_true",
        help="apply the named lists although they change a lot (the safety check held them; check them first)",
    )
    lists_group.choices["update"].add_argument(
        "--beyond-hard-cap",
        action="store_true",
        help="with --accept-large-change: also when the held list adds more than the hard limit (four /8s / a /20), "
        "e.g. after a reorganisation of the source - exactly the held list (its SHA-256), entry checks still apply",
    )
    lists_group.choices["update"].add_argument(
        "--sha256",
        metavar="HEX",
        help="with --accept-large-change (required): the SHA-256 of the held list you reviewed (`openwaf lists "
        "status` shows it); nothing is applied if the held list changed since",
    )
    _sub(lists_group, "status", "list state, sources and credits", cmd_lists_status)

    build.command(
        "update-check", "ask GitHub now for the latest OpenWAF release (at most once a minute)", cmd_update_check
    )
    test = build.command("test", "canary: a fake attack through Traefik must be blocked", cmd_test)
    test.add_argument(
        "--url",
        help="Traefik entrypoint, e.g. http://traefik (default OPENWAF_TEST_URL, else OPENWAF_TRAEFIK_API's host)",
    )
    test.add_argument(
        "--host",
        help="Host header of a protected site (default OPENWAF_TEST_HOST, else a discovered / configured site)",
    )
    build.command("audit", "recent changes (audit trail)", cmd_audit).add_argument(
        "-n", type=int, default=DEFAULT_AUDIT_ENTRIES
    )
    build.command("collect", "read new audit log entries into the database now", cmd_collect)

    mcp = build.command("mcp", "run the MCP server (stdio by default)", cmd_mcp)
    mcp.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    mcp.add_argument("--host", default=None, help="HTTP: listen address (default OPENWAF_MCP_HOST / 127.0.0.1)")
    mcp.add_argument("--port", type=int, default=None, help="HTTP: port (default OPENWAF_MCP_PORT / 8081)")
    build.command(
        "mcp-check",
        "start the MCP server over stdio, check tools and annotations, call status + sites (changes nothing)",
        cmd_mcp_check,
    )

    serve = build.command(
        "serve", "background service: log collector; REST API / MCP over HTTP only when enabled", cmd_serve
    )
    serve.add_argument("--api", action="store_true", help="enable the REST API (or OPENWAF_API=on)")
    serve.add_argument("--mcp-http", action="store_true", help="enable MCP over HTTP at /mcp (or OPENWAF_MCP_HTTP=on)")
    serve.add_argument("--host", default=None, help="listen address (default OPENWAF_LISTEN_HOST / 127.0.0.1)")
    serve.add_argument("--port", type=int, default=None, help="REST API port (default OPENWAF_LISTEN_PORT / 8080)")
    serve.add_argument("--interval", type=float, default=None, help="collector interval in seconds")
    return parser


def subcommands(parser: argparse.ArgumentParser | None = None) -> list[str]:
    """Every command path, e.g. ['status', 'site set', ...] (used by the README test)."""
    parser = parser or build_parser()
    out: list[str] = []

    def walk(current: argparse.ArgumentParser, prefix: str) -> None:
        for action in current._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, child in action.choices.items():
                    path = f"{prefix} {name}".strip()
                    if not any(isinstance(a, argparse._SubParsersAction) for a in child._actions):
                        out.append(path)
                    walk(child, path)

    walk(parser, "")
    return out


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        service = Service(interface="cli", actor=os.environ.get("USER", ""))
    except ValueError as error:  # an invalid setting (environment variable)
        print("ERROR: " + str(error), file=sys.stderr)
        return 1
    configure_logging(service.settings.log_level)
    try:
        return int(args.handler(service, args) or 0)
    except OpError as error:
        if args.json:
            emit(error.result)
        else:
            print("ERROR: " + str(error), file=sys.stderr)
            for line in error.result.get("errors") or []:
                print("  " + line, file=sys.stderr)
        return 1
    except ConfigError as error:
        print("ERROR: invalid config:\n  " + "\n  ".join(error.errors), file=sys.stderr)
        return 1
    except (GenerateError, ValueError, OSError) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
