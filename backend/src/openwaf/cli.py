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

from . import __version__
from . import config as configmod
from .choices import (
    DEFAULT_AUDIT_ENTRIES,
    DEFAULT_LOG_LIMIT,
    GLOBAL_MODES,
    IP_LISTS,
    IP_OPS,
    LOG_ACTIONS,
    MATCH_TYPES,
    MAX_LOG_LIMIT,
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


def format_event(event: dict[str, Any]) -> str:
    return (
        f"{event['time']}  {event['action']:<9} {event['status']:>3}  {event['site'] or '-':<24} {event['ip']:<15} "
        f"{event['method']} {event['uri'][:60]}  [{event['rule_id']}] {event['category']} {event['unique_id']}"
    )


def render_status(status: dict[str, Any]) -> str:
    engine = status["engine"]
    lines = [f"engine:     {engine.get('result')} ({str(engine.get('message', ''))[:120]})"]
    if status.get("config_error"):
        warnings = [f"WARNING:    {warning}" for warning in status.get("warnings") or []]
        return "\n".join([*lines, "config:     INVALID", status["config_error"], *warnings])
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
    lines.append(f"logs:       {collected['events']} events, {collected.get('blocked_24h', 0)} blocked in 24 h")
    lines += [f"WARNING:    {warning}" for warning in status.get("warnings") or []]
    return "\n".join(lines)


def render_sites(result: dict[str, Any]) -> str:
    lines = [f"global mode: {result['global_mode']}", "configured:"]
    for host, site in sorted(result["configured"].items()):
        extra = "".join(f" {key}={value}" for key, value in site.items() if key != "mode" and value)
        lines.append(f"  {host:<32} {site['mode']}{extra}")
    lines.append(f"discovered from Traefik ({result['discovery']}):")
    for found in result["discovered"]:
        lines.append(
            f"  {found['host']:<32} {found['mode']:<8} router={found['router']} "
            f"entrypoints={','.join(found['entrypoints'])}"
        )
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
    result = service.exclusion_remove(args.index, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"exclusion #{args.index} removed")


def cmd_custom_show(service: Service, args: argparse.Namespace) -> int:
    print(service.load().custom_rules, end="")
    return 0


def cmd_custom_set(service: Service, args: argparse.Namespace) -> int:
    text = _read_text(args.file)
    result = service.custom_rules_set(text, apply_now=not args.no_apply)
    return _changed(dict(result), args, f"custom rules set ({len(text)} bytes)")


def cmd_logs(service: Service, args: argparse.Namespace) -> int:
    filters = {"site": args.site or "", "ip": args.ip or "", "action": args.action, "rule_id": args.rule or ""}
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
    emit(service.lists_update(args.names or None, args.force))
    return 0


def cmd_lists_status(service: Service, args: argparse.Namespace) -> int:
    summary = service.lists.summary()
    if args.json:
        emit(summary)
        return 0
    for name, item in summary.items():
        info = item.get("source_info") or {}
        state = "available" if item.get("available") else "not downloaded"
        error = f" (last error: {item['error']})" if item.get("error") else ""
        print(
            f"{name:<11} {state}{error} - {info.get('title', '')}; {info.get('credit', '')}, {info.get('license', '')}"
        )
    return 0


def cmd_test(service: Service, args: argparse.Namespace) -> int:
    result = service.canary(args.url or "", args.host or "")
    if args.json:
        emit(result)
    else:
        print("PASS: " + result["message"])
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

    site = build.group("site", "per-site settings (by host)")
    site_set = _sub(site, "set", "set mode / paranoia / threshold for a host", cmd_site_set, no_apply=True)
    site_set.add_argument("host")
    site_set.add_argument("--mode", choices=SITE_MODES)
    site_set.add_argument("--paranoia", type=int, choices=[0, 1, 2, 3, 4], help="0 = inherit")
    site_set.add_argument("--threshold", type=int, help="inbound anomaly threshold, 0 = inherit")
    _sub(
        site, "remove", "remove a host's settings (it follows the global settings)", cmd_site_remove, True
    ).add_argument("host")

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
    _sub(exclusion, "del", "remove exclusion number N", cmd_exclusion_del, no_apply=True).add_argument(
        "index", type=int
    )

    custom = build.group("custom-rules", "custom ModSecurity rules")
    _sub(custom, "show", "print the custom rules", cmd_custom_show)
    _sub(custom, "set", "replace the custom rules with FILE (- = stdin)", cmd_custom_set, no_apply=True).add_argument(
        "file"
    )

    logs = build.command("logs", "WAF events (collected from the engine's audit log)", cmd_logs)
    logs.add_argument("--tail", action="store_true", help="keep following new events")
    logs.add_argument("--site", help="host")
    logs.add_argument("--ip")
    logs.add_argument("--rule", help="rule id")
    logs.add_argument(
        "--action", default="attacks", choices=LOG_ACTIONS, help="attacks = blocked + monitored + counted"
    )
    logs.add_argument("--hours", type=float, default=0, help="only the last N hours (0 = all)")
    logs.add_argument("--limit", type=int, default=DEFAULT_LOG_LIMIT, help=f"max events (up to {MAX_LOG_LIMIT})")

    build.command("explain", "explain an event (unique id or number) or an IP address", cmd_explain).add_argument("key")

    lists_group = build.group("lists", "country / Tor / VPN / datacenter / crawler / iCloud relay lists")
    _sub(lists_group, "update", "download lists (default: the ones the config uses)", cmd_lists_update).add_argument(
        "names", nargs="*", help="geo, tor, vpn, datacenter, crawlers, relay"
    )
    lists_group.choices["update"].add_argument("--force", action="store_true")
    _sub(lists_group, "status", "list state, sources and credits", cmd_lists_status)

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
    service = Service(interface="cli", actor=os.environ.get("USER", ""))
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
