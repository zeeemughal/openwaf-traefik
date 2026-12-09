# SPDX-License-Identifier: Apache-2.0
"""`openwaf` command line. Every command works on the same core as the MCP server and the REST API.

Exit codes: 0 ok, 1 operation failed (e.g. engine rejected the rules - previous rules restored), 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .config import ConfigError
from .generator import GenerateError
from .service import OpError, Service


def _print(obj, as_json):
    if as_json:
        print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))
    elif isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _fmt_event(e):
    return (
        f"{e['time']}  {e['action']:<9} {e['status']:>3}  {e['site'] or '-':<24} {e['ip']:<15} "
        f"{e['method']} {e['uri'][:60]}  [{e['rule_id']}] {e['category']} {e['unique_id'] or ''}"
    )


def cmd_status(svc, a):
    st = svc.status()
    if a.json:
        return _print(st, True)
    eng = st["engine"]
    print(f"engine:     {eng.get('result')} ({eng.get('message', '')[:120]})")
    if st.get("config_error"):
        print("config:     INVALID\n" + st["config_error"])
        return 1
    print(
        f"config:     {st['config_file']}  mode={st['mode']} paranoia={st['paranoia']} threshold={st['inbound_threshold']}"
    )
    print(f"rules:      {'in sync with config' if st.get('rules_in_sync') else 'NOT in sync - run `openwaf apply`'}")
    for h, m in sorted(st["sites"].items()):
        print(f"site:       {h}: {m}")
    c = st["counts"]
    print(
        f"lists:      allow={c['ip_allow']} block={c['ip_block']} exclusions={c['exclusions']} "
        f"access_rules={c['access_rules']} url_allow={c['url_allow']} custom_rules={'yes' if c['custom_rules'] else 'no'}"
    )
    col = st["collector"]
    print(f"logs:       {col['events']} events, {col.get('blocked_24h', 0)} blocked in 24 h")
    return 0


def cmd_validate(svc, a):
    text = None
    if a.file:
        with sys.stdin if a.file == "-" else open(a.file, encoding="utf-8") as f:
            text = f.read()
    r = svc.validate(text)
    if a.json:
        _print(r, True)
    elif r["ok"]:
        print("OK - config valid, rules generated and linted: " + ", ".join(sorted(r["files"])))
    else:
        print("INVALID:\n  " + "\n  ".join(r["errors"]), file=sys.stderr)
    return 0 if r["ok"] else 1


def _change_out(r, a, text):
    if a.json:
        _print(r, True)
    else:
        ap = r.get("apply") or {}
        extra = f" - rules {ap.get('result')}" if ap else " - saved (not applied)"
        print(text + extra)
    return 0


def cmd_apply(svc, a):
    r = svc.apply()
    if a.json:
        _print(r, True)
    else:
        print(f"{r['result']}: {r.get('message') or 'ok'}")
    return 0


def cmd_sites(svc, a):
    r = svc.sites()
    if a.json:
        return _print(r, True)
    print(f"global mode: {r['global_mode']}")
    print("configured:")
    for h, s in sorted(r["configured"].items()):
        extra = "".join(f" {k}={v}" for k, v in s.items() if k != "mode" and v)
        print(f"  {h:<32} {s['mode']}{extra}")
    print(f"discovered from Traefik ({r['discovery']}):")
    for d in r["discovered"]:
        print(f"  {d['host']:<32} {d['mode']:<8} router={d['router']} entrypoints={','.join(d['entrypoints'])}")
    return 0


def cmd_site(svc, a):
    if a.site_cmd == "set":
        if a.mode is None and a.paranoia is None and a.threshold is None:
            print("nothing to change: give --mode, --paranoia or --threshold", file=sys.stderr)
            return 2
        r = svc.site_set(a.host, a.mode, a.paranoia, a.threshold, apply_now=not a.no_apply)
        return _change_out(r, a, f"site {r['change']['site']}: mode={r['change']['mode']}")
    r = svc.site_remove(a.host, apply_now=not a.no_apply)
    return _change_out(r, a, f"site {a.host}: settings removed")


def cmd_mode(svc, a):
    r = svc.set_mode(a.mode, apply_now=not a.no_apply)
    return _change_out(r, a, f"global mode: {a.mode}")


def cmd_ip(svc, a):
    r = svc.ip(a.list, a.op, a.ip, apply_now=not a.no_apply)
    c = r["change"]
    return _change_out(r, a, f"{c['ip']} {'added to' if a.op == 'add' else 'removed from'} the {a.list} list")


def cmd_exclusion(svc, a):
    if a.ex_cmd == "list":
        exs = svc.cfg_dict()["exclusions"]
        if a.json:
            return _print(exs, True)
        for i, e in enumerate(exs):
            print(
                f"#{i}: rules={','.join(e['rules'])} site={e['site'] or '*'} path={e['path'] or '*'} "
                f"target={e['target'] or '*'} {e['comment']}"
            )
        return 0
    if a.ex_cmd == "add":
        r = svc.exclusion_add(a.rule, a.site, a.path, a.match, a.target, a.comment, apply_now=not a.no_apply)
        return _change_out(r, a, f"exclusion #{r['change']['index']} added")
    r = svc.exclusion_remove(a.index, apply_now=not a.no_apply)
    return _change_out(r, a, f"exclusion #{a.index} removed")


def cmd_custom(svc, a):
    if a.cr_cmd == "show":
        print(svc.cfg_dict()["custom_rules"], end="")
        return 0
    with sys.stdin if a.file == "-" else open(a.file, encoding="utf-8") as f:
        text = f.read()
    r = svc.custom_rules_set(text, apply_now=not a.no_apply)
    return _change_out(r, a, f"custom rules set ({len(text)} bytes)")


def cmd_logs(svc, a):
    since = int(time.time()) - int(a.hours * 3600) if a.hours else 0
    rows = svc.logs(site=a.site or "", ip=a.ip or "", action=a.action, rule_id=a.rule or "", since=since, limit=a.limit)
    if a.json and not a.tail:
        return _print(rows, True)
    for e in reversed(rows):
        print(json.dumps(e, default=str) if a.json else _fmt_event(e))
    if not a.tail:
        if not rows and not a.json:
            print("no events", file=sys.stderr)
        return 0
    last = max([e["id"] for e in rows] or [0])
    try:
        while True:
            time.sleep(2)
            new = [
                e
                for e in svc.logs(site=a.site or "", ip=a.ip or "", action=a.action, rule_id=a.rule or "", limit=200)
                if e["id"] > last
            ]
            for e in reversed(new):
                print(json.dumps(e, default=str) if a.json else _fmt_event(e), flush=True)
                last = max(last, e["id"])
    except KeyboardInterrupt:
        return 0


def cmd_explain(svc, a):
    r = svc.explain(a.key)
    if a.json or r["type"] != "event":
        _print(r, True)
        return 0 if r["type"] != "unknown" else 1
    print(_fmt_event(r))
    print(f"request: {r['request'].get('request_line', '')}")
    for m in r["messages"]:
        print(f"  rule {m['id'] or '-':<8} {m['severity']:<9} {m['msg'][:90]}")
        if m["data"]:
            print(f"           {m['data'][:140]}")
    if r["suggested_exclusion"]:
        s = r["suggested_exclusion"]
        print("if this was a false positive, an exclusion could be:")
        cmd = f"  openwaf exclusion add --rule {','.join(s['rules'])} --site {s['site']} --path {s['path']}"
        if s["target"]:
            cmd += f" --target {s['target']}"
        print(cmd)
    return 0


def cmd_lists(svc, a):
    if a.lists_cmd == "status":
        return _print(svc.lists.summary(), True)
    r = svc.lists_update(a.names or None, a.force)
    _print(r, True)
    return 0 if r["ok"] else 1


def cmd_test(svc, a):
    r = svc.canary(a.url or "", a.host or "")
    if a.json:
        _print(r, True)
    else:
        print(("PASS: " if r["ok"] else "FAIL: ") + (r.get("message") or r.get("error", "")))
    return 0 if r["ok"] else 1


def cmd_audit(svc, a):
    rows = svc.audit_trail(a.n)
    for r in rows:
        print(json.dumps(r, ensure_ascii=False, default=str))
    return 0


def cmd_collect(svc, a):
    n = svc.collect()
    print(f"stored {n} events")
    return 0


def cmd_config(svc, a):
    from . import config as cfgmod

    print(cfgmod.dumps(svc.load()), end="")
    return 0


def cmd_mcp(svc, a):
    from .mcp_server import run

    run(transport=a.transport, host=a.host, port=a.port)
    return 0


def cmd_serve(svc, a):
    from .server import serve

    return serve(svc.s, api=a.api, mcp_http=a.mcp_http, host=a.host, port=a.port, interval=a.interval)


def build_parser():
    p = argparse.ArgumentParser(prog="openwaf", description="OpenWAF for Traefik - backend CLI")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        sp = sub.add_parser(name, help=help_)
        sp.set_defaults(fn=fn)
        sp.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable output")
        return sp

    def no_apply(sp):
        sp.add_argument("--no-apply", action="store_true", help="only save openwaf.yml, do not apply the rules")

    add("status", cmd_status, "engine, config, rules and log status")
    sp = add("validate", cmd_validate, "validate openwaf.yml (or FILE / - for stdin) and the generated rules")
    sp.add_argument("file", nargs="?")
    add("apply", cmd_apply, "generate rules, load them into the engine (restores the previous rules on failure)")
    add("config", cmd_config, "print the effective config (all defaults filled in)")
    add("sites", cmd_sites, "configured sites and hosts discovered from Traefik")
    sp = add("site", cmd_site, "per-site settings (by host)")
    ss = sp.add_subparsers(dest="site_cmd", required=True)
    s1 = ss.add_parser("set", help="set mode / paranoia / threshold for a host")
    s1.add_argument("host")
    s1.add_argument("--mode", choices=["monitor", "block", "off", "inherit"])
    s1.add_argument("--paranoia", type=int, choices=[0, 1, 2, 3, 4], help="0 = inherit")
    s1.add_argument("--threshold", type=int, help="inbound anomaly threshold, 0 = inherit")
    no_apply(s1)
    s2 = ss.add_parser("remove", help="remove a host's settings (it inherits the global settings)")
    s2.add_argument("host")
    no_apply(s2)
    sp = add("mode", cmd_mode, "global mode")
    sp.add_argument("set", choices=["set"])
    sp.add_argument("mode", choices=["monitor", "block"])
    no_apply(sp)
    sp = add("ip", cmd_ip, "global IP allow / block lists")
    sp.add_argument("list", choices=["allow", "block"])
    sp.add_argument("op", choices=["add", "del"])
    sp.add_argument("ip", help="IP address or CIDR")
    no_apply(sp)
    sp = add("exclusion", cmd_exclusion, "rule exclusions (false positives)")
    es = sp.add_subparsers(dest="ex_cmd", required=True)
    es.add_parser("list")
    e1 = es.add_parser("add")
    e1.add_argument("--rule", required=True, help="ids / ranges / tag:..., comma separated (942100,941100-941999)")
    e1.add_argument("--site", default="")
    e1.add_argument("--path", default="")
    e1.add_argument("--match", choices=["prefix", "exact", "regex"], default="prefix")
    e1.add_argument("--target", default="", help="only for this variable, e.g. ARGS:comment")
    e1.add_argument("--comment", default="")
    no_apply(e1)
    e2 = es.add_parser("del")
    e2.add_argument("index", type=int)
    no_apply(e2)
    sp = add("custom-rules", cmd_custom, "custom ModSecurity rules")
    cs = sp.add_subparsers(dest="cr_cmd", required=True)
    cs.add_parser("show")
    c1 = cs.add_parser("set", help="replace the custom rules with FILE (- = stdin)")
    c1.add_argument("file")
    no_apply(c1)
    sp = add("logs", cmd_logs, "WAF events (collected from the engine's audit log)")
    sp.add_argument("--tail", action="store_true", help="keep following new events")
    sp.add_argument("--site", help="host")
    sp.add_argument("--ip")
    sp.add_argument("--rule", help="rule id")
    sp.add_argument("--action", default="attacks", choices=["attacks", "blocked", "monitored", "logged", "all"])
    sp.add_argument("--hours", type=float, default=0, help="only the last N hours")
    sp.add_argument("--limit", type=int, default=50)
    sp = add("explain", cmd_explain, "explain an event (unique id or number) or an IP address")
    sp.add_argument("key")
    sp = add("lists", cmd_lists, "country / Tor / VPN / datacenter lists")
    ls = sp.add_subparsers(dest="lists_cmd", required=True)
    l1 = ls.add_parser("update", help="download lists (default: the ones the config uses)")
    l1.add_argument("names", nargs="*", help="geo, tor, vpn, datacenter, crawlers, relay")
    l1.add_argument("--force", action="store_true")
    ls.add_parser("status")
    sp = add("test", cmd_test, "canary: a fake attack through Traefik must be blocked")
    sp.add_argument("--url", help="Traefik entrypoint, e.g. http://traefik (default OPENWAF_TEST_URL)")
    sp.add_argument("--host", help="Host header of a protected site (default OPENWAF_TEST_HOST)")
    sp = add("audit", cmd_audit, "recent changes (audit trail)")
    sp.add_argument("-n", type=int, default=50)
    add("collect", cmd_collect, "read new audit log entries into the database now")
    sp = add("mcp", cmd_mcp, "run the MCP server (stdio by default)")
    sp.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    sp.add_argument("--host", default=os.environ.get("OPENWAF_MCP_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("OPENWAF_MCP_PORT", "8081")))
    sp = add("serve", cmd_serve, "background service: log collector; REST API / MCP over HTTP only when enabled")
    sp.add_argument(
        "--api",
        action="store_true",
        default=os.environ.get("OPENWAF_API", "").lower() in ("1", "on", "true"),
        help="enable the REST API (or OPENWAF_API=on)",
    )
    sp.add_argument(
        "--mcp-http",
        action="store_true",
        default=os.environ.get("OPENWAF_MCP_HTTP", "").lower() in ("1", "on", "true"),
        help="enable the MCP server over streamable HTTP at /mcp (or OPENWAF_MCP_HTTP=on)",
    )
    sp.add_argument("--host", default=os.environ.get("OPENWAF_LISTEN_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("OPENWAF_LISTEN_PORT", "8080")))
    sp.add_argument("--interval", type=float, default=float(os.environ.get("OPENWAF_COLLECT_INTERVAL", "10")))
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    svc = Service(interface="cli", actor=os.environ.get("USER", ""))
    try:
        return a.fn(svc, a) or 0
    except OpError as e:
        if a.json:
            _print(e.result, True)
        else:
            print("ERROR: " + str(e), file=sys.stderr)
        return 1
    except ConfigError as e:
        print("ERROR: invalid config:\n  " + "\n  ".join(e.errors), file=sys.stderr)
        return 1
    except (GenerateError, ValueError, OSError) as e:
        print("ERROR: " + str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
