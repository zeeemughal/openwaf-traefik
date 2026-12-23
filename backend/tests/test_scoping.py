# SPDX-License-Identifier: Apache-2.0
"""App scoping (0.1.4 A2): the plan (scoping.build_plan), its model (scoping.effective), the generated engine rules
(generator.app_scope_rules) - and the one property that matters: the settings a request gets are NEVER looser than
those of the route Traefik routes it to.

Three checks of that property:
- examples written by hand (priority, entrypoints, case, prefixes that are not path segments, unclean paths);
- a seeded property test: random routers, random requests through an emulation of Traefik's routing (host: any
  case, port, one trailing dot; path: Traefik's normalisation, PathPrefix a byte prefix of the routing path;
  highest priority wins) against the model;
- the generated rules, run by a small interpreter of exactly the rule forms app_scope_rules writes, give the same
  settings as the model for every request.
The live check through a real Traefik + engine is tests/e2e/90-apps-scoping.sh.
"""

import random
import re

import pytest

from openwaf import apps, config, generator, scoping
from openwaf.service import Service

NOW = 10_000.0
BLOCK = {"mode": "block"}
GLOBAL = {"mode": "block", "paranoia": 1, "inbound_threshold": 5, "body_bytes": 131072, "args": 1000}


def router(name, rule, entrypoints=("web",), priority=None, provider="file", status="enabled", tls=False,
           middlewares=("waf@file",)):  # fmt: skip
    out = {"name": f"{name}@{provider}", "rule": rule, "service": name, "provider": provider, "status": status,
           "entryPoints": list(entrypoints), "priority": priority or len(rule),
           "middlewares": list(middlewares)}  # fmt: skip
    if tls:
        out["tls"] = {}
    return out


WAF = {"waf@file": {"wafUrl": "http://openwaf-engine:8080"}}  # the inspecting entrypoint middleware


# middleware types: a chain that contains the WAF, a chain that does not, a headers middleware
TYPES = {
    "chain-waf@file": {"type": "chain", "sets_host": False, "members": ["waf@file"]},
    "chain-plain@file": {"type": "chain", "sets_host": False, "members": ["rt@file"]},
    "rt@file": {"type": "headers", "sets_host": False},
}


WAF_CHAINS = {"waf@file", "chain-waf@file"}  # the middlewares of TYPES that run the WAF (the emulation's own table)


def snapshot(*routers, when=NOW):
    return {"time": when, "routers": list(routers), "services": [], "middlewares": dict(WAF),
            "middleware_types": dict(TYPES)}  # fmt: skip


def plan_of(yaml_text, *routers, when=NOW):
    return scoping.build_plan(config.loads(yaml_text), snapshot(*routers, when=when), {}, now=NOW)


def host_plan(plan, host):
    return next(h for h in plan["hosts"] if h["host"] == host)


SPLIT = """
mode: monitor
apps:
  site: {routes: [a.example.com], mode: monitor, paranoia: 1}
  api: {routes: [a.example.com/api], mode: block, paranoia: 3, limits: {body_bytes: 65536}}
"""
SPLIT_ROUTERS = (
    router("site", "Host(`a.example.com`)", ("web", "websecure")),
    router("api", "Host(`a.example.com`) && PathPrefix(`/api`)", ("web", "websecure")),
)


def test_longest_prefix_and_traefik_semantics():
    plan = plan_of(SPLIT, *SPLIT_ROUTERS)
    hp = host_plan(plan, "a.example.com")
    assert hp["ambiguous"] == "" and [p["path"] for p in hp["prefixes"]] == ["", "/api"]
    get = lambda uri, host="a.example.com", clean=True: scoping.effective(plan, host, uri, clean)  # noqa: E731
    assert get("/x")["mode"] == "monitor"
    assert get("/api/x")["mode"] == "block" and get("/api/x")["paranoia"] == 3
    assert get("/apiary")["mode"] == "block"  # Traefik's PathPrefix is a plain string prefix
    assert get("/API/x")["mode"] == "monitor"  # ... and case-sensitive (Traefik routes /API to the site)
    assert get("/api", "A.Example.COM:8443")["mode"] == "block"
    assert get("/api", "a.example.com.")["mode"] == "block"
    # two trailing dots: Traefik routes it to none of a's routers - never a's looser route settings
    assert get("/api", "a.example.com..") == apps.host_settings(config.loads(SPLIT), "a.example.com")  # own
    # unclean raw paths: the strictest
    for uri in ("//api", "/x/../api", "/%61pi", "/x;y", "/x\\y", "/x/./y"):
        assert get(uri)["mode"] == "block", uri
    assert get("/x", clean=False)["mode"] == "block"
    assert scoping.effective(plan, "other.example.com", "/") is None


def test_priority_not_prefix_length_decides():
    """`(Host(a) || Host(long)) && PathPrefix(/x)` is longer than `Host(a) && PathPrefix(/x/yy)`: Traefik routes
    /x/yy to the first one."""
    yaml_text = """
apps:
  wide: {routes: [a.example.com/x], mode: block, paranoia: 4}
  deep: {routes: [a.example.com/x/yy], mode: monitor}
"""
    wide = router("wide", "(Host(`a.example.com`) || Host(`a-very-long-other-name.example.com`)) && PathPrefix(`/x`)")
    deep = router("deep", "Host(`a.example.com`) && PathPrefix(`/x/yy`)")
    assert wide["priority"] > deep["priority"]
    plan = plan_of(yaml_text, wide, deep)
    assert scoping.effective(plan, "a.example.com", "/x/yy/1")["paranoia"] == 4


def test_entrypoints_the_engine_cannot_see_get_the_strictest():
    """The site only on websecure, /api only on web: on websecure /api/x goes to the site - the engine cannot tell
    the entrypoints apart, so /api gets the strictest of both."""
    yaml_text = """
apps:
  site: {routes: [a.example.com], mode: block, paranoia: 2}
  api: {routes: [a.example.com/api], mode: monitor, paranoia: 1}
"""
    plan = plan_of(yaml_text, router("site", "Host(`a.example.com`)", ("websecure",)),
                   router("api", "Host(`a.example.com`) && PathPrefix(`/api`)", ("web",)))  # fmt: skip
    got = scoping.effective(plan, "a.example.com", "/api/x")
    assert got["mode"] == "block" and got["paranoia"] == 2


@pytest.mark.parametrize(
    ("extra", "why"),
    [
        (router("p", "Host(`a.example.com`) && PathPrefix(`/b`)", priority=5), "explicit priority"),
        (router("same", "Host(`a.example.com`) && PathPrefix(`/b`)", priority=len("Host(`a.example.com`)")),
         "explicit priority"),
        (router("weird", "Host(`a.example.com`) && Method(`POST`)"), "not Host()"),
        (router("lower", "host(`a.example.com`) && method(`POST`)"), "not Host()"),
        (router("mixed", "Host(`a.example.com`) || PathPrefix(`/z`)"), "not Host()"),
        (router("catch", "PathPrefix(`/`)", priority=1000), "no fixed host"),
        (router("rx", "HostRegexp(`^a\\.example\\.com$`)", priority=1000), "no fixed host"),
    ],
)  # fmt: skip
def test_ambiguous_hosts_get_the_strictest(extra, why):
    plan = plan_of(SPLIT, *SPLIT_ROUTERS, extra)
    hp = host_plan(plan, "a.example.com")
    assert why in hp["ambiguous"]
    for uri in ("/x", "/api/x"):
        got = scoping.effective(plan, "a.example.com", uri)
        assert got["mode"] == "block" and got["paranoia"] == 3 and got["body_bytes"] == 65536


def test_harmless_neighbours_do_not_make_a_host_ambiguous():
    plan = plan_of(
        SPLIT,
        *SPLIT_ROUTERS,
        router("catch-low", "PathPrefix(`/`)", ("web", "websecure"), priority=1),  # loses to every a router
        router("rx-other", "HostRegexp(`^b\\.example\\.com$`)", priority=1000),  # another host
        router("internal", "PathPrefix(`/.well-known/acme-challenge/`)", provider="internal", priority=10**9),
        router("off", "PathPrefix(`/`)", priority=1000, status="disabled"),
        router("other-ep", "PathPrefix(`/`)", ("bare",), priority=1),  # serves the host on bare: own settings (F2)
    )
    assert host_plan(plan, "a.example.com")["ambiguous"] == ""


def test_stale_members_and_conflicts_only_tighten():
    yaml_text = (
        "mode: block\nsites: {b.example.com: {mode: block}}\napps: {loose: {routes: [a.example.com], mode: monitor}}"
    )
    cfg = config.loads(yaml_text)
    routers = [router("a", "Host(`a.example.com`)"), router("b", "Host(`b.example.com`)", priority=None)]
    routers[1]["service"] = "a"  # same service: b joins `loose` automatically
    previous = {"b.example.com": {"app": "loose", "via": "automatic", "since": 1.0, "last_seen": NOW - 60}}
    plan = scoping.build_plan(cfg, snapshot(routers[0]), previous, now=NOW)  # b's router gone: stale
    assert scoping.effective(plan, "b.example.com", "/")["mode"] == "block"


def test_without_a_fresh_snapshot_every_anchored_host_is_strictest():
    cfg = config.loads(SPLIT)
    for snap in (None, snapshot(*SPLIT_ROUTERS, when=NOW - apps.GRACE_SECONDS - 1)):
        plan = scoping.build_plan(cfg, snap, {}, now=NOW)
        assert plan["source"] == "anchors"
        got = scoping.effective(plan, "a.example.com", "/x")
        assert got["mode"] == "block" and got["paranoia"] == 3
    assert scoping.build_plan(config.Config(), None, {}, now=NOW) == scoping.empty()


# ------------------------------------------------------------------ the property, with an emulated Traefik
UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def traefik_path(raw):
    """Traefik v3.8 at defaults: decode unreserved %XX (others upper-cased), then remove dot segments and collapse
    `//` (path parameters `;x` dropped from dot segments). Returns the path the router sees and the backend (and the
    plugin, and so the engine) gets."""
    path = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)) if chr(int(m.group(1), 16)) in UNRESERVED
                  else "%" + m.group(1).upper(), raw)  # fmt: skip
    out: list[str] = []
    for segment in path.split("/")[1:]:
        name = segment.split(";")[0]
        if name == "..":
            if out:
                out.pop()
        elif name in (".", ""):
            continue
        else:
            out.append(segment)
    result = "/" + "/".join(out)
    if (path.endswith("/") or path.endswith("/.") or path.endswith("/..")) and result != "/":
        result += "/"
    return result


def rule_matches(node, host, path):
    """Traefik's matchers the test's rules use, on the parsed rule: Host (lower-cased host, port and one trailing dot
    removed), HostRegexp (case-sensitive, on that host), PathPrefix (a byte prefix of the routing path), with
    `!`, `&&`, `||`."""
    kind = node[0]
    if kind == "not":
        return not rule_matches(node[1], host, path)
    if kind in ("and", "or"):
        results = [rule_matches(part, host, path) for part in node[1]]
        return all(results) if kind == "and" else any(results)
    name, args = node[1].lower(), node[2]
    if name == "host":
        return host in [a.lower() for a in args]
    if name == "hostregexp":
        return any(re.search(a, host) for a in args)
    if name == "pathprefix":
        return any(path.startswith(a) for a in args)
    raise AssertionError(f"matcher not emulated: {name}")


def traefik_route(routers, raw_host, raw_path, entrypoint, tls=False):
    """What Traefik picks on (entrypoint, TLS): a route (host, path), "catch" (a router without a fixed host), or
    None (404). TLS and plain routers of an entrypoint are separate."""
    host = raw_host.lower().split(":")[0]
    host = host[:-1] if host.endswith(".") else host
    path = traefik_path(raw_path)
    best = None
    for r in routers:
        if entrypoint not in r["entryPoints"] or ("tls" in r) != tls or r.get("status") == "disabled":
            continue
        routes = apps.expand_rule(r["rule"])
        if routes is None:  # the test's routers without a fixed host (catch-alls, HostRegexp, negations)
            matched = rule_matches(apps.parse_rule(r["rule"]), host, path)
            if matched and (best is None or r["priority"] > best[0]):
                # requests a catch-all takes that no OpenWAF inspects never reach the engine
                seen = any(m in WAF_CHAINS for m in r.get("middlewares") or [])
                best = (r["priority"], "catch" if seen else "uninspected")
            continue
        for h, p in routes:
            if h == host and path.startswith(p or "/") and (best is None or r["priority"] > best[0]):
                best = (r["priority"], (h, p))
    return best[1] if best else None


def not_looser(got, want):
    return all(not apps.stricter(k, want[k], got[k]) for k in scoping.SETTINGS)


HOSTS = ["a.example.com", "b.example.com"]
PATHS = ["", "/api", "/api/", "/apiary", "/API", "/x", "/x/y", "/a", "/api/v2"]
MODES = ["block", "monitor", "off"]


# negations (`!`): Traefik routes every request the negated matcher does NOT match - never a fixed host or path
NEGATED_RULES = [
    "!Host(`b.example.com`)",
    "Host(`a.example.com`) && !PathPrefix(`/api`)",
    "!HostRegexp(`^b\\.example\\.com$`)",
    "!(Host(`a.example.com`) || PathPrefix(`/x`))",
    "PathPrefix(`/x`) && !Host(`a.example.com`)",
    "Host(`zz.example.com`) || !Host(`a.example.com`, `zz.example.com`)",
]


def random_setup(rng):
    """Random apps on two hosts, each route its own router: random entrypoints and TLS, Host-only, path or OR
    rules; sometimes a host's own site settings, a route outside every app, a catch-all, a HostRegexp router or a
    router with a negated matcher."""
    routes = rng.sample([(h, p) for h in HOSTS for p in PATHS], rng.randint(2, 7))
    apps_cfg, routers = {}, []
    for n, (host, path) in enumerate(routes):
        settings = {"mode": rng.choice(MODES), "paranoia": rng.randint(1, 4), "inbound_threshold": rng.randint(1, 20)}
        if rng.random() < 0.85:  # the others are routes outside every app (the host's own settings)
            apps_cfg[f"app{n}"] = {"routes": [host + path], **settings}
        rule = f"Host(`{host}`)" + (f" && PathPrefix(`{path}`)" if path else "")
        if rng.random() < 0.2:  # an OR with a long other host: a higher priority than its length suggests
            rule = f"(Host(`{host}`) || Host(`zz{'z' * rng.randint(1, 40)}.example.com`))" + (
                f" && PathPrefix(`{path}`)" if path else "")  # fmt: skip
        entrypoints = rng.choice([("web",), ("websecure",), ("web", "websecure")])
        routers.append(router(f"r{n}", rule, entrypoints, tls=rng.random() < 0.3))
    for n in range(rng.randint(0, 2)):  # routers without a fixed host
        rule = rng.choice(["PathPrefix(`/`)", "PathPrefix(`/api`)", "HostRegexp(`^a\\.example\\.com$`)",
                           "HostRegexp(`^(a|z)\\.example\\.com$`)", *NEGATED_RULES])  # fmt: skip
        chain = rng.choice([("waf@file",), ("waf@file",), (), ("chain-waf@file",), ("chain-plain@file",)])
        routers.append(router(f"c{n}", rule, rng.choice([("web",), ("websecure",)]),
                              priority=rng.choice([1, 15, 21, 30, 60]), tls=rng.random() < 0.3,
                              middlewares=chain))  # fmt: skip
    sites = {}
    if rng.random() < 0.5:
        sites[rng.choice(HOSTS)] = {"mode": rng.choice(MODES), "paranoia": rng.randint(1, 4)}
    if not apps_cfg:
        apps_cfg["only"] = {"routes": [routes[0][0] + routes[0][1]], "mode": "off"}
    cfg = config.parse({"mode": rng.choice(["block", "monitor"]), "apps": apps_cfg, "sites": sites})
    return cfg, routers


RAW_PATHS = ["/", "/api", "/api/x", "/apiary", "/API/x", "//api", "/x/../api", "/%61pi", "/api;x", "/api/./x",
             "/x", "/x/y", "/a", "/api/v2/z", "/api%2Fx", "/apix/../api", "/X", "/.."]  # fmt: skip
RAW_HOSTS = ["a.example.com", "A.EXAMPLE.COM", "a.example.com:80", "a.example.com.", "a.example.com..",
             "b.example.com", "B.example.com:8443"]  # fmt: skip


@pytest.mark.parametrize("seed", range(300))
def test_never_looser_than_the_route_traefik_picks(seed):
    rng = random.Random(seed)
    cfg, routers = random_setup(rng)
    plan = scoping.build_plan(cfg, snapshot(*routers), {}, now=NOW)
    routes = {r["route"]: r for r in apps.compute(cfg, routers, [], {}, {}, now=NOW)[0]["routes"]}
    for raw_host in RAW_HOSTS:
        for raw_path in RAW_PATHS:
            engine_uri = traefik_path(raw_path)  # what the plugin forwards
            clean = not scoping.PATH_CONFUSION_RE.search(raw_path)  # the gate looks at the request line it gets
            clean = clean and not scoping.PATH_CONFUSION_RE.search(engine_uri)
            got = scoping.effective(plan, raw_host, engine_uri, clean) or apps.host_settings(
                cfg, scoping.engine_host(raw_host))  # fmt: skip
            for entrypoint in ("web", "websecure"):
                for tls in (False, True):
                    picked = traefik_route(routers, raw_host, raw_path, entrypoint, tls)
                    if picked in (None, "uninspected"):
                        continue
                    if picked == "catch":  # not an app: the host's own settings (as the engine sees the host)
                        want = apps.host_settings(cfg, scoping.engine_host(raw_host))
                    else:
                        want = routes[config.route_key(*picked)]["settings"]
                    assert not_looser(got, want), (seed, raw_host, raw_path, entrypoint, tls, picked, got, want)


# ------------------------------------------------------------------ the generated rules = the model
RULE_RE = re.compile(r'^\s*SecRule (\S+) "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$')


def _unesc(text):
    return re.sub(r"\\(.)", r"\1", text)


def run_rules(lines, raw_host, uri, clean):
    """Interpret the rule forms app_scope_rules writes (SecRule / SecAction chains, @streq / @rx / @beginsWith /
    @eq, setvar)."""
    tx = {"openwaf_host": scoping.engine_host(raw_host)}
    variables = {"REQUEST_HEADERS:Host": raw_host, "REQUEST_URI_RAW": uri,
                 "REQUEST_HEADERS:X-OpenWAF-Raw-Path": "clean" if clean else "unclean"}  # fmt: skip
    chains, current = [], []
    for line in lines:
        if line.startswith("SecAction"):
            actions = re.search(r'"(.*)"', line).group(1)
            chains.append([("", "", actions)])
            continue
        found = RULE_RE.match(line)
        assert found, line
        current.append(found.groups())
        if ",chain" not in found.group(3) and not found.group(3).endswith("chain"):
            chains.append(current)
            current = []

    def value(var):
        if var.upper().startswith("TX:"):
            return tx.get(var[3:].lower())
        return variables.get(var)

    for rules in chains:
        matched = True
        for var, op, _actions in rules:
            if not var:
                continue
            op = _unesc(op)
            negate = op.startswith("!")
            name, _, arg = op.lstrip("!").partition(" ")
            got = value(var)
            if got is None:
                matched = False
                break
            ok = {"@streq": got == arg, "@beginsWith": got.startswith(arg), "@eq": str(got) == arg,
                  "@rx": re.search(arg, got) is not None}[name]  # fmt: skip
            if ok == negate:
                matched = False
                break
        if matched:
            for action in rules[-1][2].split(","):
                if action.startswith("setvar:tx."):
                    key, _, val = action[len("setvar:tx.") :].partition("=")
                    tx[key.lower()] = val
    if tx.get("openwaf_app") != "1":
        return None
    return {"mode": tx["openwaf_app_mode"], "paranoia": int(tx["openwaf_app_pl"]),
            "inbound_threshold": int(tx["openwaf_app_th"]), "body_bytes": int(tx["openwaf_app_body"]),
            "args": int(tx["openwaf_app_args"])}  # fmt: skip


@pytest.mark.parametrize("seed", range(25))
def test_generated_rules_equal_the_model(seed):
    rng = random.Random(1000 + seed)
    cfg, routers = random_setup(rng)
    plan = scoping.build_plan(cfg, snapshot(*routers), {}, now=NOW)
    build = generator._Build(cfg, generator.Context(app_plan=dict(plan)), generator.site_hosts(cfg))
    off = f"id:{generator.ruleids.APP_OFF},"
    lines = [line for line in generator.app_scope_rules(build) if off not in line]
    for raw_host in RAW_HOSTS:
        for raw_path in RAW_PATHS:
            uri = traefik_path(raw_path)
            for clean in (True, False):
                assert run_rules(lines, raw_host, uri, clean) == scoping.effective(plan, raw_host, uri, clean), (
                    seed, raw_host, uri, clean)  # fmt: skip


def test_rules_lint_and_order(settings):
    """The generated files pass OpenWAF's own linter; scoping runs before the sites' off rules, the app settings
    after the site settings and before the label rules, the app limits before the path limits."""
    cfg = config.loads(SPLIT + "sites: {a.example.com: {limits: {paths: [{path: /upload, body_bytes: 262144}]}}}\n")
    plan = scoping.build_plan(cfg, snapshot(*SPLIT_ROUTERS), {}, now=NOW)
    ctx = generator.Context(app_plan=dict(plan))
    before = generator.generate(cfg, ctx)[generator.BEFORE]
    ids = (generator.BLOCKS["app_scope"].id(1), generator.ruleids.APP_OFF, generator.ruleids.APP_APPLY,
           generator.ruleids.APP_LIMITS)  # fmt: skip
    order = [before.index(f"id:{i},") for i in ids]
    assert order == sorted(order)
    assert before.index(f"id:{generator.ruleids.APP_APPLY},") < before.index(
        f"id:{generator.ruleids.LABEL_MODE['block']},"
    )
    assert before.index(f"id:{generator.ruleids.APP_LIMITS},") < before.index(
        f"id:{generator.BLOCKS['limit_paths'].id(1)},"
    )
    from openwaf.lint import lint

    assert lint(generator.without_custom_rules(generator.generate(cfg, ctx))) == []


def test_a_site_switched_off_never_switches_off_an_app_route():
    cfg = config.loads("sites: {a.example.com: {mode: off, aliases: [c.example.com]}}\n"
                       "apps: {api: {routes: [a.example.com/api], mode: block}}")  # fmt: skip
    routers = [router("site", "Host(`a.example.com`)"), router("api", "Host(`a.example.com`) && PathPrefix(`/api`)")]
    plan = scoping.build_plan(cfg, snapshot(*routers), {}, now=NOW)
    before = generator.generate(cfg, generator.Context(app_plan=dict(plan)))[generator.BEFORE]
    off_rule = next(line for line in before.splitlines() if f"id:{generator.BLOCKS['sites_off'].id(1)}," in line)
    nxt = before.splitlines()[before.splitlines().index(off_rule) + 1]
    assert "!@rx" in nxt and "a\\\\.example\\\\.com" in nxt  # the planned host is excluded from the site's off rule
    assert scoping.effective(plan, "a.example.com", "/api/x")["mode"] == "block"
    assert scoping.effective(plan, "a.example.com", "/x")["mode"] == "off"  # the site's own setting, path by path


def test_no_apps_no_change(settings):
    """Without apps the generated rules are those of 0.1.3 (no plan rules at all)."""
    cfg = config.loads("sites: {a.example.com: {mode: off}}")
    files = Service(settings).generate(cfg)
    assert "openwaf_app" not in files[generator.BEFORE]


def test_snapshot_and_applied_plan_files(tmp_path):
    state = str(tmp_path)
    assert scoping.load_snapshot(state) is None and scoping.load_applied(state) is None
    scoping.save_snapshot(state, [router("a", "Host(`a.example.com`)")], [], {}, now=5)
    assert scoping.load_snapshot(state)["time"] == 5
    for damaged in ('{"time": "x", "routers": [], "services": [], "middlewares": {}}', "[]", "nope",
                    '{"time": NaN, "routers": [], "services": [], "middlewares": {}}'):  # fmt: skip
        (tmp_path / scoping.SNAPSHOT_FILE).write_text(damaged)
        assert scoping.load_snapshot(state) is None
    plan = plan_of(SPLIT, *SPLIT_ROUTERS)
    scoping.save_applied(state, plan)
    assert scoping.load_applied(state) == plan
    (tmp_path / scoping.APPLIED_FILE).write_text('{"hosts": [{"host": "a"}]}')
    assert scoping.load_applied(state) is None


def test_collector_threshold_goes_through_the_app():
    from openwaf import sites

    cfg = config.loads("inbound_threshold: 5\napps: {api: {routes: [a.example.com/api], inbound_threshold: 50}}")
    plan = plan_of("inbound_threshold: 5\napps: {api: {routes: [a.example.com/api], inbound_threshold: 50}}",
                   router("site", "Host(`a.example.com`)"),
                   router("api", "Host(`a.example.com`) && PathPrefix(`/api`)"))  # fmt: skip
    modes = sites.site_modes(cfg)
    modes["plan"] = dict(plan)
    assert sites.host_threshold(modes, "a.example.com", "a.example.com", "/api/x?q=1") == 50
    assert sites.host_threshold(modes, "a.example.com", "a.example.com", "/x") == 5
    assert sites.host_threshold(modes, "a.example.com", "a.example.com", "//api/x") == 5  # unclean: strictest
    assert sites.host_threshold(modes, "b.example.com", "b.example.com", "/api") == 5


def test_generate_plans_from_the_snapshot_never_from_traefik(settings, monkeypatch):
    """An apply never asks Traefik: the plan comes from the stored snapshot (or anchors only)."""
    from openwaf import discovery

    def no_network(*_args, **_kwargs):
        raise AssertionError("generate must not read Traefik")

    monkeypatch.setattr(discovery, "http_get_json", no_network)
    settings.traefik_api = "http://traefik:8080"
    svc = Service(settings)
    cfg = config.loads(SPLIT)
    assert "anchors" == svc.app_plan(cfg)["source"]
    scoping.save_snapshot(settings.state_dir, list(SPLIT_ROUTERS), [], {})
    assert svc.app_plan(cfg)["source"] == "traefik"
    assert "openwaf_app_mode=block" in svc.generate(cfg)[generator.BEFORE]


def test_serve_reapplies_only_when_the_plan_changes(settings, watcher, monkeypatch):
    from openwaf import server

    with open(settings.config_file, "w") as f:
        f.write(SPLIT)
    svc = Service(settings)
    monkeypatch.setattr(Service, "apps", lambda self: None)
    assert server.refresh_apps(svc) is True  # nothing applied yet
    assert scoping.load_applied(settings.state_dir)["source"] == "anchors"
    assert server.refresh_apps(Service(settings)) is False
    scoping.save_snapshot(settings.state_dir, list(SPLIT_ROUTERS), [], {})
    assert server.refresh_apps(Service(settings)) is True
    assert scoping.load_applied(settings.state_dir)["source"] == "traefik"


def test_matcher_names_are_case_insensitive_everywhere():
    """R-2: lower-case matcher names are rules like any other (hostgroups' catch-all checks too)."""
    from openwaf import discovery, hostgroups

    assert discovery.hosts_from_rule("host(`a.example.com`)") == ["a.example.com"]
    assert hostgroups.covers_host("HOST(`a.example.com`)")
    assert hostgroups.rule_kind("hostregexp(`.*`)") == "HostRegexp"
    assert hostgroups.rule_kind("pathprefix(`/x`)") == "path"
    assert hostgroups.host_free_branches("host(`a`) || pathprefix(`/x`)") == ["pathprefix(`/x`)"]


# ------------------------------------------------------------------ review of #68: one test per finding
REVIEW_GLOBAL = "mode: block\nparanoia: 1\n"


def test_f1_tls_and_plain_routers_of_one_entrypoint_are_separate():
    yaml_text = (
        REVIEW_GLOBAL
        + """apps:
  strict: {routes: [rv1.example.com], mode: block, paranoia: 4}
  open: {routes: [rv1.example.com/pub], mode: off}
"""
    )
    plan = plan_of(yaml_text, router("root", "Host(`rv1.example.com`)", ("websecure",), tls=True),
                   router("pub", "Host(`rv1.example.com`) && PathPrefix(`/pub`)", ("websecure",)))  # fmt: skip
    got = scoping.effective(plan, "rv1.example.com", "/pub/x")  # HTTPS /pub goes to the TLS root (block, p4)
    assert (got["mode"], got["paranoia"]) == ("block", 4)


def test_f2_a_channel_without_a_route_for_the_path_contributes_the_hosts_own_settings():
    yaml_text = (
        REVIEW_GLOBAL
        + """apps:
  open: {routes: [rv2.example.com], mode: off}
  strict: {routes: [rv2.example.com/pub], mode: block}
"""
    )
    plan = plan_of(yaml_text, router("root", "Host(`rv2.example.com`)", ("websecure",), tls=True),
                   router("pub", "Host(`rv2.example.com`) && PathPrefix(`/pub`)", ("web",)),
                   router("catch", "HostRegexp(`^rv2\\.example\\.com$`)", ("web",), priority=1))  # fmt: skip
    assert scoping.effective(plan, "rv2.example.com", "/x")["mode"] == "block"  # web /x: the catch-all (global)


def test_f3_a_rewrite_before_a_router_level_waf_makes_the_host_ambiguous():
    yaml_text = (
        REVIEW_GLOBAL
        + """apps:
  open: {routes: [rv5.example.com], mode: off}
  strict: {routes: [rv5.example.com/api], mode: block, paranoia: 3}
"""
    )
    waf = {"waf@file": {"wafUrl": "http://engine:8080"}}
    types = {"strip@file": {"type": "stripprefix", "sets_host": False}, "rt@file": {"type": "headers",
             "sets_host": False}, "waf@file": {"type": "openwaf"}}  # fmt: skip
    snap = snapshot(router("root", "Host(`rv5.example.com`)", ("bare",), middlewares=["rt@file", "waf@file"]),
                    router("api", "Host(`rv5.example.com`) && PathPrefix(`/api`)", ("bare",),
                           middlewares=["rt@file", "strip@file", "waf@file"]))  # fmt: skip
    snap["middlewares"], snap["middleware_types"] = waf, types
    plan = scoping.build_plan(config.loads(yaml_text), snap, {}, now=NOW)
    assert "may change the path" in host_plan(plan, "rv5.example.com")["ambiguous"]
    assert scoping.effective(plan, "rv5.example.com", "/x")["paranoia"] == 3
    # the entrypoint WAF first (Dokploy): precise
    snap["routers"][1]["middlewares"] = ["waf@file", "strip@file"]
    plan = scoping.build_plan(config.loads(yaml_text), snap, {}, now=NOW)
    assert host_plan(plan, "rv5.example.com")["ambiguous"] == ""
    # an unknown middleware before the WAF: ambiguous
    snap["routers"][1]["middlewares"] = ["mystery@docker", "waf@file"]
    assert scoping.build_plan(config.loads(yaml_text), snap, {}, now=NOW)["hosts"][0]["ambiguous"]


@pytest.mark.parametrize(
    "pattern",
    ["^(rv6|zz6)\\.example\\.com$", "^[[:alnum:]]+\\.example\\.com$", "^[[:punct:]a-z0-9]+\\.example\\.com$",
     "^(?P<x>rv6)\\.example\\.com$",
     "^rv6\\.example\\.com\\z", "^(?i)RV6\\.example\\.com$", "("],
)  # fmt: skip
def test_f12_hostregexp_that_may_match_makes_the_host_ambiguous(pattern):
    yaml_text = REVIEW_GLOBAL + "apps: {open: {routes: [rv6.example.com], mode: off}}\n"
    plan = plan_of(yaml_text, router("root", "Host(`rv6.example.com`)"),
                   router("rx", f"HostRegexp(`{pattern}`)", priority=1000))  # fmt: skip
    assert scoping.effective(plan, "rv6.example.com", "/x")["mode"] == "block"


def test_f12_a_hostregexp_for_another_host_is_harmless():
    yaml_text = REVIEW_GLOBAL + "apps: {open: {routes: [rv6.example.com], mode: off}}\n"
    plan = plan_of(yaml_text, router("root", "Host(`rv6.example.com`)"),
                   router("rx", "HostRegexp(`^(www|api)\\.example\\.com$`)", priority=1000))  # fmt: skip
    assert scoping.effective(plan, "rv6.example.com", "/x")["mode"] == "off"


def test_f13_a_stale_snapshot_keeps_auto_joined_members_strict():
    cfg = config.loads("mode: monitor\napps: {strict: {routes: [a.example.com], mode: block, paranoia: 4}}")
    previous = {"b.example.com": {"app": "strict", "via": "automatic", "since": 1.0, "last_seen": NOW - 30}}
    plan = scoping.build_plan(cfg, None, previous, now=NOW)
    assert scoping.effective(plan, "b.example.com", "/")["paranoia"] == 4


def test_f5_an_anchor_whose_router_is_gone_keeps_its_prefix():
    yaml_text = ("mode: monitor\napps: {site: {routes: [h.example.com]}, "
                 "admin: {routes: [h.example.com/admin], mode: block, paranoia: 4}}")  # fmt: skip
    plan = plan_of(yaml_text, router("root", "Host(`h.example.com`)"))  # the /admin router is gone (redeploy)
    got = scoping.effective(plan, "h.example.com", "/admin/x")
    assert (got["mode"], got["paranoia"]) == ("block", 4)


def test_f10_a_snapshot_from_the_future_is_not_used():
    plan = scoping.build_plan(config.loads(SPLIT), snapshot(*SPLIT_ROUTERS, when=NOW + 10**6), {}, now=NOW)
    assert plan["source"] == "anchors"


def test_f8_an_incomplete_snapshot_is_not_trusted(tmp_path):
    scoping.save_snapshot(str(tmp_path), list(SPLIT_ROUTERS), [], {}, now=NOW, complete=False)
    plan = scoping.build_plan(config.loads(SPLIT), scoping.load_snapshot(str(tmp_path)), {}, now=NOW)
    assert plan["source"] == "anchors" and "completely" in plan["hosts"][0]["ambiguous"]
    from openwaf import discovery

    assert discovery.truncated([{}] * (discovery.MAX_PAGES * discovery.PAGE_SIZE))


def test_f11_a_catch_all_with_the_same_priority_makes_the_host_ambiguous():
    """A mutant with `<` instead of `<=` in the catch-all check must fail here."""
    plan = plan_of(SPLIT, *SPLIT_ROUTERS, router("catch", "PathPrefix(`/`)", ("web",), priority=21))
    assert host_plan(plan, "a.example.com")["ambiguous"]


def test_f11_a_stale_member_with_a_live_router_only_tightens():
    """A mutant without the stale tightening must fail here: b's own site settings (block p4) stay."""
    cfg = config.loads("mode: monitor\nsites: {b.example.com: {mode: block, paranoia: 4}}\n"
                       "apps: {loose: {routes: [a.example.com], mode: monitor}}")  # fmt: skip
    routers = [router("a", "Host(`a.example.com`)"), router("b", "Host(`b.example.com`)")]
    previous = {"b.example.com": {"app": "loose", "via": "file option", "since": 1.0, "last_seen": NOW - 60}}
    plan = scoping.build_plan(cfg, snapshot(*routers), previous, now=NOW)  # b's router is live but unclaimed now
    got = scoping.effective(plan, "b.example.com", "/")
    assert (got["mode"], got["paranoia"]) == ("block", 4)


def test_f6_planning_scales():
    """200 apps x 5 routes (the config limit) plans in well under a second."""
    import time as clock

    apps_cfg, routers = {}, []
    for n in range(200):
        host = f"h{n}.example.com"
        apps_cfg[f"a{n}"] = {"routes": [host] + [f"{host}/p{k}" for k in range(4)], "mode": "block"}
        routers.append(router(f"r{n}", f"Host(`{host}`)"))
        routers += [router(f"r{n}-{k}", f"Host(`{host}`) && PathPrefix(`/p{k}`)") for k in range(4)]
    routers.append(router("catch", "PathPrefix(`/`)", priority=1))
    cfg = config.parse({"apps": apps_cfg})
    start = clock.monotonic()
    plan = scoping.build_plan(cfg, snapshot(*routers), {}, now=NOW)
    assert clock.monotonic() - start < 1.0 and len(plan["hosts"]) == 200


def test_f7_too_many_scoping_rules_is_a_generate_error():
    cfg = config.loads(SPLIT)
    settings = dict(GLOBAL)
    plan = {"version": 1, "source": "traefik", "hosts": [
        {"host": f"h{n}.example.com", "ambiguous": "", "base": settings, "unclean": settings,
         "prefixes": [{"path": f"/p{k}", "settings": settings} for k in range(10)]} for n in range(8000)]}  # fmt: skip
    with pytest.raises(generator.GenerateError, match="too many app routes"):
        generator.generate(cfg, generator.Context(app_plan=plan))


def test_f14_the_collector_threshold_respects_the_clean_flag():
    from openwaf import sites

    yaml_text = "inbound_threshold: 5\napps: {api: {routes: [a.example.com/api], inbound_threshold: 50}}"
    cfg = config.loads(yaml_text)
    plan = plan_of(yaml_text, router("site", "Host(`a.example.com`)"),
                   router("api", "Host(`a.example.com`) && PathPrefix(`/api`)"))  # fmt: skip
    modes = sites.site_modes(cfg)
    modes["plan"] = dict(plan)
    assert sites.host_threshold(modes, "a.example.com", "a.example.com", "/api/x", True) == 50
    assert sites.host_threshold(modes, "a.example.com", "a.example.com", "/api/x", False) == 5


MUTANTS = {
    # the catch-all check with `<` instead of `<=` (a catch-all at the same priority can win)
    "catch-all <": ('if any(r["priority"] <= priority', 'if any(r["priority"] < priority'),
    # stale members not tightened
    "stale": ('settings = strictest([settings, info["own"]])', "pass"),
    # no own settings for a channel without a route for the path (F2)
    "F2": ("if candidates else own)", "if candidates else settings_of[next(iter(settings_of))])"),
    # TLS ignored (F1)
    "F1": ('router.get("tls") not in (None, False)', "False"),
}


def _mutant(name):
    import importlib.util
    import pathlib

    source = pathlib.Path(scoping.__file__).read_text()
    old, new = MUTANTS[name]
    assert old in source, name
    spec = importlib.util.spec_from_loader(f"openwaf.scoping_{name.replace(' ', '_')}", loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "openwaf"
    exec(compile(source.replace(old, new), scoping.__file__, "exec"), module.__dict__)
    return module


@pytest.mark.parametrize("name", sorted(MUTANTS))
def test_the_property_test_kills_the_mutants(name):
    """F11: a mutation harness - each mutant of the planning code must break the never-looser property (or one of
    the targeted cases) for at least one seed."""
    mutant = _mutant(name)
    targeted = {
        "catch-all <": lambda m: m.build_plan(config.loads(SPLIT), snapshot(*SPLIT_ROUTERS, router(
            "c", "PathPrefix(`/`)", ("web",), priority=21)), {}, now=NOW)["hosts"][0]["ambiguous"] == "",
        "stale": lambda m: m.effective(m.build_plan(
            config.loads("mode: monitor\nsites: {b.example.com: {mode: block, paranoia: 4}}\n"
                         "apps: {loose: {routes: [a.example.com], mode: monitor}}"),
            snapshot(router("a", "Host(`a.example.com`)"), router("b", "Host(`b.example.com`)")),
            {"b.example.com": {"app": "loose", "via": "file option", "since": 1.0, "last_seen": NOW - 60}},
            now=NOW), "b.example.com", "/")["mode"] != "block",
    }  # fmt: skip
    if name in targeted:
        assert targeted[name](mutant)
        return
    for seed in range(300):
        rng = random.Random(seed)
        cfg, routers = random_setup(rng)
        plan = mutant.build_plan(cfg, snapshot(*routers), {}, now=NOW)
        routes = {r["route"]: r for r in apps.compute(cfg, routers, [], {}, {}, now=NOW)[0]["routes"]}
        for raw_host in ("a.example.com", "b.example.com"):
            for raw_path in RAW_PATHS:
                uri = traefik_path(raw_path)
                got = mutant.effective(plan, raw_host, uri, True) or apps.host_settings(cfg, raw_host)
                for entrypoint in ("web", "websecure"):
                    for tls in (False, True):
                        picked = traefik_route(routers, raw_host, raw_path, entrypoint, tls)
                        if picked in (None, "uninspected") or scoping.PATH_CONFUSION_RE.search(uri):
                            continue
                        want = (apps.host_settings(cfg, raw_host) if picked == "catch"
                                else routes[config.route_key(*picked)]["settings"])  # fmt: skip
                        if not not_looser(got, want):
                            return  # killed
    pytest.fail(f"mutant {name} survived")


# ------------------------------------------------------------------ follow-up of #68 (R1, R3)
def test_r1_a_catch_all_no_openwaf_inspects_does_not_make_a_host_ambiguous():
    plan = plan_of(SPLIT, *SPLIT_ROUTERS, router("catch", "PathPrefix(`/`)", priority=1000, middlewares=()))
    assert host_plan(plan, "a.example.com")["ambiguous"] == ""
    inspected = plan_of(SPLIT, *SPLIT_ROUTERS, router("catch", "PathPrefix(`/`)", priority=1000))
    assert "no fixed host" in host_plan(inspected, "a.example.com")["ambiguous"]


@pytest.mark.parametrize(
    ("pattern", "host", "may"),
    [
        ("^[[:alpha:]]+7\\.rv\\.localhost$", "rv7.rv.localhost", True),
        ("^[[:alpha:]]+7\\.rv\\.localhost$", "s1.fuzz.localhost", False),  # translated: evaluated exactly
        ("^[[:digit:]]+\\.example\\.com$", "a.example.com", False),
        ("^[[:space:]]?a\\.example\\.com$", "b.example.com", True),  # not translated: may match
    ],
)
def test_r1_posix_classes_are_translated_where_safe(pattern, host, may):
    assert scoping.translate_posix("[[:alpha:][:digit:]]") == "[A-Za-z0-9]"
    assert scoping.regexp_may_match(pattern, host) is may


def test_r3_a_stale_snapshot_keeps_conflict_hosts_strict(tmp_path):
    """A route two apps claimed in the last read gets the strictest of the claimants when Traefik goes stale."""
    cfg = config.loads("mode: monitor\napps: {a: {routes: [a.example.com], mode: block, paranoia: 4}, "
                       "b: {routes: [b.example.com]}}")  # fmt: skip
    apps.save_state(str(tmp_path), {}, {"c.example.com": ["a", "b"]})
    conflicts = apps.load_conflicts(str(tmp_path))
    assert conflicts == {"c.example.com": ["a", "b"]}
    plan = scoping.build_plan(cfg, None, {}, now=NOW, conflicts=conflicts)
    got = scoping.effective(plan, "c.example.com", "/")
    assert (got["mode"], got["paranoia"]) == ("block", 4)
    assert apps.load_state(str(tmp_path)) == {}
    (tmp_path / apps.STATE_FILE).write_text('{"routes": {}, "conflicts": {"x": [1], "y": "z", "c": ["a"]}}')
    assert apps.load_conflicts(str(tmp_path)) == {"c": ["a"]}


# ------------------------------------------------------------------ review of #74
def test_f1_a_catch_all_inspected_through_a_chain_counts():
    """A catch-all whose only OpenWAF comes in through a `chain` still reaches the engine (fail closed)."""
    assert scoping.inspected(["chain-waf@file"], WAF, TYPES)
    assert not scoping.inspected(["chain-plain@file"], WAF, TYPES)
    assert not scoping.inspected(["rt@file"], WAF, TYPES)
    assert scoping.inspected(["mystery@docker"], WAF, TYPES)  # unknown: may be one
    assert scoping.inspected(["plug@file"], WAF, {"plug@file": {"type": "someplugin"}})
    loop = {"a@file": {"type": "chain", "members": ["b@file"]}, "b@file": {"type": "chain", "members": ["a@file"]}}
    assert scoping.inspected(["a@file"], WAF, loop)  # a cycle: fail closed
    assert scoping.inspected(["c@file"], WAF, {"c@file": {"type": "chain", "members": None}})
    yaml_text = "mode: monitor\napps: {open: {routes: [h.example.com], mode: off}}"
    routers = [router("root", "Host(`h.example.com`)", ("web",)),
               router("catch", "HostRegexp(`^h\\.example\\.com$`)", ("bare",), priority=1,
                      middlewares=["chain-waf@file"])]  # fmt: skip
    plan = plan_of(yaml_text, *routers)
    assert scoping.effective(plan, "h.example.com", "/x")["mode"] == "monitor"  # the bare channel adds own
    routers[1]["middlewares"] = ["chain-plain@file"]
    assert scoping.effective(plan_of(yaml_text, *routers), "h.example.com", "/x")["mode"] == "off"


@pytest.mark.parametrize("rule", [*NEGATED_RULES, "! Host(`h.example.com`)", "!(!Host(`h.example.com`))"])
def test_a_negated_matcher_is_never_a_fixed_host(rule):
    """`!Host(h)` serves every host but h: it is never read as a route of h (no member, no app settings) and counts
    as a router that may take any host's requests - a host it can win on is ambiguous (its strictest)."""
    assert apps.expand_rule(rule) is None
    yaml_text = "mode: monitor\napps: {open: {routes: [h.example.com], mode: off}}"
    root = router("root", "Host(`h.example.com`)", ("web",))
    plan = plan_of(yaml_text, root, router("neg", rule, ("web",), priority=1000))
    hp = host_plan(plan, "h.example.com")
    assert hp["ambiguous"].startswith("router neg@file (no fixed host)"), hp
    assert scoping.effective(plan, "h.example.com", "/x")["mode"] == "monitor"
    # it only loses to the host's routers: on its own entrypoint it serves the host's other paths with own settings
    yaml_text = "mode: monitor\napps: {open: {routes: [h.example.com/app], mode: off}}"
    plan = plan_of(yaml_text, router("root", "Host(`h.example.com`) && PathPrefix(`/app`)", ("web",)),
                   router("neg", rule, ("web",), priority=1))  # fmt: skip
    hp = host_plan(plan, "h.example.com")
    assert hp["ambiguous"] == "" and scoping.effective(plan, "h.example.com", "/x")["mode"] == "monitor"
    assert scoping.effective(plan, "h.example.com", "/app")["mode"] == "off"


def test_a_negated_host_inside_an_app_rule_makes_no_route():
    """`Host(a) && !Host(b)` or `Host(a) || !Host(b)`: not Host() [&& PathPrefix()] - no route, the rule may take
    any host."""
    for rule in ("Host(`a.example.com`) && !Host(`b.example.com`)", "Host(`a.example.com`) || !Host(`b.example.com`)",
                 "!HostRegexp(`^a\\.example\\.com$`) && PathPrefix(`/x`)"):  # fmt: skip
        assert apps.expand_rule(rule) is None
        info = scoping._rule_info(rule, {})
        assert info["any_host"] and not info["named"] and not info["regexps"], rule


def test_expand_chain_stops_at_cycles_and_fan_out():
    """A chain that names itself, or chains of chains that fan out, never expand without bound."""
    loop = {"a@docker": {"type": "chain", "members": ["a@docker"] * 50}}
    names, complete = scoping.expand_chain(["a@docker"], loop)
    assert not complete and names == ["a@docker"]
    fan = {f"c{i}@file": {"type": "chain", "members": [f"c{i + 1}@file"] * 6} for i in range(8)}
    names, complete = scoping.expand_chain(["c0@file"], fan)
    assert not complete and len(names) <= scoping.MAX_CHAIN_MEMBERS + 1
    assert scoping.inspected(["a@docker"], WAF, loop) and scoping.inspected(["c0@file"], WAF, fan)
    empty = {f"c{i}@file": {"type": "chain", "members": [f"c{i + 1}@file"] * 20} for i in range(7)}
    empty["c7@file"] = {"type": "chain", "members": []}  # fan-out that ends in an empty chain: no leaf at all
    names, complete = scoping.expand_chain(["c0@file"], empty)
    assert not complete and names == []
    ok = {"c@file": {"type": "chain", "members": ["rt@file", "waf@file"]}, "rt@file": {"type": "headers"}}
    assert scoping.expand_chain(["c@file", "c@file"], ok) == (["rt@file", "waf@file"] * 2, True)


def test_a_long_run_of_negations_is_ambiguous_not_a_recursion_error():
    assert apps.expand_rule("!" * 2000 + "Host(`a.example.com`)") is None
    with pytest.raises(apps.Ambiguous):
        apps.parse_rule("!" * 2000 + "Host(`a.example.com`)")


def test_middleware_types_resolve_chain_members():
    types = scoping.middleware_types([
        {"name": "c@file", "type": "chain", "chain": {"middlewares": ["waf", "x@docker"]}},
        {"name": "h@file", "type": "headers", "headers": {"customRequestHeaders": {"Host": "x"}}},
    ])  # fmt: skip
    assert types["c@file"]["members"] == ["waf@file", "x@docker"]
    assert types["h@file"]["sets_host"] is True


def test_f2_negated_classes_are_not_under_matched():
    assert scoping.regexp_may_match("^[^[:upper:]]+\\.example\\.com$", "api.example.com")
    assert scoping.regexp_may_match("^[^A-Z]+\\.example\\.com$", "api.example.com")
    assert not scoping.regexp_may_match("^[[:digit:]]+\\.example\\.com$", "api.example.com")


def test_f4_a_damaged_snapshot_keeps_members_and_conflicts_strict(settings):
    cfg = config.loads("mode: monitor\napps: {a: {routes: [a.example.com], mode: block, paranoia: 4}, "
                       "b: {routes: [b.example.com]}}")  # fmt: skip
    member = {"app": "a", "via": "automatic", "since": 1.0, "last_seen": 1.0}
    apps.save_state(settings.state_dir, {"m.example.com": member}, {"c.example.com": ["a", "b"]})
    with open(f"{settings.state_dir}/{scoping.SNAPSHOT_FILE}", "w") as f:
        f.write('{"time": 1, "routers": [{"rule": 5}], "services": [], "middlewares": {}}')
    plan = Service(settings).app_plan(cfg)
    for host in ("m.example.com", "c.example.com"):
        assert scoping.effective(plan, host, "/")["paranoia"] == 4, host
