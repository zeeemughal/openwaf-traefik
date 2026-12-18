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


def router(name, rule, entrypoints=("web",), priority=None, provider="file", status="enabled"):
    return {"name": f"{name}@{provider}", "rule": rule, "service": name, "provider": provider, "status": status,
            "entryPoints": list(entrypoints), "priority": priority or len(rule)}  # fmt: skip


def snapshot(*routers, when=NOW):
    return {"time": when, "routers": list(routers), "services": [], "middlewares": {}}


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
        (router("other-ep", "PathPrefix(`/`)", ("bare",), priority=1), "no fixed host"),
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


def traefik_route(routers, raw_host, raw_path, entrypoint):
    """The route (host, path) of the router Traefik picks, or None (404 / another host's router)."""
    host = raw_host.lower().split(":")[0]
    host = host[:-1] if host.endswith(".") else host
    path = traefik_path(raw_path)
    best = None
    for r in routers:
        if entrypoint not in r["entryPoints"]:
            continue
        for h, p in apps.expand_rule(r["rule"]) or []:
            if h == host and path.startswith(p or "/") and (best is None or r["priority"] > best[0]):
                best = (r["priority"], (h, p))
    return best[1] if best else None


def not_looser(got, want):
    return all(not apps.stricter(k, want[k], got[k]) for k in scoping.SETTINGS)


HOSTS = ["a.example.com", "b.example.com"]
PATHS = ["", "/api", "/api/", "/apiary", "/API", "/x", "/x/y", "/a", "/api/v2"]
MODES = ["block", "monitor", "off"]


def random_setup(rng):
    """Random apps on two hosts, each route its own router (random entrypoints; Host-only, path or OR rules)."""
    routes = rng.sample([(h, p) for h in HOSTS for p in PATHS], rng.randint(2, 7))
    apps_cfg, routers = {}, []
    for n, (host, path) in enumerate(routes):
        settings = {"mode": rng.choice(MODES), "paranoia": rng.randint(1, 4), "inbound_threshold": rng.randint(1, 20)}
        apps_cfg[f"app{n}"] = {"routes": [host + path], **settings}
        rule = f"Host(`{host}`)" + (f" && PathPrefix(`{path}`)" if path else "")
        if rng.random() < 0.2:  # an OR with a long other host: a higher priority than its length suggests
            rule = f"(Host(`{host}`) || Host(`zz{'z' * rng.randint(1, 40)}.example.com`))" + (
                f" && PathPrefix(`{path}`)" if path else "")  # fmt: skip
        routers.append(router(f"r{n}", rule, rng.choice([("web",), ("websecure",), ("web", "websecure")])))
    cfg = config.parse({"mode": rng.choice(["block", "monitor"]), "apps": apps_cfg})
    return cfg, routers


RAW_PATHS = ["/", "/api", "/api/x", "/apiary", "/API/x", "//api", "/x/../api", "/%61pi", "/api;x", "/api/./x",
             "/x", "/x/y", "/a", "/api/v2/z", "/api%2Fx", "/apix/../api", "/X", "/.."]  # fmt: skip
RAW_HOSTS = ["a.example.com", "A.EXAMPLE.COM", "a.example.com:80", "a.example.com.", "a.example.com..",
             "b.example.com", "B.example.com:8443"]  # fmt: skip


@pytest.mark.parametrize("seed", range(40))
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
                picked = traefik_route(routers, raw_host, raw_path, entrypoint)
                if picked is None:
                    continue
                want = routes[config.route_key(*picked)]["settings"]
                assert not_looser(got, want), (seed, raw_host, raw_path, entrypoint, picked, got, want)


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
