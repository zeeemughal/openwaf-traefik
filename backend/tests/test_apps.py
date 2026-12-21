# SPDX-License-Identifier: Apache-2.0
"""Apps (0.1.4 A1): config schema and validation, membership (anchors, file `app:` options, automatic joining by
backend URL name / Dokploy app / Traefik service - never by IP), claim precedence, conflicts, per-setting
strictness, grace period and persisted last-known membership, suggested apps, and the CLI / REST / MCP interfaces.

tests/fixtures/dokploy_apps.json: Traefik's API on a Dokploy v0.31.9 test install (an Application with two domains,
a Compose with four, a stack with two; then a redeploy that changed every container IP, and a domain deleted and
re-added, which gives new router names). Host names and addresses are replaced with documentation ones.
"""

import json
import os
from pathlib import Path

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from openwaf import apps, audit, cli, config, discovery, mcp_server
from openwaf.api import create_app
from openwaf.config import ConfigError
from openwaf.service import OpError, Service

with open(os.path.join(os.path.dirname(__file__), "fixtures", "dokploy_apps.json")) as _f:
    FIXTURE = json.load(_f)
TOKEN = "test-token-0123456789abcdef"
H = {"Authorization": f"Bearer {TOKEN}"}
APP = "app-bypass-back-end-feed-vrkcb6"  # the Dokploy Application's appName
COMPOSE = "compose-navigate-cross-platform-pixel-uz4vio"
STACK = "compose-program-auxiliary-monitor-e647f2"
MARKER = {"name": "dokploy-service-app@file", "provider": "file",
          "loadBalancer": {"servers": [{"url": "http://dokploy:3000"}]}}  # fmt: skip


def router(name, rule, service, entrypoints=("web",), middlewares=(), status="enabled"):
    return {"name": name, "rule": rule, "service": service, "entryPoints": list(entrypoints),
            "provider": name.rpartition("@")[2], "status": status, "middlewares": list(middlewares)}  # fmt: skip


def service(name, *urls):
    return {"name": name, "provider": name.rpartition("@")[2], "loadBalancer": {"servers": [{"url": u} for u in urls]}}


def cfg_of(text):
    return config.loads(text)


def routes_of(result):
    return {r["route"]: r for r in result["routes"]}


def compute(cfg, routers, services, middlewares=None, previous=None, now=1000.0):
    return apps.compute(cfg, routers, services, middlewares or {}, previous or {}, now=now)


@pytest.fixture
def enforced(monkeypatch):
    """App settings as A2 will accept them: the per-setting machinery is exercised with real app settings."""
    monkeypatch.setattr(config, "APP_SETTINGS_ENFORCED", True)


# ------------------------------------------------------------------ config
def test_routes_as_strings_or_mappings():
    cfg = cfg_of(
        """
apps:
  shop:
    routes: [Shop.Example.com, "api.example.com/v2", {host: api.example.com, path: /}, {host: b.example.com}]
"""
    )
    assert [r.key for r in cfg.apps["shop"].routes] == ["shop.example.com", "api.example.com/v2", "api.example.com",
                                                        "b.example.com"]  # fmt: skip
    assert cfg.apps["shop"].auto_join is True


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("apps: {Shop: {routes: [a.example.com]}}", "invalid app name"),
        ("apps: {shop: {routes: []}}", "at least one route"),
        ("apps: {shop: {}}", "routes"),
        ("apps: {shop: {routes: ['*.example.com']}}", "Traefik's Host() has no wildcards"),
        ("apps: {shop: {routes: ['a.example.com/x y']}}", "invalid path"),
        ("apps: {shop: {routes: [{host: a.example.com, port: 1}]}}", "unknown route key"),
        ("apps: {shop: {routes: [a.example.com], extra: 1}}", "extra"),
        ("apps: [shop]", "expected a mapping"),
        ("apps: {a: {routes: [x.example.com]}, b: {routes: [x.example.com]}}", "anchor of two apps"),
    ],
)
def test_invalid_apps(text, message):
    with pytest.raises(ConfigError) as error:
        cfg_of(text)
    assert message in str(error.value)


def test_a_path_anchor_and_a_site_on_the_same_host_are_fine():
    cfg = cfg_of("apps: {shop: {routes: [a.example.com/api]}}\nsites: {a.example.com: {mode: block}}")
    assert cfg.apps["shop"].routes[0].key == "a.example.com/api"


def test_a_site_with_only_path_limits_may_stay_next_to_a_whole_host_route():
    cfg = cfg_of("apps: {shop: {routes: [a.example.com]}}\n"
                 "sites: {a.example.com: {limits: {paths: [{path: /upload, body_bytes: 262144}]}}}")  # fmt: skip
    assert cfg.apps["shop"].routes[0].key == "a.example.com"


def test_app_settings_load():
    cfg = cfg_of("apps: {shop: {routes: [a.example.com], mode: monitor, paranoia: 2, limits: {args: 9}}}")
    assert cfg.apps["shop"].settings_set() == ["mode", "paranoia", "limits"]


def test_dump_leaves_apps_out_when_there_are_none():
    """A file written by 0.1.4 must still load in 0.1.3 (which refuses the unknown key `apps`)."""
    text = config.dumps(config.Config())
    assert "apps" not in text
    assert config.loads(text) == config.Config()


def test_dump_writes_apps_compactly_and_round_trips():
    cfg = cfg_of("apps: {shop: {routes: [a.example.com, {host: b.example.com, path: /v2}], auto_join: false}}")
    text = config.dumps(cfg)
    assert "routes:\n    - a.example.com\n    - b.example.com/v2\n    auto_join: false" in text
    assert "paranoia" not in text.split("apps:")[1]
    assert config.loads(text) == cfg


# ------------------------------------------------------------------ rules and Traefik facts
@pytest.mark.parametrize(
    ("rule", "routes"),
    [
        ("Host(`a.example.com`)", [("a.example.com", "")]),
        ("Host(`A.example.com.`)", None),  # a trailing dot in the rule covers more (live check)
        ("host(`A.example.com`)", [("a.example.com", "")]),
        ("Host(`a.example.com`) && PathPrefix(`/api`)", [("a.example.com", "/api")]),
        ("PathPrefix(`/api`) && Host(`a.example.com`)", [("a.example.com", "/api")]),
        ("Host(`a.example.com`) && PathPrefix(`/`)", [("a.example.com", "")]),
        # pure ORs of hosts are expanded (Traefik's priority = the full rule length; A2 uses it)
        ("Host(`a.example.com`) || Host(`b.example.com`)", [("a.example.com", ""), ("b.example.com", "")]),
        ("(Host(`a.example.com`) || Host(`b.example.com`)) && PathPrefix(`/v2`)",
         [("a.example.com", "/v2"), ("b.example.com", "/v2")]),
        ("Host(`a.example.com`, `b.example.com`)", [("a.example.com", ""), ("b.example.com", "")]),
        # anything else gives no route
        ("Host(`a.example.com`) && Path(`/x`)", None),
        ("Host(`a.example.com`) || PathPrefix(`/x`)", None),
        ("Host(`a.example.com`) && PathPrefix(`/a`) && Method(`GET`)", None),
        ("HostRegexp(`^.+\\.example\\.com$`)", None),
        ("!Host(`a.example.com`)", None),
        ("Host(`*.example.com`)", None),
        ("PathPrefix(`/`)", None),
        ("Host(`a.example.com`", None),
        ("", None),
    ],
)  # fmt: skip
def test_expand_rule(rule, routes):
    assert apps.expand_rule(rule) == routes


def test_dokploy_router_names():
    assert apps.dokploy_app({"name": f"{APP}-router-3@file"}) == APP
    assert apps.dokploy_app({"name": f"{APP}-router-websecure-4@file"}) == APP
    assert apps.dokploy_app({"name": f"{COMPOSE}-7-websecure@docker", "entryPoints": ["websecure"]}) == COMPOSE
    assert apps.dokploy_app({"name": f"{STACK}-12-web@swarm", "entryPoints": ["web"]}) == STACK
    # plain Traefik names are not Dokploy's
    assert apps.dokploy_app({"name": "newapp-web@docker", "entryPoints": ["web"]}) == ""
    assert apps.dokploy_app({"name": "shop@file"}) == ""
    assert apps.dokploy_app({"name": "x-3-web@docker", "entryPoints": ["websecure"]}) == ""  # not its entrypoint


def test_dokploy_marker_comes_from_the_file_provider_only():
    assert apps.dokploy_detected(FIXTURE["deploy"]["services"])
    assert not apps.dokploy_detected([{"name": "dokploy-service-app@docker", "provider": "docker"}])
    assert not apps.dokploy_detected([])


@pytest.mark.parametrize(
    ("urls", "names"),
    [
        (["http://shop:80"], True),
        (["http://shop:80", "http://shop-2:80/"], True),
        (["http://198.51.100.4:80"], False),
        (["http://shop:80", "http://198.51.100.4:80"], False),
        (["http://[2001:db8::1]:80"], False),
        (["http://3325256708:80"], False),  # an IP as one number
        (["http://0xc6336404:80"], False),
        ([], False),
    ],
)
def test_rule_a_uses_host_names_only(urls, names):
    assert (apps.name_urls(urls) is not None) is names


# ------------------------------------------------------------------ Dokploy (recorded)
DOKPLOY_APPS = """
apps:
  web: {routes: [afapp.example.com]}
  comp: {routes: [afc.example.com]}
  stack: {routes: [afstack.example.com]}
"""
EXPECTED = {
    "afapp.example.com": ("web", "anchor"),
    "afshared.example.com/api": ("web", "automatic"),  # the Application's second domain: same URL http://<appName>:80
    "afc.example.com": ("comp", "anchor"),
    "afc.example.com/api": ("comp", "automatic"),  # another compose service (container IP): Dokploy app name
    "afc2.example.com": ("comp", "automatic"),  # web + websecure routers, one service each
    "afshared.example.com": ("comp", "automatic"),  # one host split across two apps by path
    "afstack.example.com": ("stack", "anchor"),
    "afstack.example.com/api": ("stack", "automatic"),
}


def membership(result):
    return {k: (r.get("app"), r.get("via")) for k, r in routes_of(result).items() if r["status"] == "member"}


@pytest.mark.parametrize("scenario", ["deploy", "redeploy", "readd"])
def test_dokploy_membership(scenario):
    """Redeploys change every container IP and re-adding a domain renames its routers: membership stays."""
    data = FIXTURE[scenario]
    result, _ = compute(cfg_of(DOKPLOY_APPS), data["routers"], data["services"])
    assert result["dokploy"] is True
    assert membership(result) == EXPECTED
    whys = routes_of(result)
    assert any("same backend URL http://app-bypass-back-end-feed-vrkcb6:80" in w for w in whys[
        "afshared.example.com/api"]["why"])  # fmt: skip
    assert whys["afc2.example.com"]["why"] == [f"same Dokploy app {COMPOSE}"]
    assert {k for k, r in whys.items() if r["status"] == "none"} == {
        "my-first-project-dbgate-32e65d.example.net",
        "my-first-project-wordpress-bfa535.example.net",
        "newapp.test",
    }
    assert result["conflicts"] == [] and result["unsupported"] == []


def test_without_the_dokploy_marker_names_do_not_group():
    """Rule b needs Dokploy's own service in Traefik: plain Traefik router names never group (compose routes have
    container-IP URLs, so nothing else joins them either)."""
    data = FIXTURE["deploy"]
    services = [s for s in data["services"] if s["name"] != "dokploy-service-app@file"]
    result, _ = compute(cfg_of(DOKPLOY_APPS), data["routers"], services)
    assert result["dokploy"] is False
    got = membership(result)
    assert got["afshared.example.com/api"] == ("web", "automatic")  # rule a still works (host name URL)
    for key in ("afc.example.com/api", "afc2.example.com", "afshared.example.com", "afstack.example.com/api"):
        assert key not in got


def test_a_redeploy_keeps_membership_through_the_state(tmp_path):
    data = FIXTURE["deploy"]
    cfg = cfg_of(DOKPLOY_APPS)
    first, state = compute(cfg, data["routers"], data["services"], now=1000)
    assert {e["change"] for e in first["events"]} == {"joined"}
    again = FIXTURE["redeploy"]
    second, state2 = compute(cfg, again["routers"], again["services"], previous=state, now=1060)
    assert second["events"] == []  # nothing joined or left
    assert all(state2[k]["since"] == state[k]["since"] for k in state)


# ------------------------------------------------------------------ never by IP
def two_composes(ip_a, ip_b, dokploy=False):
    """Two Dokploy-style composes (shop and blog), each with two domains, URLs = container IPs."""
    routers = [
        router("shop-1-web@docker", "Host(`shop.example.com`)", "shop-1-web", ["web"]),
        router("shop-2-web@docker", "Host(`shop.example.com`) && PathPrefix(`/api`)", "shop-2-web", ["web"]),
        router("blog-3-web@docker", "Host(`blog.example.com`)", "blog-3-web", ["web"]),
        router("blog-4-web@docker", "Host(`www.blog.example.com`)", "blog-4-web", ["web"]),
    ]
    services = [
        service("shop-1-web@docker", f"http://{ip_a}:80"),
        service("shop-2-web@docker", f"http://{ip_a}:80"),
        service("blog-3-web@docker", f"http://{ip_b}:80"),
        service("blog-4-web@docker", f"http://{ip_b}:80"),
    ]
    return routers, services + ([MARKER] if dokploy else [])


@pytest.mark.parametrize("dokploy", [False, True])
def test_an_ip_swap_between_two_composes_does_not_move_membership(dokploy):
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}")
    before, state = compute(cfg, *two_composes("198.51.100.3", "198.51.100.4", dokploy))
    after, _ = compute(cfg, *two_composes("198.51.100.4", "198.51.100.3", dokploy), previous=state, now=1010)
    assert membership(before) == membership(after)
    assert after["events"] == []
    joined = membership(after)
    if dokploy:  # rule b: same Dokploy app name
        assert joined["shop.example.com/api"] == ("shop", "automatic")
        assert joined["www.blog.example.com"] == ("blog", "automatic")
    else:  # the same IP is never a reason to join: shown as a possible member only
        assert "shop.example.com/api" not in joined and "www.blog.example.com" not in joined
        shop = next(a for a in after["apps"] if a["name"] == "shop")
        assert [p["route"] for p in shop["possible_members"]] == ["shop.example.com/api"]


def test_the_same_ip_never_joins_even_across_apps():
    """Both apps' backends on one IP:port (a reused address): no automatic join, no conflict."""
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    routers = [
        router("a@docker", "Host(`shop.example.com`)", "a"),
        router("b@docker", "Host(`other.example.com`)", "b"),
    ]
    services = [service("a@docker", "http://198.51.100.9:80"), service("b@docker", "http://198.51.100.9:80")]
    result, _ = compute(cfg, routers, services)
    assert routes_of(result)["other.example.com"]["status"] == "none"


# ------------------------------------------------------------------ claims
FILES = [
    router("shop@file", "Host(`shop.example.com`)", "shop-svc", ["websecure"]),
    router("shop-web@file", "Host(`shop.example.com`)", "shop-svc", ["web"]),
    router("api@file", "Host(`api.example.com`) && PathPrefix(`/v2`)", "shop-svc", ["websecure"]),
    router("blog@file", "Host(`blog.example.com`)", "blog-svc", ["websecure"]),
]
FILE_SERVICES = [service("shop-svc@file", "http://shop:8080"), service("blog-svc@file", "http://blog:80")]


def test_rule_c_same_service_and_pure_or_expansion():
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    routers = [*FILES, router("multi@file", "Host(`shop.example.com`) || Host(`www.shop.example.com`)", "multi-svc")]
    services = [*FILE_SERVICES, service("multi-svc@file", "http://198.51.100.20:80")]
    result, _ = compute(cfg, routers, services)
    got = routes_of(result)
    assert got["api.example.com/v2"]["app"] == "shop"
    assert "same Traefik service shop-svc@file" in got["api.example.com/v2"]["why"]
    # Host(a) || Host(b) with a = anchor is NOT an anchor router (spec v3 #4: its rule must equal the anchor), so
    # its service brings nothing; b joins through rule c of the router itself (shop-svc is shared below)
    assert got["www.shop.example.com"]["status"] == "none"
    routers.append(router("www@file", "Host(`www.shop.example.com`)", "shop-svc"))
    joined = routes_of(compute(cfg, routers, services)[0])["www.shop.example.com"]
    assert joined["app"] == "shop" and "same Traefik service shop-svc@file" in joined["why"]


def test_auto_join_off_takes_anchors_only():
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com], auto_join: false}}")
    result, _ = compute(cfg, FILES, FILE_SERVICES)
    assert routes_of(result)["api.example.com/v2"]["status"] == "none"


def test_two_apps_claiming_one_route_is_a_conflict():
    """api.example.com/v2 shares shop's service and blog's backend URL: it joins neither."""
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}")
    services = [service("shop-svc@file", "http://shop:8080"), service("blog-svc@file", "http://shop:8080")]
    result, _ = compute(cfg, FILES, services)
    got = routes_of(result)["api.example.com/v2"]
    assert got["status"] == "conflict" and got["claimants"] == ["blog", "shop"] and "app" not in got
    assert result["conflicts"] == [got]
    assert all(app["routes"].count("api.example.com/v2") == 0 for app in result["apps"])


def test_web_and_websecure_resolving_to_different_apps_is_a_conflict():
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}")
    routers = [
        *FILES,
        router("x-web@file", "Host(`x.example.com`)", "shop-svc", ["web"]),
        router("x-secure@file", "Host(`x.example.com`)", "blog-svc", ["websecure"]),
    ]
    result, _ = compute(cfg, routers, FILE_SERVICES)
    got = routes_of(result)["x.example.com"]
    assert got["status"] == "conflict" and got["claimants"] == ["blog", "shop"]
    assert got["routers"] == ["x-secure@file", "x-web@file"]


def test_claim_precedence_anchor_then_file_option_then_automatic():
    middlewares = {
        "openwaf@file": {"wafUrl": "http://openwaf-engine:8080"},
        "to-blog@file": {"settingsOnly": "true", "app": "blog"},
        "label-blog@docker": {"settingsOnly": "true", "app": "blog"},
    }
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}")
    routers = [
        router("shop@file", "Host(`shop.example.com`)", "shop-svc", middlewares=["to-blog@file", "openwaf@file"]),
        router("api@file", "Host(`api.example.com`)", "shop-svc", middlewares=["to-blog@file", "openwaf@file"]),
        router("lbl@docker", "Host(`lbl.example.com`)", "shop-svc@file", middlewares=["label-blog@docker"]),
        router("blog@file", "Host(`blog.example.com`)", "blog-svc"),
    ]
    result, _ = compute(cfg, routers, FILE_SERVICES, middlewares)
    got = routes_of(result)
    # an anchor wins over a file option (shown as ignored)
    assert (got["shop.example.com"]["app"], got["shop.example.com"]["via"]) == ("shop", "anchor")
    assert "also claimed by blog (ignored: an anchor wins)" in got["shop.example.com"]["why"]
    # a file option wins over automatic joining (same service as shop's anchor)
    assert (got["api.example.com"]["app"], got["api.example.com"]["via"]) == ("blog", "file option")
    # an option from labels is automatic-level: with shop's same-service claim, a conflict
    assert got["lbl.example.com"]["status"] == "conflict"
    # ... and ignored when labels are not allowed
    cfg2 = cfg_of(
        "labels: {allowed: false}\napps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}"
    )
    result2, _ = compute(cfg2, routers, FILE_SERVICES, middlewares)
    assert routes_of(result2)["lbl.example.com"]["app"] == "shop"


def test_an_option_naming_an_unknown_app_is_ignored():
    middlewares = {"x@file": {"settingsOnly": "true", "app": "nope"}}
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    routers = [router("other@file", "Host(`other.example.com`)", "other", middlewares=["x@file"])]
    result, _ = compute(cfg, routers, [], middlewares)
    assert routes_of(result)["other.example.com"]["status"] == "none"


def test_disabled_and_unsupported_routers():
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    routers = [
        *FILES,
        router("off@file", "Host(`off.example.com`)", "shop-svc", status="disabled"),
        router("rx@file", "Host(`rx.example.com`) && PathRegexp(`^/a`)", "shop-svc"),
    ]
    result, _ = compute(cfg, routers, FILE_SERVICES)
    assert "off.example.com" not in routes_of(result)
    assert result["unsupported"] == [{"router": "rx@file", "rule": "Host(`rx.example.com`) && PathRegexp(`^/a`)"}]


def test_an_anchor_without_a_router_is_listed():
    result, _ = compute(cfg_of("apps: {shop: {routes: [gone.example.com]}}"), [], [])
    got = routes_of(result)["gone.example.com"]
    assert got["status"] == "member" and got["routers"] == []
    assert "no Traefik router has this rule right now" in got["why"]


# ------------------------------------------------------------------ settings per setting
def test_settings_per_setting(enforced):
    """An automatic member keeps every setting where it is stricter than the app (pending loosening); an anchor
    takes the app's settings; a conflict gets the strictest of the claimants and its own."""
    cfg = cfg_of(
        """
mode: block
paranoia: 1
sites:
  api.example.com: {mode: block, paranoia: 1, inbound_threshold: 3}
apps:
  shop: {routes: [shop.example.com], mode: monitor, paranoia: 3, inbound_threshold: 10}
  blog: {routes: [blog.example.com], mode: off, paranoia: 2, limits: {args: 50}}
"""
    )
    result, _ = compute(cfg, FILES, FILE_SERVICES)
    got = routes_of(result)
    api = got["api.example.com/v2"]  # automatic member of shop
    assert api["settings"] == {"mode": "block", "paranoia": 3, "inbound_threshold": 3, "body_bytes": 131072,
                               "args": 1000}  # fmt: skip
    assert api["pending"] == ["mode", "inbound_threshold"]
    assert api["own"]["mode"] == "block"
    shop = got["shop.example.com"]  # anchor: the app's settings, looser or not
    assert shop["settings"]["mode"] == "monitor" and shop["pending"] == []
    # conflict: strictest of shop, blog and its own
    services = [service("shop-svc@file", "http://shop:8080"), service("blog-svc@file", "http://shop:8080")]
    conflict = routes_of(compute(cfg, FILES, services)[0])["api.example.com/v2"]
    assert conflict["status"] == "conflict"
    assert conflict["settings"] == {"mode": "block", "paranoia": 3, "inbound_threshold": 3, "body_bytes": 131072,
                                    "args": 50}  # fmt: skip


def test_strictness_order():
    assert apps.strictest("mode", ["off", "block", "monitor"]) == "block"
    assert apps.strictest("mode", ["off", "monitor"]) == "monitor"
    assert apps.strictest("paranoia", [1, 4, 2]) == 4
    for name in ("inbound_threshold", "body_bytes", "args"):
        assert apps.strictest(name, [5, 3, 9]) == 3
    assert apps.stricter("mode", "block", "monitor") and not apps.stricter("mode", "monitor", "monitor")


def test_without_app_settings_a_stricter_site_is_pending():
    """In A1 apps inherit the global settings: a route whose host has a stricter sites: entry keeps it."""
    cfg = cfg_of("mode: monitor\nsites: {api.example.com: {mode: block}}\napps: {shop: {routes: [shop.example.com]}}")
    got = routes_of(compute(cfg, FILES, FILE_SERVICES)[0])["api.example.com/v2"]
    assert got["settings"]["mode"] == "block" and got["pending"] == ["mode"]


# ------------------------------------------------------------------ grace period and state
def test_grace_period_when_the_routers_disappear():
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    first, state = compute(cfg, FILES, FILE_SERVICES, now=1000)
    assert routes_of(first)["api.example.com/v2"]["app"] == "shop"
    gone = [r for r in FILES if r["name"] != "api@file"]
    during, state = compute(cfg, gone, FILE_SERVICES, previous=state, now=1300)
    kept = routes_of(during)["api.example.com/v2"]
    assert kept["status"] == "member" and kept["stale"] is True and kept["routers"] == []
    assert during["events"] == []
    still, state = compute(cfg, gone, FILE_SERVICES, previous=state, now=1000 + apps.GRACE_SECONDS + 1)
    assert routes_of(still)["api.example.com/v2"]["stale"]  # the grace period runs from when it was seen missing
    after, state = compute(cfg, gone, FILE_SERVICES, previous=state, now=1300 + apps.GRACE_SECONDS)
    assert "api.example.com/v2" not in routes_of(after)
    assert after["events"] == [{"route": "api.example.com/v2", "app": "shop", "change": "left",
                                "why": "missing for longer than the grace period"}]  # fmt: skip
    assert "api.example.com/v2" not in state


def test_a_traefik_outage_does_not_shorten_the_grace_period():
    """Traefik unreadable for an hour (nothing computed), then the first read sees the router gone: the route is
    kept for the full grace period from then on."""
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    _, state = compute(cfg, FILES, FILE_SERVICES, now=1000)
    gone = [r for r in FILES if r["name"] != "api@file"]
    first, state = compute(cfg, gone, FILE_SERVICES, previous=state, now=4600)
    assert routes_of(first)["api.example.com/v2"]["stale"] and first["events"] == []
    assert state["api.example.com/v2"]["missing_since"] == 4600
    back, state = compute(cfg, FILES, FILE_SERVICES, previous=state, now=4700)
    assert back["events"] == [] and "missing_since" not in state["api.example.com/v2"]


def test_grace_period_when_the_service_is_briefly_missing():
    """A redeploy: the router is still there but its service is not (rule a cannot be checked)."""
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    routers = [
        router("shop@file", "Host(`shop.example.com`)", "s1"),
        router("api@file", "Host(`api.example.com`)", "s2"),
    ]
    services = [service("s1@file", "http://shop:80"), service("s2@file", "http://shop:80")]
    _, state = compute(cfg, routers, services, now=1000)
    during, state = compute(cfg, routers, services[:1], previous=state, now=1100)
    got = routes_of(during)["api.example.com"]
    assert got["stale"] and got["app"] == "shop" and got["routers"] == ["api@file"]
    back, _ = compute(cfg, routers, services, previous=state, now=1200)
    assert back["events"] == [] and not routes_of(back)["api.example.com"].get("stale")


def test_leaving_for_a_conflict_or_a_removed_app_is_immediate():
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}")
    _, state = compute(cfg, FILES, FILE_SERVICES, now=1000)
    services = [service("shop-svc@file", "http://shop:8080"), service("blog-svc@file", "http://shop:8080")]
    conflict, _ = compute(cfg, FILES, services, previous=state, now=1010)
    assert routes_of(conflict)["api.example.com/v2"]["status"] == "conflict"
    assert {"route": "api.example.com/v2", "app": "shop", "change": "left", "why": "conflict: blog, shop"} in conflict[
        "events"]  # fmt: skip
    removed, _ = compute(cfg_of("apps: {blog: {routes: [blog.example.com]}}"), FILES, FILE_SERVICES, previous=state,
                         now=1010)  # fmt: skip
    assert routes_of(removed)["api.example.com/v2"]["status"] == "none"
    assert {e["why"] for e in removed["events"]} == {"the app was removed"}


def test_state_file_round_trip_and_damage(tmp_path):
    state_dir = str(tmp_path / "state")
    assert apps.load_state(state_dir) == {}
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    _, state = compute(cfg, FILES, FILE_SERVICES)
    apps.save_state(state_dir, state)
    assert apps.load_state(state_dir) == state
    assert oct(os.stat(apps.state_path(state_dir)).st_mode & 0o777) == "0o600"
    for damage in ("not json", "[]", '{"routes": []}', '{"routes": {"a": 1, "b": {"app": 2, "last_seen": 1}}}'):
        with open(apps.state_path(state_dir), "w") as f:
            f.write(damage)
        assert apps.load_state(state_dir) == {}


def test_state_loss_recomputes_from_traefik():
    """Without the state, membership comes back from Traefik (and anchors from openwaf.yml); only the grace period
    of routes that are gone right now is lost."""
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}}")
    first, _state = compute(cfg, FILES, FILE_SERVICES, now=1000)
    lost, _ = compute(cfg, FILES, FILE_SERVICES, previous={}, now=1100)
    assert membership(lost) == membership(first)
    assert {e["change"] for e in lost["events"]} == {"joined"}


def test_state_is_bounded(tmp_path):
    state = {f"h{i}.example.com": {"app": "a", "via": "automatic", "since": i, "last_seen": i} for i in range(6000)}
    apps.save_state(str(tmp_path), state)
    loaded = apps.load_state(str(tmp_path))
    assert len(loaded) == apps.MAX_STATE_ROUTES and "h5999.example.com" in loaded


# ------------------------------------------------------------------ suggestions
def test_suggested_apps_before_any_app_exists():
    data = FIXTURE["deploy"]
    result, _ = compute(config.Config(), data["routers"], data["services"])
    got = {s["name"]: s["routes"] for s in result["suggestions"]}
    assert got == {
        APP: ["afapp.example.com", "afshared.example.com/api"],
        COMPOSE: ["afc.example.com", "afc.example.com/api", "afc2.example.com", "afshared.example.com"],
        STACK: ["afstack.example.com", "afstack.example.com/api"],
    }
    first = result["suggestions"][0]
    assert first["command"] == f"openwaf app configure {first['id']} --name {first['name']}"
    assert len(first["id"]) == 12


def test_suggestions_skip_claimed_routes():
    data = FIXTURE["deploy"]
    result, _ = compute(cfg_of(DOKPLOY_APPS), data["routers"], data["services"])
    assert result["suggestions"] == []


# ------------------------------------------------------------------ service and interfaces
@pytest.fixture
def traefik(basic_config, monkeypatch):
    """The recorded Dokploy API behind OPENWAF_TRAEFIK_API (`.data` can be swapped, `.down` makes it fail)."""

    class Fake:
        data = FIXTURE["deploy"]
        down = False

        def __call__(self, url, timeout=5.0, auth=""):
            if self.down:
                raise OSError("connection refused")
            if "/middlewares" in url:
                return [{"name": "openwaf@file", "plugin": {"openwaf": {"wafUrl": "http://openwaf-engine:8080"}}}]
            if "/services" in url:
                return self.data["services"] if url.endswith("page=1") else []
            if "/tcp/" in url:
                return []
            return self.data["routers"] if url.endswith("page=1") else []

    fake = Fake()
    monkeypatch.setattr(discovery, "http_get_json", fake)
    basic_config.traefik_api = "http://traefik:8080"
    monkeypatch.setenv("OPENWAF_TRAEFIK_API", basic_config.traefik_api)  # the CLI reads the environment
    basic_config.fake = fake  # type: ignore[attr-defined]
    return basic_config


def test_service_configure_then_confirm(traefik, watcher):
    svc = Service(traefik)
    suggestion = next(s for s in svc.apps()["suggestions"] if s["name"] == COMPOSE)
    preview = Service(traefik, dry_run=True).app_configure(suggestion["id"], "comp")
    assert preview["dry_run"] and "+apps:" in preview["diff"] and not svc.load().apps
    result = svc.app_configure(suggestion["id"], "comp")
    assert result["ok"] and result["change"]["routes"] == suggestion["routes"]
    assert [r.key for r in svc.load().apps["comp"].routes] == suggestion["routes"]
    with pytest.raises(OpError, match="exists already"):
        svc.app_configure(next(s for s in svc.apps()["suggestions"])["id"], "comp")
    with pytest.raises(OpError, match="no suggested app") as error:
        svc.app_configure("000000000000")
    assert error.value.status == 404
    trail = [(t["interface"], t["command"], t["result"]["ok"]) for t in audit.tail(traefik.audit_trail)]
    assert ("cli", "app configure", True) in trail


def test_configure_moves_a_hosts_site_settings_into_the_app(traefik, watcher):
    """One host, one configuration: the sites: settings of a host in a suggested group move into the app - the
    strictest of each setting - in the same write; the preview shows it."""
    Service(traefik).site_set("afc2.example.com", mode="block", paranoia=3)
    with open(traefik.config_file, "a") as f:
        f.write("mode: monitor\n")
    svc = Service(traefik)
    suggestion = next(s for s in svc.apps()["suggestions"] if s["name"] == COMPOSE)
    preview = Service(traefik, dry_run=True).app_configure(suggestion["id"], "comp")
    assert preview["change"]["moved_from_sites"]["afc2.example.com"]["mode"] == ["block", "monitor", "block"]
    assert "-  afc2.example.com:" in preview["diff"] or "afc2.example.com:" in preview["diff"]
    svc.app_configure(suggestion["id"], "comp")
    cfg = svc.load()
    assert "afc2.example.com" not in cfg.sites
    assert (cfg.apps["comp"].mode, cfg.apps["comp"].paranoia) == ("block", 3)


def test_moving_a_site_with_aliases_is_refused(basic_config, watcher):
    with open(basic_config.config_file, "a") as f:
        f.write("  shop.example.com: {mode: block, aliases: [www.shop.example.com]}\n")
    with pytest.raises(OpError, match="split the site first"):
        Service(basic_config).app_set("shop", ["www.shop.example.com"])


def test_loosening_anchors_are_listed(basic_config, watcher):
    """basic config: global block, monitor.example.com a monitor site. An app in monitor mode loosens an anchor
    host that had block - listed in the result and warned about."""
    with pytest.raises(OpError, match=r"less strict: new\.example\.com/api: mode"):
        Service(basic_config).app_set("loose", ["new.example.com/api"], settings={"mode": "monitor"})
    preview = Service(basic_config, dry_run=True).app_set(
        "loose", ["new.example.com/api"], settings={"mode": "monitor"}
    )
    assert preview["change"]["loosens"] == {"new.example.com/api": ["mode"]}
    result = Service(basic_config).app_set("loose", ["new.example.com/api"], settings={"mode": "monitor"},
                                           confirm_looser=True)  # fmt: skip
    assert result["change"]["loosens"] == {"new.example.com/api": ["mode"]}
    assert "looser" in result["warnings"][0]


def test_service_confirm_writes_an_anchor(traefik, watcher):
    with open(traefik.config_file, "a") as f:
        f.write("apps: {comp: {routes: [afc2.example.com]}}\n")
    svc = Service(traefik)
    assert routes_of(svc.apps())["afc.example.com/api"]["via"] == "automatic"
    with pytest.raises(OpError, match="not an automatic member"):
        svc.app_confirm("comp", "afapp.example.com")
    svc.app_confirm("comp", "afc.example.com/api")
    assert "afc.example.com/api" in [r.key for r in svc.load().apps["comp"].routes]
    assert routes_of(svc.apps())["afc.example.com/api"]["via"] == "anchor"
    # confirming a whole host that has its own sites: entry moves them into the app (the strictest)
    Service(traefik).site_set("afc.example.com", mode="block", paranoia=4)
    result = svc.app_confirm("comp", "afc.example.com")
    assert result["change"]["moved_from_sites"]["afc.example.com"]["paranoia"] == [4, 1, 4]
    assert "afc.example.com" not in svc.load().sites and svc.load().apps["comp"].paranoia == 4


def test_service_records_joins_and_keeps_last_known_when_traefik_is_down(traefik, watcher):
    with open(traefik.config_file, "a") as f:
        f.write(DOKPLOY_APPS)
    svc = Service(traefik)
    svc.apps()
    joins = [t for t in audit.tail(traefik.audit_trail, 100) if t["interface"] == "discovery"]
    assert len(joins) == 5 and all(t["command"] == "app membership: joined" for t in joins)
    svc.apps()  # nothing changed: no new entries
    assert len([t for t in audit.tail(traefik.audit_trail, 100) if t["interface"] == "discovery"]) == 5
    saved = apps.load_state(traefik.state_dir)
    traefik.fake.down = True
    down = svc.apps()
    assert down["discovery"].startswith("unverified: ")
    assert membership(down) == EXPECTED
    assert all(r.get("stale") for r in down["routes"] if r["via"] != "anchor")
    assert apps.load_state(traefik.state_dir) == saved  # untouched


def test_dry_run_reads_never_write_state(traefik):
    Service(traefik, dry_run=True).apps()
    assert not os.path.exists(apps.state_path(traefik.state_dir))


def test_discovery_off_lists_anchors(basic_config):
    with open(basic_config.config_file, "a") as f:
        f.write("apps: {shop: {routes: [shop.example.com]}}\n")
    result = Service(basic_config).apps()
    assert result["discovery"] == "off" and result["enforced"] is True and result["note"] == ""
    assert membership(result) == {"shop.example.com": ("shop", "anchor")}


def test_app_set_and_remove(basic_config, watcher):
    svc = Service(basic_config)
    svc.app_set("shop", ["shop.example.com", "api.example.com/v2"])
    svc.app_set("shop", ["www.shop.example.com"], ["api.example.com/v2"], auto_join=False)
    app = svc.load().apps["shop"]
    assert [r.key for r in app.routes] == ["shop.example.com", "www.shop.example.com"] and not app.auto_join
    with pytest.raises(OpError, match="is not a route of app shop"):
        svc.app_set("shop", remove_routes=["nope.example.com"])
    with pytest.raises(OpError, match="needs at least one route"):
        svc.app_set("shop", remove_routes=["shop.example.com", "www.shop.example.com"])
    # basic config: app.example.com is a block site. Without Traefik's routes OpenWAF cannot tell whether the host
    # has routes outside the app: the site's settings stay its own (a move never loosens other routes)
    moved = svc.app_set("other", ["app.example.com"])
    assert moved["change"]["moved_from_sites"]["app.example.com"]["site_kept"] is True
    assert svc.load().sites["app.example.com"].mode == "block"
    svc.app_remove("other")
    svc.app_remove("shop")
    assert not svc.load().apps and "apps" not in Path(basic_config.config_file).read_text()
    with pytest.raises(OpError, match="no app"):
        svc.app_remove("shop")


def test_cli_app(traefik, watcher, capsys):
    assert cli.main(["app", "list"]) == 0
    out = capsys.readouterr().out
    assert "NOTE:" not in out and "Dokploy detected" in out
    assert f"suggested app {COMPOSE}" in out and "openwaf app configure" in out
    assert cli.main(["app", "set", "shop", "--route", "afapp.example.com"]) == 0
    assert cli.main(["app", "list"]) == 0
    out = capsys.readouterr().out
    assert "app shop (auto_join)" in out and "afshared.example.com/api" in out and "same backend URL" in out
    assert cli.main(["app", "set", "shop"]) == 2
    assert cli.main(["--json", "app", "list"]) == 0
    assert json.loads(capsys.readouterr().out)["apps"][0]["name"] == "shop"
    assert cli.main(["app", "remove", "shop"]) == 0


def test_rest_app(traefik, watcher):
    client = TestClient(create_app(TOKEN, traefik))
    got = client.get("/api/apps", headers=H).json()
    assert got["enforced"] is True and len(got["suggestions"]) == 3 and got["plan"]["source"] == "none"
    sid = got["suggestions"][0]["id"]
    preview = client.post(f"/api/apps/suggestions/{sid}/configure?dry_run=true", headers=H, json={"name": "a1"})
    assert preview.status_code == 200 and preview.json()["dry_run"]
    r = client.post(f"/api/apps/suggestions/{sid}/configure", headers=H, json={"name": "a1"})
    assert r.status_code == 200 and r.json()["change"]["app"] == "a1"
    assert client.put("/api/apps/b1", headers=H, json={"add_routes": ["afc.example.com"]}).status_code == 200
    r = client.put("/api/apps/b1", headers=H, json={"mode": "monitor", "paranoia": 2})
    assert r.status_code == 409 and "less strict" in r.json()["error"]
    r = client.put("/api/apps/b1", headers=H, json={"mode": "monitor", "paranoia": 2, "confirm_looser": True})
    assert r.status_code == 200 and r.json()["change"]["settings"]["mode"] == "monitor"
    assert client.put("/api/apps/b1", headers=H, json={"mode": "nope"}).status_code == 422
    assert client.put("/api/apps/Bad", headers=H, json={"add_routes": ["x.example.com"]}).status_code == 409
    r = client.post("/api/apps/b1/confirm", headers=H, json={"route": "afc2.example.com"})
    assert r.status_code == 200
    assert client.delete("/api/apps/b1", headers=H).status_code == 409  # paranoia 2 -> 1: needs confirmation
    assert client.delete("/api/apps/b1?confirm_looser=true", headers=H).status_code == 200
    assert client.delete("/api/apps/b1", headers=H).status_code == 409
    assert client.get("/api/apps").status_code == 401


def test_mcp_app_tools(traefik, watcher):
    async def main():
        async with Client(mcp_server.build(lambda: Service(traefik, interface="mcp"))) as c:
            listed = await c.call_tool("apps", {})
            sid = listed.structured_content["suggestions"][0]["id"]
            made = await c.call_tool("app_configure", {"suggestion": sid, "name": "m1"})
            added = await c.call_tool("app_set", {"name": "m2", "add_routes": ["afc.example.com"]})
            bad = await c.call_tool("app_set", {"name": "m3", "add_routes": ["*.example.com"]})
            confirm = await c.call_tool("app_confirm", {"name": "m2", "route": "afc2.example.com"})
            removed = await c.call_tool("app_remove", {"name": "m2"})
            return listed, made, added, bad, confirm, removed

    listed, made, added, bad, confirm, removed = anyio.run(main)
    assert not listed.is_error and listed.structured_content["dokploy"] is True
    assert not made.is_error and not added.is_error and not confirm.is_error and not removed.is_error
    assert bad.is_error and "wildcards" in bad.content[0].text
    commands = [t["command"] for t in audit.tail(traefik.audit_trail, 100) if t["interface"] == "mcp"]
    assert commands == ["app configure", "app set", "app set", "app confirm", "app remove"]


# ------------------------------------------------------------------ review of PR #61 (regressions)
with open(os.path.join(os.path.dirname(__file__), "fixtures", "traefik_rule_precedence.json")) as _f:
    PRECEDENCE = json.load(_f)


def _predicted(routes, host, path):
    """Does a route list (expand_rule) match this request the way Traefik routes it: host compared without port /
    trailing dot, case-insensitive; PathPrefix a plain string prefix."""
    request_host = host.lower().split(":")[0]
    request_host = request_host[:-1] if request_host.endswith(".") else request_host  # one trailing dot only
    routing_path = _routing_path(path)
    return any(h == request_host and routing_path.startswith(p or "/") for h, p in routes)


UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _routing_path(path):
    """Traefik's routing path: unreserved %XX decoded, other escapes upper-cased."""
    import re

    def one(found):
        char = chr(int(found.group(1), 16))
        return char if char in UNRESERVED else "%" + found.group(1).upper()

    return re.sub(r"%([0-9A-Fa-f]{2})", one, path)


@pytest.mark.parametrize("case", PRECEDENCE["results"], ids=lambda c: c["rule"])
def test_expand_rule_matches_a_live_traefik(case):
    """M-1: table recorded from a live traefik:v3.8.1 (one entrypoint per rule, the rule's router -> whoami A, a
    priority-1 catch-all -> whoami B). Either the parser gives the exact routes Traefik matches, or the rule is
    ambiguous (None) - never a guess."""
    routes = apps.expand_rule(case["rule"])
    if case["expect"] == "ambiguous":
        assert routes is None
        return
    assert routes is not None
    for request in case["requests"]:
        assert _predicted(routes, request["host"], request["path"]) == request["matched"], request


def test_precedence_both_orders():
    a, b = "Host(`a.example.com`)", "Host(`b.example.com`)"
    assert apps.expand_rule(f"{a} || {b} && PathPrefix(`/x`)") == [("a.example.com", ""), ("b.example.com", "/x")]
    assert apps.expand_rule(f"PathPrefix(`/x`) && {a} || {b}") == [("a.example.com", "/x"), ("b.example.com", "")]
    assert apps.expand_rule(f"({a} || {b}) && PathPrefix(`/x`)") == [("a.example.com", "/x"), ("b.example.com", "/x")]


@pytest.mark.parametrize(
    "rule",
    [
        "(" * 33 + "Host(`a.example.com`)" + ")" * 33,  # deeper than MAX_RULE_DEPTH
        "Host(`a.example.com`) || " * 400 + "Host(`b.example.com`)",  # longer than MAX_RULE_LENGTH
        "Host(`" + "a" * 60 + "." + ".".join(["b" * 60] * 4) + "`)",  # a host over 253 characters
        'Host("a\\.example.com")',  # an escape in a quoted string
        "Host(`a.example.com`) && PathPrefix(`/x`) && PathPrefix(`/y`)",
        "Host(`a.example.com`) && Host(`b.example.com`)",
        "Host(`a.example.com`) && Method(`GET`)",
        "Host(`a.example.com`) && !PathPrefix(`/x`)",
    ],
)
def test_ambiguous_rules_give_no_route(rule):
    assert apps.expand_rule(rule) is None


def test_deep_nesting_is_cheap():
    """L-4: 10 000 nested parentheses are refused quickly (depth / length limits, linear tokenizer)."""
    import time

    start = time.monotonic()
    assert apps.expand_rule("(" * 10000 + "Host(`a.example.com`)" + ")" * 10000) is None
    assert time.monotonic() - start < 0.5


def test_mixed_ip_forms_are_ips():
    for host in ("127.0x0.0.1", "0177.0.0.1", "10.1", "0x7f.1"):
        assert apps.is_ip_host(host), host
    assert not apps.is_ip_host("app-1") and not apps.is_ip_host("cafe")


OPTION_MW = {"waf@file": {"wafUrl": "http://engine:8080"}, "to-blog@file": {"settingsOnly": "true", "app": "blog"}}


def test_a_file_option_is_authoritative_only_on_a_file_router():
    """L-0: a Docker router that chains the admin's file middleware gets an automatic (tighten-only) claim."""
    cfg = cfg_of("apps: {shop: {routes: [shop.example.com]}, blog: {routes: [blog.example.com]}}")
    routers = [
        router("blog@file", "Host(`blog.example.com`)", "blog-svc"),
        router("f@file", "Host(`f.example.com`)", "f", middlewares=["to-blog@file"]),
        router("d@docker", "Host(`d.example.com`)", "d", middlewares=["to-blog@file"]),
    ]
    got = routes_of(compute(cfg, routers, [], OPTION_MW)[0])
    assert (got["f.example.com"]["app"], got["f.example.com"]["via"]) == ("blog", "file option")
    assert (got["d.example.com"]["app"], got["d.example.com"]["via"]) == ("blog", "automatic")


def test_an_option_never_joins_an_app_without_auto_join():
    """L-1: with auto_join off only anchors and authoritative (file router + file middleware) options join; the
    ignored option is shown on the route."""
    cfg = cfg_of("apps: {blog: {routes: [blog.example.com], auto_join: false}}")
    middlewares = {**OPTION_MW, "lbl@docker": {"settingsOnly": "true", "app": "blog"}}
    routers = [
        router("l@docker", "Host(`l.example.com`)", "l", middlewares=["lbl@docker"]),
        router("d@docker", "Host(`d.example.com`)", "d", middlewares=["to-blog@file"]),
        router("f@file", "Host(`f.example.com`)", "f", middlewares=["to-blog@file"]),
    ]
    got = routes_of(compute(cfg, routers, [], middlewares)[0])
    for key in ("l.example.com", "d.example.com"):
        assert got[key]["status"] == "none"
        assert any("ignored: blog has auto_join off" in w for w in got[key]["why"]), got[key]
    assert got["f.example.com"]["via"] == "file option"


def test_anchor_routers_have_exactly_the_anchor_rule():
    """L-2b (spec v3 #4): `Host(anchor) || Host(evil)` on a label router does not make its service the app's."""
    cfg = cfg_of("apps: {strict: {routes: [a.example.com]}}")
    routers = [
        router("a@file", "Host(`a.example.com`)", "sa"),
        router("hij@docker", "Host(`a.example.com`) || Host(`evil.example.com`)", "victim-b-svc"),
        router("vb@docker", "Host(`victimb.example.com`)", "victim-b-svc"),
    ]
    got = routes_of(compute(cfg, routers, [])[0])
    assert got["evil.example.com"]["status"] == "none" and got["victimb.example.com"]["status"] == "none"


def test_suggestions_say_why_and_flag_label_only_routes():
    """L-2: a Docker router named like a Dokploy app (labels can do that) is listed as label-only evidence."""
    services = [
        MARKER,
        service("app-x-service-3@file", "http://app-x:80"),
        service("app-x-service-4@file", "http://app-x:80"),
    ]
    routers = [
        router("app-x-router-3@file", "Host(`shop.example.com`)", "app-x-service-3"),
        router("app-x-router-4@file", "Host(`www.shop.example.com`)", "app-x-service-4"),
        router("app-x-77-web@docker", "Host(`evil.example.com`)", "z"),
    ]
    result, _ = compute(config.Config(), routers, services)
    (suggestion,) = result["suggestions"]
    assert suggestion["routes"] == ["evil.example.com", "shop.example.com", "www.shop.example.com"]
    assert suggestion["label_only"] == ["evil.example.com"]
    assert suggestion["route_reasons"]["evil.example.com"] == ["same Dokploy app app-x (app-x-77-web@docker)"]
    assert any("same backend URL http://app-x:80" in w for w in suggestion["route_reasons"]["shop.example.com"])


def test_configure_preview_lists_the_reasons(traefik, watcher):
    svc = Service(traefik, dry_run=True)
    suggestion = next(s for s in svc.apps()["suggestions"] if s["name"] == COMPOSE)
    preview = svc.app_configure(suggestion["id"], "comp")
    assert preview["change"]["route_reasons"] == suggestion["route_reasons"]
    # Dokploy Compose routes are linked only by Docker router names: listed and warned about
    assert preview["change"]["label_only"] == suggestion["routes"]
    assert "set by labels" in preview["warnings"][0]


def test_a_failed_middlewares_read_keeps_the_last_known_membership(traefik, watcher, monkeypatch):
    """M-2: routers and services read, the middlewares not: no read at all (file-option claims never drop)."""
    with open(traefik.config_file, "a") as f:
        f.write(DOKPLOY_APPS)
    svc = Service(traefik)
    svc.apps()
    saved = Path(apps.state_path(traefik.state_dir)).read_text()

    def broken(*_args, **_kwargs):
        raise OSError("middlewares: timed out")

    monkeypatch.setattr(discovery, "openwaf_middlewares", broken)
    result = svc.apps()
    assert result["discovery"].startswith("unverified: ") and "timed out" in result["discovery"]
    assert membership(result) == EXPECTED
    assert Path(apps.state_path(traefik.state_dir)).read_text() == saved


@pytest.mark.parametrize(
    "entry",
    [
        {"app": "web", "via": "automatic", "last_seen": 1, "since": "x"},
        {"app": "web", "via": "automatic", "last_seen": 1, "since": [1]},
        {"app": "web", "via": "automatic", "last_seen": 1, "missing_since": float("inf")},
        {"app": "web", "via": "automatic", "last_seen": float("nan")},
        {"app": "web", "via": "automatic", "last_seen": True},
        {"app": "web", "via": 3, "last_seen": 1},
    ],
)
def test_damaged_state_entries_are_dropped(traefik, watcher, entry):
    """M-3: one damaged entry is dropped with a warning; everything keeps working and the file is rewritten."""
    good = {"app": "web", "via": "automatic", "since": 1.0, "last_seen": 1.0}
    os.makedirs(traefik.state_dir, exist_ok=True)
    with open(apps.state_path(traefik.state_dir), "w") as f:
        json.dump({"routes": {"bad.example.com": entry, "ok.example.com": good}}, f)
    assert apps.load_state(traefik.state_dir) == {"ok.example.com": good}
    with open(traefik.config_file, "a") as f:
        f.write(DOKPLOY_APPS)
    assert Service(traefik).apps()["discovery"] == "ok"
    assert "bad.example.com" not in Path(apps.state_path(traefik.state_dir)).read_text()
    client = TestClient(create_app(TOKEN, traefik))
    assert client.get("/api/apps", headers=H).status_code == 200


def test_events_are_recorded_once_when_the_state_cannot_be_saved(traefik, watcher, monkeypatch):
    """L-3: no audit entries while the state cannot be saved (they would repeat every round); recorded once it
    can be."""
    with open(traefik.config_file, "a") as f:
        f.write(DOKPLOY_APPS)

    def full(*_args, **_kwargs):
        raise OSError("disk full")

    original = apps.save_state
    monkeypatch.setattr(apps, "save_state", full)
    Service(traefik).apps()
    Service(traefik).apps()
    joined = lambda: [t for t in audit.tail(traefik.audit_trail, 100) if t["interface"] == "discovery"]  # noqa: E731
    assert joined() == []
    monkeypatch.setattr(apps, "save_state", original)
    Service(traefik).apps()
    Service(traefik).apps()
    assert len(joined()) == 5


def test_a_move_never_loosens_the_hosts_other_routes(settings, watcher):
    """F4 (review of #68): the site's block / paranoia 4 must stay on /api, a route outside the app."""
    from openwaf import scoping

    with open(settings.config_file, "w") as f:
        f.write("mode: monitor\nsites: {h.example.com: {mode: block, paranoia: 4}}\n")
    routers = [
        {"name": "root@file", "rule": "Host(`h.example.com`)", "service": "a", "provider": "file", "status": "enabled",
         "entryPoints": ["web"], "priority": 21},
        {"name": "api@file", "rule": "Host(`h.example.com`) && PathPrefix(`/api`)", "service": "b",
         "provider": "file", "status": "enabled", "entryPoints": ["web"], "priority": 43},
    ]  # fmt: skip
    scoping.save_snapshot(settings.state_dir, routers, [], {})
    svc = Service(settings)
    result = svc.app_set("shop", ["h.example.com"])
    assert result["change"]["moved_from_sites"]["h.example.com"]["site_kept"] is True
    cfg = svc.load()
    assert cfg.sites["h.example.com"].mode == "block" and cfg.apps["shop"].paranoia == 4
    plan = svc.app_plan(cfg)
    got = scoping.effective(plan, "h.example.com", "/api/x")
    assert (got["mode"], got["paranoia"]) == ("block", 4)
    # with every route of the host in the app, the site's settings move (and nothing gets looser)
    moved = svc.app_set("shop", ["h.example.com/api"])
    assert "loosens" not in moved["change"]
