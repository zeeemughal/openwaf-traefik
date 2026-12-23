# SPDX-License-Identifier: Apache-2.0
"""Discovered routers grouped by host (`openwaf sites`): one site per host with a worst-case inspection summary, the
OpenWAF middlewares' own options once, and per-app label settings only from a router's own settings instances."""

import json

import pytest

from openwaf import discovery, hostgroups
from openwaf.service import Service

ENTRY = {  # the shared entrypoint middleware (Dokploy: openwaf@file on web and websecure)
    "wafUrl": "http://openwaf-engine:8080",
    "failOpen": "true",
    "timeoutMillis": "1500",
    "errorStatus": "503",
    "maxBodyBytes": "10485760",
    "engineKeyFile": "/etc/dokploy/traefik/dynamic/openwaf/engine-key",
}
MIDDLEWARES = [
    {"name": "openwaf@file", "plugin": {"openwaf": ENTRY}},
    {"name": "monitor@docker", "plugin": {"openwaf": {"settingsOnly": "true", "mode": "monitor"}}},
    {"name": "pl2@docker", "plugin": {"openwaf": {"settingsOnly": "true", "paranoia": "2"}}},
    {"name": "late@docker", "plugin": {"openwaf": {"settingsOnly": "true", "paranoia": "3"}}},
    {"name": "leaky@file", "plugin": {"openwaf": {"wafUrl": "http://x", "engineKey": "inline-secret-0123456789"}}},
    {"name": "redirect@file", "redirectScheme": {"scheme": "https"}},
]


def router(name, rule, entrypoints, middlewares=()):
    return {"name": name, "rule": rule, "entryPoints": entrypoints, "provider": name.split("@")[1],
            "status": "enabled", "middlewares": list(middlewares)}  # fmt: skip


ROUTERS = [
    # web + websecure (Traefik / Dokploy: one router per entrypoint), both inspected by the entrypoint middleware
    router("both-web@docker", "Host(`both.example.com`)", ["web"], ["openwaf@file", "redirect@file"]),
    router("both-websecure@docker", "Host(`both.example.com`)", ["websecure"], ["openwaf@file"]),
    # one router without the WAF (an entrypoint without the middleware)
    router("half-web@docker", "Host(`half.example.com`)", ["web"], ["openwaf@file"]),
    router("half-bare@docker", "Host(`half.example.com`)", ["bare"]),
    # different modes per router through labels (a settings instance before the inspecting one)
    router("modes-a@docker", "Host(`modes.example.com`)", ["bare"], ["monitor@docker", "openwaf@file"]),
    router("modes-b@docker", "Host(`modes.example.com`)", ["websecure"], ["openwaf@file"]),
    # entrypoint middleware with failOpen + a router settings middleware; and one skipped (inspected earlier)
    router("app@docker", "Host(`app.example.com`)", ["bare"], ["pl2@docker", "openwaf@file", "late@docker"]),
    # Dokploy's auto domain: listed like any other host
    router("auto@docker", "Host(`app-k3j9d2-203-0-113-10.sslip.io`)", ["web"], ["openwaf@file"]),
    # host case, port and trailing dot: one host
    router("case-a@docker", "Host(`Case.Example.COM`)", ["web"], ["openwaf@file"]),
    router(
        "case-b@docker", "Host(`case.example.com:8443`) || Host(`case.example.com.`)", ["websecure"], ["openwaf@file"]
    ),
    # settings instance only: nothing inspects
    router("only@docker", "Host(`only.example.com`)", ["bare"], ["monitor@docker"]),
    # one router, two hosts: listed under both
    router("multi@docker", "Host(`m1.example.com`) || Host(`m2.example.com`)", ["web"], ["openwaf@file"]),
    router("leak@docker", "Host(`leak.example.com`)", ["bare"], ["leaky@file"]),
]


@pytest.fixture
def result(basic_config, monkeypatch):
    def fetch(url, timeout=5.0, auth=""):
        return MIDDLEWARES if "/middlewares" in url else [] if "/tcp/" in url else ROUTERS

    monkeypatch.setattr(discovery, "http_get_json", fetch)
    basic_config.traefik_api = "http://traefik:8080"
    with open(basic_config.config_file, "a") as f:
        f.write("labels: {stricter_only: false}\n")
    out = Service(basic_config).sites()
    assert out["discovery"] == "ok"
    return out


def sites_of(result):
    return {site["host"]: site for site in result["discovered"]}


def test_one_site_per_host(result):
    assert [site["host"] for site in result["discovered"]] == [
        "app-k3j9d2-203-0-113-10.sslip.io",
        "app.example.com",
        "both.example.com",
        "case.example.com",
        "half.example.com",
        "leak.example.com",
        "m1.example.com",
        "m2.example.com",
        "modes.example.com",
        "only.example.com",
    ]
    both = sites_of(result)["both.example.com"]
    assert [r["name"] for r in both["routers"]] == ["both-web@docker", "both-websecure@docker"]
    assert both["inspected"] == "yes" and both["uninspected_routers"] == []
    assert both["mode"] == "block" and both["modes"] == {"block": 2}
    web = both["routers"][0]
    assert web["entrypoints"] == ["web"] and web["provider"] == "docker" and web["status"] == "enabled"
    assert web["middlewares"] == ["openwaf@file", "redirect@file"] and web["inspected_by"] == "openwaf@file"


def test_partial_inspection_is_the_host_summary(result):
    half = sites_of(result)["half.example.com"]
    assert half["inspected"] == "partial" and half["uninspected_routers"] == ["half-bare@docker"]
    assert half["mode"] == "block" and half["modes"] == {"block": 1}  # uninspected routers have no mode
    bare = half["routers"][0]
    assert bare["name"] == "half-bare@docker" and not bare["inspected"] and bare["mode"] == "none"
    assert "labels" not in bare
    only = sites_of(result)["only.example.com"]  # a settings instance alone does not inspect
    assert only["inspected"] == "no" and only["mode"] == "none" and only["modes"] == {}
    assert only["config_mode"] == "block"


def test_modes_per_router_and_mixed_summary(result):
    modes = sites_of(result)["modes.example.com"]
    assert modes["mode"] == "mixed" and modes["modes"] == {"monitor": 1, "block": 1}
    by_name = {r["name"]: r for r in modes["routers"]}
    assert by_name["modes-a@docker"]["mode"] == "monitor" and by_name["modes-b@docker"]["mode"] == "block"
    assert by_name["modes-a@docker"]["labels"]["settings_from"] == ["monitor@docker"]
    assert by_name["modes-a@docker"]["labels"]["applied"] == {"mode": "monitor"}


def test_entrypoint_options_are_not_per_app_labels(result):
    both = sites_of(result)["both.example.com"]
    for item in both["routers"]:
        labels = item["labels"]  # the entrypoint middleware's failOpen is its own option, not an app's label
        assert labels["settings_from"] == [] and labels["requested"] == {} and labels["applied"] == {}
    app = sites_of(result)["app.example.com"]["routers"][0]["labels"]
    assert app["settings_from"] == ["pl2@docker"]
    assert app["requested"] == {"paranoia": 2} and app["applied"] == {"paranoia": 2}
    assert [(i["setting"], i["kind"]) for i in app["ignored"]] == [("late@docker", "order")]
    entry = result["middlewares"]["openwaf@file"]
    assert entry == {
        "provider": "file",
        "settings_only": False,
        "waf_url": "http://openwaf-engine:8080",
        "fail_open": True,
        "skip_static_files": False,
        "error_status": 503,
        "timeout_millis": 1500,
        "max_body_bytes": 10485760,
        "engine_key_file": "/etc/dokploy/traefik/dynamic/openwaf/engine-key",
        "inline_engine_key": False,
        "settings": {"fail_open": True},
        "routers": 10,
        "ignored": [],
    }
    assert result["middlewares"]["pl2@docker"] == {
        "provider": "docker",
        "settings_only": True,
        "settings": {"paranoia": 2},
        "routers": 1,
        "ignored": [],
    }


def test_settings_instance_fail_open_is_a_label(basic_config, monkeypatch):
    """Attribution is by source: failOpen from a settings instance is an app's setting."""
    middlewares = [
        {"name": "openwaf@file", "plugin": {"openwaf": {**ENTRY, "failOpen": "false"}}},
        {"name": "open@docker", "plugin": {"openwaf": {"settingsOnly": "true", "failOpen": "true"}}},
    ]
    routers = [router("x@docker", "Host(`x.example.com`)", ["bare"], ["open@docker", "openwaf@file"])]
    monkeypatch.setattr(
        discovery,
        "http_get_json",
        lambda url, timeout=5.0, auth="": middlewares if "middlewares" in url else [] if "/tcp/" in url else routers,
    )
    basic_config.traefik_api = "http://traefik:8080"
    labels = Service(basic_config).sites()["discovered"][0]["routers"][0]["labels"]
    assert labels["settings_from"] == ["open@docker"] and labels["requested"] == {"fail_open": True}
    assert labels["applied"] == {}  # relaxes protection: needs labels.stricter_only: false
    assert [i["setting"] for i in labels["ignored"]] == ["fail_open"]


def test_auto_domain_is_listed_and_marked(result):
    found = sites_of(result)
    auto = found["app-k3j9d2-203-0-113-10.sslip.io"]
    assert auto["auto_domain"] and auto["inspected"] == "yes"
    assert not found["both.example.com"]["auto_domain"]
    assert hostgroups.auto_domain("app.traefik.me") and hostgroups.auto_domain("a.10.0.0.1.nip.io")
    assert not hostgroups.auto_domain("sslip.io.example.com")


def test_host_case_port_and_trailing_dot(result):
    case = sites_of(result)["case.example.com"]
    assert [r["name"] for r in case["routers"]] == ["case-a@docker", "case-b@docker"]  # case-b once
    assert sites_of(result)["m1.example.com"]["routers"][0]["name"] == "multi@docker"
    assert sites_of(result)["m2.example.com"]["routers"][0]["name"] == "multi@docker"


def test_inline_engine_key_is_never_reported(result):
    assert "inline-secret-0123456789" not in json.dumps(result)
    leaky = result["middlewares"]["leaky@file"]
    assert leaky["inline_engine_key"] and leaky["engine_key_file"] == ""


def test_group_without_routers(basic_config):
    from openwaf import config

    cfg = config.loads("mode: monitor\n")
    grouped = hostgroups.group([], {"w@file": {"wafUrl": "http://x"}}, cfg)
    assert grouped["discovered"] == [] and grouped["unhosted_routers"] == [] and grouped["tcp_routers"] == []
    assert grouped["middlewares"]["w@file"]["routers"] == 0


def _sites(basic_config, monkeypatch, middlewares, routers, policy, tcp=()):
    def fetch(url, timeout=5.0, auth=""):
        return middlewares if "middlewares" in url else list(tcp) if "/tcp/" in url else routers

    monkeypatch.setattr(discovery, "http_get_json", fetch)
    basic_config.traefik_api = "http://traefik:8080"
    with open(basic_config.config_file, "a") as f:
        f.write(f"labels: {policy}\n")
    return Service(basic_config).sites()


def test_entrypoint_own_settings_ignored_by_policy_are_reported_once(basic_config, monkeypatch):
    """A shared inspecting instance with its own paranoia under stricter_only: what the policy ignores is about that
    middleware, not an "ignored" label setting of every router."""
    middlewares = [
        {"name": "openwaf@file", "plugin": {"openwaf": {**ENTRY, "paranoia": "1", "mode": "monitor"}}},
        {"name": "pl3@docker", "plugin": {"openwaf": {"settingsOnly": "true", "paranoia": "3"}}},
    ]
    routers = [
        router("a-web@docker", "Host(`a.example.com`)", ["web"], ["openwaf@file"]),
        router("a-websecure@docker", "Host(`a.example.com`)", ["websecure"], ["openwaf@file"]),
        router("b@docker", "Host(`b.example.com`)", ["bare"], ["pl3@docker", "openwaf@file"]),
    ]
    result = _sites(basic_config, monkeypatch, middlewares, routers, "{stricter_only: true}")
    for site in result["discovered"]:
        for item in site["routers"]:
            assert all(i["setting"] not in ("mode",) for i in item["labels"]["ignored"]), item
    a = sites_of(result)["a.example.com"]
    assert all(r["labels"]["ignored"] == [] for r in a["routers"])
    assert a["mode"] == "block"  # monitor from the instance's own option: ignored (stricter_only)
    entry = result["middlewares"]["openwaf@file"]
    assert {i["setting"] for i in entry["ignored"]} == {"mode", "paranoia"}  # once, not per router
    assert len(entry["ignored"]) == 2
    b = sites_of(result)["b.example.com"]["routers"][0]["labels"]  # the app's paranoia 3 overrides 1: a label
    assert b["settings_from"] == ["pl3@docker"] and b["applied"] == {"paranoia": 3}
    assert [i["kind"] for i in b["ignored"]] == ["note"]


def test_per_app_inspecting_instance(basic_config, monkeypatch):
    """An app's own inspecting instance (file provider, with engineKeyFile and settings): the router's mode follows
    it; its options are the middleware's (listed once), the router has no settings-instance labels."""
    middlewares = [{"name": "shop-waf@file", "plugin": {"openwaf": {**ENTRY, "failOpen": "false", "mode": "monitor"}}}]
    routers = [router("shop@docker", "Host(`shop.example.com`)", ["bare"], ["shop-waf@file"])]
    result = _sites(basic_config, monkeypatch, middlewares, routers, "{stricter_only: false}")
    shop = result["discovered"][0]
    assert shop["mode"] == "monitor" and shop["config_mode"] == "block" and shop["inspected"] == "yes"
    labels = shop["routers"][0]["labels"]
    assert labels["inspected_by"] == "shop-waf@file"
    assert labels["settings_from"] == [] and labels["requested"] == {} and labels["applied"] == {}
    assert result["middlewares"]["shop-waf@file"]["settings"] == {"mode": "monitor"}


def test_reviewer_probe_uninspected_catch_all_and_hostregexp(basic_config, monkeypatch):
    """Review of #41, M1: Host(a.com) inspected on websecure, plus an uninspected PathPrefix(`/`) and
    HostRegexp(`^.+$`) on web - plain HTTP for a.com on web falls through to them: a.com is partial."""
    routers = [
        router("a@docker", "Host(`a.com`)", ["websecure"], ["openwaf@file"]),
        router("catchall@docker", "PathPrefix(`/`)", ["web"]),
        router("regexp@docker", "HostRegexp(`^.+$`)", ["web"]),
    ]
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")
    a = sites_of(result)["a.com"]
    assert a["inspected"] == "partial" and a["uninspected_routers"] == []
    assert a["uninspected_catch_all"] == [
        {"router": "catchall@docker", "entrypoint": "web", "reason": "no router on the entrypoint"},
        {"router": "regexp@docker", "entrypoint": "web", "reason": "no router on the entrypoint"},
    ]
    unhosted = {r["name"]: r for r in result["unhosted_routers"]}
    assert unhosted["catchall@docker"]["kind"] == "catch-all" and unhosted["catchall@docker"]["inspected"] is False
    assert unhosted["regexp@docker"]["kind"] == "HostRegexp" and unhosted["regexp@docker"]["inspected"] is False
    assert unhosted["catchall@docker"]["entrypoints"] == ["web"]


def test_own_inspected_router_that_wins_by_priority(basic_config, monkeypatch):
    """Traefik's default priority is the rule's length: Host(`shop.example.com`) (24) beats PathPrefix(`/`) (15)."""
    routers = [
        router("shop-web@docker", "Host(`shop.example.com`)", ["web"], ["openwaf@file"]),
        router("catchall@docker", "PathPrefix(`/`)", ["web"]),
    ]
    shop = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")["discovered"][0]
    assert shop["inspected"] == "yes" and shop["uninspected_catch_all"] == []
    assert shop["routers"][0]["priority"] == len("Host(`shop.example.com`)")


def test_catch_all_with_a_higher_priority(basic_config, monkeypatch):
    routers = [
        router("shop-web@docker", "Host(`shop.example.com`)", ["web"], ["openwaf@file"]),
        router("catchall@docker", "PathPrefix(`/`)", ["web"]) | {"priority": 1000},
    ]
    found = sites_of(_sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}"))
    assert found["shop.example.com"]["inspected"] == "partial"
    assert found["shop.example.com"]["uninspected_catch_all"] == [
        {"router": "catchall@docker", "entrypoint": "web", "reason": "higher priority than shop-web@docker"}
    ]


def test_short_host_rule_loses_to_a_longer_path_rule(basic_config, monkeypatch):
    routers = [  # default priorities: Host(`a.co`) is 12, PathPrefix(`/files`) 20 - /files of a.co goes to files
        router("a-web@docker", "Host(`a.co`)", ["web"], ["openwaf@file"]),
        router("files@docker", "PathPrefix(`/files`)", ["web"]),
    ]
    a = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")["discovered"][0]
    assert a["inspected"] == "partial"
    assert a["uninspected_catch_all"] == [
        {"router": "files@docker", "entrypoint": "web", "reason": "higher priority than a-web@docker"}
    ]


def test_hostregexp_not_matching_does_not_affect(basic_config, monkeypatch):
    routers = [
        router("a@docker", "Host(`a.example.com`)", ["websecure"], ["openwaf@file"]),
        router("shops@docker", "HostRegexp(`^shop[.]`)", ["web", "websecure"]) | {"priority": 1000},
    ]
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")
    a = sites_of(result)["a.example.com"]
    assert a["inspected"] == "yes" and a["uninspected_catch_all"] == []
    assert result["unhosted_routers"][0]["inspected"] is False  # still listed, and in the UI warning


def test_internal_and_disabled_unhosted_routers_do_not_count(basic_config, monkeypatch):
    routers = [
        router("a-web@docker", "Host(`a.example.com`)", ["web"], ["openwaf@file"]),
        router("hdr@docker", "Header(`X-Debug`, `1`) || PathPrefix(`/x`)", ["web"], ["openwaf@file"]),
        router("acme-http@internal", "PathPrefix(`/.well-known/acme-challenge/`)", ["web"]),
        router("off@docker", "PathPrefix(`/`)", ["web"]) | {"status": "disabled", "priority": 1000},
    ]
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")
    assert sites_of(result)["a.example.com"]["inspected"] == "yes"
    unhosted = {r["name"]: r for r in result["unhosted_routers"]}
    assert unhosted["acme-http@internal"]["internal"] and unhosted["acme-http@internal"]["kind"] == "path"
    assert unhosted["hdr@docker"]["kind"] == "other" and unhosted["hdr@docker"]["inspected"]
    assert unhosted["off@docker"]["status"] == "disabled"
    assert hostgroups.rule_kind("") == "catch-all"
    assert hostgroups.rule_kind('PathPrefix("/")') == "catch-all"
    assert hostgroups.rule_kind("PathPrefix(`/files`)") == "path"
    # a v2-style regex Python cannot compile counts as matching (conservative)
    assert hostgroups._regex_matches("HostRegexp(`{sub:[a-z]+(}.example.com`)", "a.example.com")
    assert hostgroups.priority({"rule": "Host(`a`)", "priority": 0}) == 9
    assert hostgroups.priority({"rule": "Host(`a`)", "priority": 5}) == 5


def test_disabled_router_does_not_count(basic_config, monkeypatch):
    routers = [
        router("a@docker", "Host(`a.example.com`)", ["web"], ["openwaf@file"]),
        router("a-old@docker", "Host(`a.example.com`)", ["bare"]) | {"status": "disabled"},
    ]
    a = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")["discovered"][0]
    assert a["inspected"] == "yes" and a["uninspected_routers"] == []
    assert [(r["name"], r["status"]) for r in a["routers"]] == [("a-old@docker", "disabled"), ("a@docker", "enabled")]


def test_tcp_routers_are_listed(basic_config, monkeypatch):
    tcp = [{"name": "db@docker", "rule": "HostSNI(`*`)", "entryPoints": ["postgres"], "provider": "docker",
            "status": "enabled", "service": "db"}]  # fmt: skip
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, [], "{stricter_only: true}", tcp)
    assert result["tcp_routers"] == [
        {"name": "db@docker", "provider": "docker", "rule": "HostSNI(`*`)", "entrypoints": ["postgres"],
         "status": "enabled"}
    ]  # fmt: skip


def test_waf_url_credentials_are_stripped(basic_config, monkeypatch):
    middlewares = [{"name": "w@file", "plugin": {"openwaf": {**ENTRY, "wafUrl": "http://user:s3cret@engine:8080/x"}}}]
    result = _sites(basic_config, monkeypatch, middlewares, [], "{stricter_only: true}")
    assert result["middlewares"]["w@file"]["waf_url"] == "http://engine:8080/x"
    assert "s3cret" not in json.dumps(result)
    assert hostgroups.strip_userinfo("http://engine:8080") == "http://engine:8080"


def test_hosts_listed_when_middlewares_unreadable(basic_config, monkeypatch):
    """Review of #41, L2: the inventory survives a failing /api/http/middlewares; verdicts are unknown."""

    def fetch(url, timeout=5.0, auth=""):
        if "middlewares" in url:
            raise ConnectionResetError("reset")
        return [] if "/tcp/" in url else ROUTERS

    monkeypatch.setattr(discovery, "http_get_json", fetch)
    basic_config.traefik_api = "http://traefik:8080"
    result = Service(basic_config).sites()
    assert result["discovery"].startswith("error: OpenWAF middlewares not readable")
    both = sites_of(result)["both.example.com"]
    assert both["inspected"] == "unknown" and both["mode"] == "unknown"
    assert {r["inspected"] for r in both["routers"]} == {None}
    assert result["middlewares"] == {}


def test_tcp_failure_is_not_fatal(basic_config, monkeypatch):
    def fetch(url, timeout=5.0, auth=""):
        if "/tcp/" in url:
            raise ConnectionResetError("reset")
        return MIDDLEWARES if "middlewares" in url else ROUTERS

    monkeypatch.setattr(discovery, "http_get_json", fetch)
    basic_config.traefik_api = "http://traefik:8080"
    result = Service(basic_config).sites()
    assert result["discovery"] == "ok" and result["tcp_routers"] == [] and result["discovered"]


def test_equal_priority_counts_as_affected(basic_config, monkeypatch):
    """Equal priority: Traefik's order is undefined - counted (conservative)."""
    rule = "Host(`abcdefghij.io`)"  # 21 characters, as PathPrefix(`/static`)
    routers = [
        router("tie-web@docker", rule, ["web"], ["openwaf@file"]),
        router("static@docker", "PathPrefix(`/static`)", ["web"]),
    ]
    assert len(rule) == len("PathPrefix(`/static`)")
    tie = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")["discovered"][0]
    assert tie["inspected"] == "partial"
    assert tie["uninspected_catch_all"][0]["reason"] == "higher priority than tie-web@docker"


def test_host_router_with_extra_conditions_does_not_cover_the_host(basic_config, monkeypatch):
    """Review of #41 (M1'): Host(x) && PathPrefix(/api) outranks PathPrefix(/) by length, but /other of x goes to
    the uninspected catch-all."""
    routers = [
        router("pathonly@docker", "Host(`pathonly.example.com`) && PathPrefix(`/api`)", ["web"], ["openwaf@file"])
        | {"priority": 50},
        router("catchall@docker", "PathPrefix(`/`)", ["web"]),
        # with a plain Host() router next to it, the host is covered again
        router("both-api@docker", "Host(`both.example.com`) && Method(`POST`)", ["web"], ["openwaf@file"]),
        router("both@docker", "(Host(`both.example.com`) || Host(`www.both.example.com`))", ["web"], ["openwaf@file"]),
    ]
    found = sites_of(_sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}"))
    pathonly = found["pathonly.example.com"]
    assert pathonly["inspected"] == "partial"
    assert pathonly["uninspected_catch_all"] == [
        {
            "router": "catchall@docker",
            "entrypoint": "web",
            "reason": "pathonly@docker only covers part of the host (path / method / header condition)",
        }
    ]
    assert not pathonly["routers"][0]["covers_host"]
    both = found["both.example.com"]
    assert both["inspected"] == "yes" and both["uninspected_catch_all"] == []
    assert [r["covers_host"] for r in both["routers"]] == [False, True]


def test_host_or_path_rule_is_also_a_catch_all(basic_config, monkeypatch):
    """Review of #41 (low): Host(a) || PathPrefix(/x) takes /x of every host."""
    routers = [
        router("mixed@docker", "Host(`a.example.com`) || PathPrefix(`/x`)", ["web"]),
        router("b@docker", "Host(`b.example.com`)", ["web"], ["openwaf@file"]),
    ]
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")
    found = sites_of(result)
    assert found["b.example.com"]["inspected"] == "partial"
    assert found["b.example.com"]["uninspected_catch_all"][0]["router"] == "mixed@docker"
    assert found["a.example.com"]["inspected"] == "no"  # its own router, not inspected (not counted twice)
    assert found["a.example.com"]["uninspected_catch_all"] == []
    unhosted = {r["name"]: r for r in result["unhosted_routers"]}
    assert unhosted["mixed@docker"]["kind"] == "path"
    assert hostgroups.branches("Host(`a`") is None and not hostgroups.covers_host("Host(`a`")
    assert hostgroups.covers_host("Host(`a`, `b`) || Host(`c`)")


@pytest.mark.parametrize(
    ("host_rule", "host_eps", "catch_all", "verdict"),
    [  # the reviewer's real Traefik v3.8.0 probe (which router served each request, read from a response header)
        ("Host(`a.com`)", ["websecure"], {"priority": 0}, "partial"),  # 13 < 15 on websecure, no router on web
        ("Host(`longhost.example.com`)", ["web", "websecure"], {"priority": 0}, "yes"),  # 28 > 15
        ("Host(`b.io`)", ["web", "websecure"], {"priority": 0}, "partial"),  # 12 < 15
        ("Host(`b.io`)", ["web", "websecure"], {"priority": 1}, "yes"),  # catch-all with priority 1
        ("Host(`b.io`)", ["web", "websecure"], {"priority": 5000, "status": "disabled"}, "yes"),  # serves nothing
    ],
)
def test_reviewer_real_traefik_probe(basic_config, monkeypatch, host_rule, host_eps, catch_all, verdict):
    routers = [
        router("site@file", host_rule, host_eps, ["openwaf@file"]),
        router("catchall@file", "PathPrefix(`/`)", ["web", "websecure"]) | catch_all,
    ]
    site = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")["discovered"][0]
    assert site["inspected"] == verdict


def test_reviewer_probe_hostregexp_with_priority(basic_config, monkeypatch):
    routers = [
        router("app@file", "Host(`app.rx.test`)", ["web"], ["openwaf@file"]),
        router("other@file", "Host(`other.test`)", ["web"], ["openwaf@file"]),
        router("rx@file", "HostRegexp(`^.+\\.rx\\.test$`)", ["web"]) | {"priority": 1000},
    ]
    found = sites_of(_sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}"))
    assert found["app.rx.test"]["inspected"] == "partial"
    assert found["other.test"]["inspected"] == "yes"


# ------------------------------------------------------------------ #75: chains, #42: negated matchers
CHAINED = [
    *MIDDLEWARES,
    {"name": "secure@file", "type": "chain", "chain": {"middlewares": ["redirect", "openwaf@file"]}},
    {"name": "outer@file", "type": "chain", "chain": {"middlewares": ["secure"]}},  # a chain in a chain
    {"name": "plain@file", "type": "chain", "chain": {"middlewares": ["redirect"]}},
    {"name": "broken@file", "type": "chain"},  # members not reported: cannot be resolved
    {"name": "other@file", "type": "plugin", "plugin": {"someplugin": {"x": "1"}}},
]


def test_75_a_router_inspected_through_a_chain_is_inspected(basic_config, monkeypatch):
    """Review of #74 / #75: the sites view resolves `chain` middlewares like the scoping plan (scoping.expand_chain),
    so a catch-all whose OpenWAF comes through a chain is not reported as an uninspected catch-all."""
    routers = [
        router("a@file", "Host(`a.example.com`)", ["websecure"], ["openwaf@file"]),
        router("viachain@file", "HostRegexp(`^a\\.example\\.com$`)", ["web"], ["secure@file"]) | {"priority": 1},
        router("nested@file", "PathPrefix(`/n`)", ["web"], ["outer@file"]),
        router("b@file", "Host(`b.example.com`)", ["web"], ["outer@file"]),
    ]
    result = _sites(basic_config, monkeypatch, CHAINED, routers, "{stricter_only: true}")
    found = sites_of(result)
    assert found["a.example.com"]["inspected"] == "yes" and found["a.example.com"]["uninspected_catch_all"] == []
    b = found["b.example.com"]
    assert b["inspected"] == "yes" and b["routers"][0]["inspected_by"] == "openwaf@file"
    assert b["routers"][0]["middlewares"] == ["outer@file"]  # as Traefik reports it
    assert b["routers"][0]["mode"] == "block"
    unhosted = {r["name"]: r for r in result["unhosted_routers"]}
    assert unhosted["viachain@file"]["inspected"] is True and unhosted["nested@file"]["inspected"] is True
    assert result["middlewares"]["openwaf@file"]["routers"] == 4


@pytest.mark.parametrize("chain", ["plain@file", "broken@file", "other@file"])
def test_75_a_chain_without_openwaf_is_still_reported(basic_config, monkeypatch, chain):
    """Cautious: a chain without an OpenWAF middleware, a chain that cannot be resolved or another plugin is not
    shown as inspected (the scoping plan, which must fail closed, treats the last two as maybe inspected)."""
    routers = [
        router("a@file", "Host(`a.example.com`)", ["websecure"], ["openwaf@file"]),
        router("catch@file", "PathPrefix(`/`)", ["web"], [chain]),
    ]
    result = _sites(basic_config, monkeypatch, CHAINED, routers, "{stricter_only: true}")
    a = sites_of(result)["a.example.com"]
    assert a["inspected"] == "partial"
    assert a["uninspected_catch_all"] == [
        {"router": "catch@file", "entrypoint": "web", "reason": "no router on the entrypoint"}
    ]


def test_42_a_negated_host_is_not_a_fixed_host(basic_config, monkeypatch):
    """Review of #41 (verified on Traefik v3.8.0): an uninspected `!Host(zzz.test)` serves every OTHER host - it is
    a router without a fixed host, never listed under zzz.test."""
    routers = [
        router("site@file", "Host(`site.test`)", ["web"], ["openwaf@file"]),
        router("neg@file", "!Host(`zzz.test`)", ["web"]) | {"priority": 1000},
    ]
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")
    found = sites_of(result)
    assert "zzz.test" not in found
    assert found["site.test"]["inspected"] == "partial"
    assert found["site.test"]["uninspected_catch_all"] == [
        {"router": "neg@file", "entrypoint": "web", "reason": "higher priority than site@file"}
    ]
    unhosted = {r["name"]: r for r in result["unhosted_routers"]}
    assert unhosted["neg@file"]["kind"] == "other" and unhosted["neg@file"]["inspected"] is False


@pytest.mark.parametrize(
    ("rule", "listed_under", "kind"),
    [
        ("!Host(`zzz.test`)", [], "other"),
        ("! Host(`zzz.test`)", [], "other"),
        ("!(Host(`zzz.test`) || Host(`yyy.test`))", [], "other"),
        ("!HostRegexp(`^site\\.test$`)", [], "other"),  # never evaluated as the regex it negates
        ("HostRegexp(`^zzz\\.test$`) || !Host(`yyy.test`)", [], "other"),
        ("Host(`zzz.test`) || !Host(`yyy.test`)", ["zzz.test"], "other"),
        ("!PathPrefix(`/admin`)", [], "other"),
    ],
)
def test_42_negated_matchers_take_other_hosts(basic_config, monkeypatch, rule, listed_under, kind):
    routers = [
        router("site@file", "Host(`site.test`)", ["web"], ["openwaf@file"]),
        router("neg@file", rule, ["web"]) | {"priority": 1000},
    ]
    result = _sites(basic_config, monkeypatch, MIDDLEWARES, routers, "{stricter_only: true}")
    found = sites_of(result)
    assert sorted(set(found) - {"site.test"}) == listed_under
    assert [c["router"] for c in found["site.test"]["uninspected_catch_all"]] == ["neg@file"]
    assert {r["name"]: r for r in result["unhosted_routers"]}["neg@file"]["kind"] == kind


def test_42_a_negation_next_to_a_fixed_host_keeps_the_host():
    """`Host(a) && !PathPrefix(/x)` / `Host(a) && !Host(b)` match only host a."""
    for rule in ("Host(`a.test`) && !PathPrefix(`/x`)", "Host(`a.test`) && !Host(`b.test`)"):
        assert discovery.hosts_from_rule(rule) == ["a.test"], rule
        assert hostgroups.host_free_branches(rule) == [], rule
        assert not hostgroups.covers_host(rule), rule
