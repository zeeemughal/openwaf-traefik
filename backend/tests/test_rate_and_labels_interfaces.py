# SPDX-License-Identifier: Apache-2.0
"""Rate limits and the labels policy through every interface (service, CLI, MCP, REST API), and the per-app label
settings `openwaf sites` reports from the Traefik API."""

import json
import os

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from openwaf import audit, cli, discovery, enginekey, labels, mcp_server
from openwaf.api import create_app
from openwaf.config import Labels
from openwaf.service import OpError, Service

TOKEN = "test-token-0123456789abcdef"
H = {"Authorization": f"Bearer {TOKEN}"}


def svc(settings):
    return Service(settings, interface="cli", actor="tester")


def before(settings):
    with open(os.path.join(settings.rules_dir, "openwaf-before.conf")) as f:
        return f.read()


def run(capsys, *args):
    code = cli.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


# ---------------------------------------------------------------- service
def test_rate_add_replace_remove(basic_config, watcher):
    s = svc(basic_config)
    r = s.rate_add({"name": "Login", "limit": 5, "path": "/login", "methods": ["POST"], "penalty": 60})
    assert r["ok"] and r["apply"]["result"] == "reloaded" and "Rate limit exceeded [Login]" in before(basic_config)
    with pytest.raises(OpError, match="exists"):
        s.rate_add({"name": "login", "limit": 9})
    r = s.rate_add({"name": "LOGIN", "limit": 9, "window": 30, "penalty": None}, replace=True)
    assert r["change"]["replaced"] and s.rate_list()[0]["limit"] == 9 and len(s.rate_list()) == 1
    with pytest.raises(OpError, match="window must be one of"):
        s.rate_add({"name": "x", "limit": 9, "window": 7})
    assert s.rate_remove("login")["change"]["removed"]["name"] == "LOGIN"
    with pytest.raises(OpError, match="no rate limit"):
        s.rate_remove("login")
    assert "OPENWAF_RATE_BEGIN" not in before(basic_config)
    commands = [t["command"] for t in audit.tail(basic_config.audit_trail)]
    assert commands == ["rate add", "rate add", "rate add", "rate add", "rate remove", "rate remove"]


def test_rate_presets(basic_config, watcher):
    s = svc(basic_config)
    s.rate_preset("login", site="App.Example.com")
    s.rate_preset("api")
    rules = {rule["name"]: rule for rule in s.rate_list()}
    login = rules["Login brute force app.example.com"]
    assert (login["site"], login["methods"], login["penalty"], login["limit"]) == ("app.example.com", ["POST"], 900, 20)
    assert rules["API"]["count_static"] is True
    with pytest.raises(OpError, match="exists"):
        s.rate_preset("api")
    assert s.rate_preset("api", name="API 2")["ok"]
    with pytest.raises(OpError, match="unknown preset") as error:
        s.rate_preset("ddos")
    assert error.value.status == 400
    assert s.rate_remove("0")["change"]["removed"]["name"] == "Login brute force app.example.com"


def test_labels_set(basic_config, watcher):
    from openwaf import enginekey

    enginekey.create(basic_config.engine_key_file)  # label rules are generated only with an engine key
    s = svc(basic_config)
    r = s.labels_set(stricter_only=False, exclude_rules="942100,tag:attack-sqli")
    assert r["change"] == {"allowed": True, "stricter_only": False, "exclude_rules": "942100,tag:attack-sqli"}
    assert s.show_config()["labels"]["exclude_rules"] == ["942100", "tag:attack-sqli"]
    assert "ctl:ruleRemoveByTag=attack-sqli" in before(basic_config)
    with pytest.raises(OpError, match="invalid rule"):
        s.labels_set(exclude_rules=["942100;x"])
    s.labels_set(allowed=False)
    assert "X-OpenWAF-Mode" not in before(basic_config) and "tx.openwaf_labels" not in before(basic_config)


# ---------------------------------------------------------------- CLI
def test_cli_rate_and_labels(basic_config, watcher, capsys):
    code, out, _ = run(capsys, "rate", "add", "--name", "Login", "--limit", "5", "--path", "/login", "--methods",
                       "post", "--penalty", "300")  # fmt: skip
    assert code == 0 and "added - rules reloaded" in out
    code, out, _ = run(capsys, "rate", "preset", "api", "--site", "app.example.com")
    assert code == 0 and "API app.example.com" in out
    code, out, _ = run(capsys, "rate", "list")
    assert "#0: Login [on] 5 per 60 s -> block 429 ban 300 s path=/login (prefix) methods=POST" in out
    assert "#1: API app.example.com" in out and "static files counted" in out
    code, out, _ = run(capsys, "--json", "rate", "list")
    assert [r["name"] for r in json.loads(out)] == ["Login", "API app.example.com"]
    code, _, err = run(capsys, "rate", "add", "--name", "x", "--limit", "5", "--methods", "TRACE")
    assert code == 1 and "unknown method" in err
    code, out, _ = run(capsys, "rate", "del", "Login")
    assert code == 0 and "'Login' removed" in out
    code, out, _ = run(capsys, "rate", "add", "--name", "Count", "--limit", "5", "--action", "count", "--disabled",
                       "--replace", "--no-apply")  # fmt: skip
    assert code == 0 and "not applied" in out
    code, _, err = run(capsys, "labels", "set")
    assert code == 2 and "nothing to change" in err
    code, out, _ = run(capsys, "labels", "set", "--stricter-only", "off", "--exclude-rules", "913100")
    assert code == 0 and "stricter_only=False" in out
    code, out, _ = run(capsys, "labels", "show")
    assert "stricter_only: false" in out and "913100" in out
    code, out, _ = run(capsys, "--json", "labels", "show")
    assert json.loads(out)["exclude_rules"] == ["913100"]


def test_cli_status_and_lists_status_show_automatic_updates(basic_config, capsys, monkeypatch):
    code, out, _ = run(capsys, "status")
    assert "automatic updates every 24 h, last never" in out
    monkeypatch.setenv("OPENWAF_LISTS_UPDATE_INTERVAL", "0")
    code, out, _ = run(capsys, "lists", "status")
    assert "auto:       automatic updates off" in out
    code, out, _ = run(capsys, "--json", "lists", "status")
    assert code == 0 and json.loads(out)["auto"]["enabled"] is False


def test_render_lists_auto():
    assert "off" in cli.render_lists_auto({"enabled": False})
    text = cli.render_lists_auto(
        {"enabled": True, "interval": 43200, "last_run": 1, "ok": False, "error": "tor: down", "next_run": 2}
    )
    assert "every 12 h" in text and "ERROR: tor: down" in text and "next" in text
    text = cli.render_lists_auto({"enabled": True, "interval": 86400, "last_run": 1, "ok": True, "changed": ["tor"]})
    assert "ok (changed: tor)" in text


# ---------------------------------------------------------------- MCP and REST API
def test_mcp_rate_and_labels_tools(basic_config, watcher):
    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            added = await c.call_tool("rate_add", {"name": "Login", "limit": 5, "methods": ["POST"]})
            preset = await c.call_tool("rate_preset", {"preset": "login"})
            listed = await c.call_tool("rate_limits", {})
            bad = await c.call_tool("rate_add", {"name": "Login", "limit": 5})
            removed = await c.call_tool("rate_remove", {"name": "Login"})
            policy = await c.call_tool("labels_set", {"stricter_only": False, "exclude_rules": ["913100"]})
            return added, preset, listed, bad, removed, policy

    added, preset, listed, bad, removed, policy = anyio.run(main)
    assert not added.is_error and added.structured_content["apply"]["result"] == "reloaded"
    assert not preset.is_error
    assert [r["name"] for r in listed.structured_content["rules"]] == ["Login", "Login brute force"]
    assert bad.is_error and "exists" in bad.content[0].text
    assert removed.structured_content["change"]["removed"]["name"] == "Login"
    assert policy.structured_content["change"]["exclude_rules"] == ["913100"]
    trail = audit.tail(basic_config.audit_trail)
    assert {t["interface"] for t in trail} == {"mcp"} and trail[-1]["command"] == "labels set"


def test_rest_rate_and_labels(basic_config, watcher):
    client = TestClient(create_app(TOKEN, basic_config))
    r = client.post("/api/rate-limits", headers=H, json={"name": "Login", "limit": 5, "path": "/login"})
    assert r.status_code == 200 and r.json()["apply"]["result"] == "reloaded"
    assert client.post("/api/rate-limits", headers=H, json={"name": "login", "limit": 5}).status_code == 409
    assert client.post("/api/rate-limits", headers=H, json={"name": "x", "limit": 5, "evil": 1}).status_code == 422
    assert client.post("/api/rate-limits/presets/api", headers=H, json={"site": "app.example.com"}).status_code == 200
    assert client.post("/api/rate-limits/presets/login", headers=H).status_code == 200
    assert client.post("/api/rate-limits/presets/nope", headers=H).status_code == 422
    names = [rule["name"] for rule in client.get("/api/rate-limits", headers=H).json()["rules"]]
    assert names == ["Login", "API app.example.com", "Login brute force"]
    assert client.post("/api/rate-limits", headers=H, json={"name": "Admin /wp-admin/", "limit": 5}).status_code == 200
    # "/" in the name: in the query string (a path would need %2F)
    assert client.delete("/api/rate-limits", params={"name": "Admin /wp-admin/"}, headers=H).status_code == 200
    assert client.delete("/api/rate-limits", params={"name": "Login"}, headers=H).status_code == 200
    assert client.delete("/api/rate-limits", params={"name": "Login"}, headers=H).status_code == 409
    r = client.put("/api/labels", headers=H, json={"allowed": False})
    assert r.status_code == 200 and r.json()["change"]["allowed"] is False
    assert client.get("/api/rate-limits").status_code == 401


# ---------------------------------------------------------------- per-app settings seen through the Traefik API
ENTRY = {"wafUrl": "http://openwaf-engine:8080", "failOpen": "false"}
SETTINGS = {"settingsOnly": "true", "mode": "monitor", "paranoia": "2", "excludeRules": "913100,942100"}


def test_settings_of_reads_label_strings_and_lists():
    assert labels.settings_of(SETTINGS) == {"mode": "monitor", "paranoia": 2, "exclude_rules": ["913100", "942100"]}
    assert labels.settings_of({"Mode": "Detect", "excludeRules": ["tag:a", "1"], "skipStaticFiles": True}) == {
        "mode": "monitor",
        "exclude_rules": ["tag:a", "1"],
        "skip_static_files": True,
    }
    assert labels.settings_of({"paranoia": "x", "failOpen": "on"}) == {"fail_open": True}


def test_analyse_orders_and_policy():
    mws = {"waf@file": ENTRY, "app-waf@docker": SETTINGS}
    permissive = Labels(stricter_only=False, exclude_rules=["913100"])
    # settings instance before the inspector: the app's settings reach the engine
    chain = labels.analyse(["app-waf@docker", "other@file", "waf@file"], mws, permissive)
    assert chain["inspected_by"] == "waf@file" and chain["settings_from"] == ["app-waf@docker"]
    assert chain["applied"] == {"mode": "monitor", "paranoia": 2, "exclude_rules": ["913100"]}
    assert chain["ignored"] == [
        {
            "setting": "exclude_rules",
            "value": ["942100"],
            "reason": "not listed in labels.exclude_rules",
            "kind": "policy",
        }
    ]
    # entrypoint inspector first: the app's instance comes too late
    chain = labels.analyse(["waf@file", "app-waf@docker"], mws, permissive)
    assert chain["inspected_by"] == "waf@file" and chain["applied"] == {}
    assert "already inspected by waf@file" in chain["ignored"][0]["reason"]
    # stricter only (default): monitor, paranoia 1 and exclusions are ignored, block and a higher level apply
    strict = labels.analyse(["app-waf@docker", "waf@file"], mws, Labels())
    assert strict["applied"] == {"paranoia": 2}
    assert {i["setting"] for i in strict["ignored"]} == {"mode", "exclude_rules", "paranoia"}  # paranoia: a note
    assert any("only where the site's level is lower" in i["reason"] for i in strict["ignored"])
    mws["block@docker"] = {"settingsOnly": "true", "mode": "block", "paranoia": "1", "failOpen": "true"}
    strict = labels.analyse(["block@docker", "waf@file"], mws, Labels())
    assert strict["applied"] == {"mode": "block"}
    assert {i["setting"] for i in strict["ignored"]} == {"paranoia", "fail_open"}
    assert labels.analyse(["block@docker", "waf@file"], mws, permissive)["applied"]["fail_open"] is True
    # labels not allowed at all
    off = labels.analyse(["app-waf@docker", "waf@file"], mws, Labels(allowed=False))
    assert off["applied"] == {} and all(i["reason"] == "labels.allowed is false" for i in off["ignored"])
    # an inspecting instance's own failOpen is its own configuration: always applies
    mws["own@docker"] = {"wafUrl": "http://e", "failOpen": "true", "mode": "monitor"}
    own = labels.analyse(["own@docker"], mws, Labels())
    assert own["applied"] == {"fail_open": True} and own["settings_from"] == ["own@docker"]
    # no inspector after a settings instance: nothing is inspected
    alone = labels.analyse(["app-waf@docker"], mws, permissive)
    assert alone["inspected_by"] == "" and "not inspected" in alone["ignored"][0]["reason"]
    assert labels.analyse(["other@file"], mws, permissive) is None


def test_effective_mode():
    assert labels.effective_mode("block", {"mode": "monitor"}) == "monitor"
    assert labels.effective_mode("off", {"mode": "block"}) == "off"
    assert labels.effective_mode("monitor", {}) == "monitor"


def test_sites_report_label_settings(basic_config, monkeypatch, capsys):
    routers = [
        {"name": "late@docker", "rule": "Host(`late.example.com`)", "entryPoints": ["web"],
         "middlewares": ["waf@file", "app-waf@docker"]},
        {"name": "early@docker", "rule": "Host(`early.example.com`)", "entryPoints": ["bare"],
         "middlewares": ["app-waf@docker", "waf@file"]},
        {"name": "none@docker", "rule": "Host(`none.example.com`)", "entryPoints": ["web"]},
    ]  # fmt: skip
    middlewares = [
        {"name": "waf@file", "plugin": {"openwaf": ENTRY}},
        {"name": "app-waf@docker", "plugin": {"openwaf": SETTINGS}},
        {"name": "headers@file", "headers": {"customRequestHeaders": {}}},
        {"name": "other@docker", "plugin": {"someplugin": {"key": "value"}}},
    ]

    def fetch(url, timeout=5.0, auth=""):
        return middlewares if "/middlewares" in url else routers

    monkeypatch.setattr(discovery, "http_get_json", fetch)
    monkeypatch.setattr(discovery, "http_get_text", lambda url, timeout=5.0, auth="": json.dumps(fetch(url)))
    basic_config.traefik_api = "http://traefik:8080"
    with open(basic_config.config_file, "a") as f:
        f.write("labels: {stricter_only: false, exclude_rules: [913100]}\n")
    os.remove(basic_config.engine_key_file)
    result = svc(basic_config).sites()  # no engine key yet: only what tightens protection applies (paranoia 2)
    early = {d["host"]: d for d in result["discovered"]}["early.example.com"]["routers"][0]["labels"]
    assert early["applied"] == {"paranoia": 2}
    assert {i["setting"] for i in early["ignored"] if i["reason"] == labels.NO_KEY} == {"mode", "exclude_rules"}
    warnings = svc(basic_config).status()["warnings"]  # review of #13, M1: visible in `openwaf status` / the UI
    assert any("per-app settings of early@docker" in w and "no engine key" in w for w in warnings), warnings
    key = enginekey.create(basic_config.engine_key_file)
    middlewares[0]["plugin"]["openwaf"] = {**ENTRY, "engineKeyFile": "/dynamic/openwaf/engine-key"}
    result = svc(basic_config).sites()
    assert key not in json.dumps(result)
    found = {d["host"]: d for d in result["discovered"]}
    assert found["early.example.com"]["mode"] == "monitor"
    assert found["early.example.com"]["routers"][0]["labels"]["applied"]["exclude_rules"] == ["913100"]
    assert found["late.example.com"]["mode"] == "block"
    assert found["late.example.com"]["routers"][0]["labels"]["applied"] == {}
    assert "labels" not in found["none.example.com"]["routers"][0]
    assert found["none.example.com"]["inspected"] == "no"
    assert result["middlewares"]["waf@file"]["routers"] == 2 and not result["middlewares"]["waf@file"]["fail_open"]
    assert result["labels_policy"]["exclude_rules"] == ["913100"]
    assert discovery.openwaf_middlewares("http://traefik:8080", fetch=lambda url, auth="": middlewares) == {
        "waf@file": {**ENTRY, "engineKeyFile": "/dynamic/openwaf/engine-key"},
        "app-waf@docker": SETTINGS,
    }
    monkeypatch.setenv("OPENWAF_TRAEFIK_API", "http://traefik:8080")
    code, out, _ = run(capsys, "sites")
    assert code == 0
    assert "labels from app-waf@docker: applied mode=monitor paranoia=2 exclude_rules=913100" in out
    assert "labels: ignored exclude_rules=['942100']: not listed in labels.exclude_rules" in out
    assert "already inspected by waf@file" in out
    assert "labels policy: allowed=True stricter_only=False exclude_rules=913100" in out


# review PR #10, finding 9: a digit-only name is a name first; a position only when no rule has that name
def test_rate_remove_prefers_names_over_positions(basic_config, watcher):
    s = svc(basic_config)
    for name in ("A", "B", "1"):
        s.rate_add({"name": name, "limit": 5})
    assert s.rate_remove("1")["change"]["removed"]["name"] == "1"  # not B (position 1)
    assert [r["name"] for r in s.rate_list()] == ["A", "B"]
    assert s.rate_remove("1")["change"]["removed"]["name"] == "B"  # no rule named "1" left: position 1
    with pytest.raises(OpError, match="no rate limit named '7'"):
        s.rate_remove("7")


# review PR #10, finding 17: the rate limit fields are listed by the REST body, the MCP tool and the CLI - their
# defaults come from config.RateLimit (one source)
def test_rate_defaults_have_one_source():
    import inspect

    from openwaf import api
    from openwaf.config import RATE_DEFAULTS, RateLimit

    fields = set(RateLimit.model_fields)
    assert RATE_DEFAULTS["window"] == 60 and RATE_DEFAULTS["status"] == 429 and RATE_DEFAULTS["methods"] == []
    body = api.RateBody.model_fields
    assert set(body) == fields - {"collection"} | {"replace"}  # the collection is assigned by OpenWAF
    for name, value in RATE_DEFAULTS.items():
        assert body[name].get_default(call_default_factory=True) == value, name
    tool = inspect.signature(_mcp_tool("rate_add"))
    assert set(tool.parameters) == fields - {"collection"} | {"replace"}
    for name, value in RATE_DEFAULTS.items():
        expected = None if name == "methods" else value  # None = [] (a mutable default in a signature)
        assert tool.parameters[name].default == expected, name
    parser = cli.build_parser()
    args = parser.parse_args(["rate", "add", "--name", "x", "--limit", "1"])
    for name in ("window", "site", "path", "match", "action", "penalty", "status"):
        assert getattr(args, name) == RATE_DEFAULTS[name], name


def _mcp_tool(name):
    """The Python function behind an MCP tool."""
    server = mcp_server.build(lambda: None)
    tool = server._tool_manager.get_tool(name)
    return tool.fn


# review of #10, finding 1: `openwaf sites` says why per-app settings would be ignored: the engine refuses the
# requests of an inspecting middleware without engineKeyFile (or with the removed inline engineKey)
def test_analyse_checks_the_engine_key_of_the_inspecting_middleware():
    key = "the-backends-engine-key-0123456789abcdef"
    digest = enginekey.digest(key)
    permissive = Labels(stricter_only=False)
    app = {"settingsOnly": "true", "mode": "monitor", "skipStaticFiles": "true"}
    cases = {
        "right": ({"wafUrl": "http://e", "engineKeyFile": "/k/engine-key", "failOpen": "true"}, ""),
        "missing": ({"wafUrl": "http://e", "failOpen": "true"}, "has no engineKeyFile"),
        "inline": ({"wafUrl": "http://e", "engineKey": key, "failOpen": "true"}, "inline engineKey"),
    }
    for name, (inspector, reason) in cases.items():
        chain = labels.analyse(["app", "waf"], {"app": app, "waf": inspector}, permissive, digest)
        if not reason:
            assert chain["applied"] == {"mode": "monitor", "skip_static_files": True, "fail_open": True}, name
            continue
        # only the inspecting instance's own plugin-side option applies; the key is never in a reason
        assert chain["applied"] == {"fail_open": True}, name
        assert {i["setting"] for i in chain["ignored"]} == {"mode", "skip_static_files"}, name
        assert all(reason in i["reason"] and key not in i["reason"] for i in chain["ignored"]), name
    no_key = labels.analyse(["app", "waf"], {"app": app, "waf": cases["right"][0]}, permissive, "")
    assert no_key["applied"] == {"fail_open": True} and no_key["ignored"][0]["reason"] == labels.NO_KEY


def test_cli_key_creates_rotates_never_prints(basic_config, watcher, capsys):
    os.remove(basic_config.engine_key_file)
    code, out, _ = run(capsys, "key")
    key = enginekey.read(basic_config.engine_key_file)
    assert code == 0 and enginekey.KEY_RE.match(key) and "created" in out and "engineKeyFile" in out
    assert key not in out
    assert enginekey.digest(key) in before(basic_config)  # the rules were applied with the key's digest
    assert key not in before(basic_config)
    code, out, _ = run(capsys, "key")
    assert code == 0 and "unchanged" in out and enginekey.read(basic_config.engine_key_file) == key
    code, out, _ = run(capsys, "key", "--rotate")
    new = enginekey.read(basic_config.engine_key_file)
    assert code == 0 and new != key and new not in out and "previous key stays accepted" in out
    rules = before(basic_config)
    assert enginekey.digest(new) in rules and enginekey.digest(key) in rules  # both, during the grace period
    code, out, _ = run(capsys, "labels", "key", "--new")  # the old name still works
    assert code == 0 and enginekey.read(basic_config.engine_key_file) not in (key, new)
    trail = [t for t in audit.tail(basic_config.audit_trail) if t["command"] == "key"]
    assert len(trail) == 3 and not any(k in json.dumps(trail) for k in (key, new))
    code, out, _ = run(capsys, "status")
    assert "engine key: set; rotation in progress - the previous key is accepted until" in out


def test_the_engine_key_never_leaves_the_backend(basic_config, watcher):
    """No REST answer, MCP tool, CLI output or audit entry contains it: the plugin reads the file."""
    svc(basic_config).engine_key()
    key = enginekey.read(basic_config.engine_key_file)
    client = TestClient(create_app(TOKEN, basic_config))
    answers = [
        client.get("/api/status", headers=H),
        client.get("/api/config", headers=H),
        client.get("/api/sites", headers=H),
        client.post("/api/apply?dry_run=true", headers=H),
        client.put("/api/labels?dry_run=true", headers=H, json={"stricter_only": False}),
        client.put("/api/labels", headers=H, json={"stricter_only": False}),
        client.get("/api/audit", headers=H),
    ]
    assert all(r.status_code == 200 for r in answers), [r.text for r in answers]
    assert answers[0].json()["engine_key"] is True
    assert not any(key in r.text for r in answers)
    with open(basic_config.audit_trail) as f:
        assert key not in f.read()
    names = {tool.name for tool in anyio.run(mcp_server.build(lambda: svc(basic_config)).list_tools)}
    assert not any("key" in name for name in names)


def test_collector_never_stores_the_engine_key(settings):
    from openwaf import collector, config, sites

    entry = {
        "transaction": {"transaction_id": "k1", "time": "10/Dec/2026:10:00:00.000000 +0000",
                        "remote_address": "192.0.2.1"},
        "request": {"request_line": "GET /?q=1 HTTP/1.1",
                    "headers": {"Host": "app.example.com", "X-OpenWAF-Key": "leaked-0123456789abcdefghijklmnop"}},
        "response": {"status": 403},
        "audit_data": {"messages": [], "action": {"intercepted": True}},
    }  # fmt: skip
    with collector.db(settings.db_file) as conn:
        assert collector.store(conn, entry, sites.site_modes(config.Config()), lambda ip: "")
        conn.commit()
    detail = collector.detail(settings.db_file, unique_id="k1")
    assert detail and detail["request"]["headers"]["X-OpenWAF-Key"] == "(removed)"


# review of #13, L2: the engine masks the key in the request headers only - a rule may quote it elsewhere
def test_collector_removes_the_engine_key_anywhere(basic_config):
    from conftest import write_audit_log

    key = enginekey.create(basic_config.engine_key_file)
    entry = {
        "transaction": {"transaction_id": "k2", "remote_address": "192.0.2.1"},
        "request": {"request_line": "GET / HTTP/1.1", "headers": {"Host": "app.example.com"}},
        "response": {"status": 403},
        "audit_data": {"messages": [f'Warning. [msg "custom rule quoting {key}"] [data "Matched Data: {key}"]'],
                       "action": {"intercepted": True}},
    }  # fmt: skip
    write_audit_log(basic_config.audit_log, [entry])
    svc(basic_config).collect()
    from openwaf import collector

    detail = collector.detail(basic_config.db_file, unique_id="k2")  # the stored event (compressed in the DB)
    stored = json.dumps(detail)
    assert detail and key not in stored and "custom rule quoting (removed)" in stored


# review of #13, L3: rotation is atomic; an invalid key file (e.g. a mounted secret) is never overwritten
def test_key_rotation_keeps_the_old_key_when_the_engine_rejects_the_rules(basic_config, monkeypatch):
    from conftest import FakeWatcher

    with open(basic_config.config_file, "a") as f:
        f.write("labels: {stricter_only: false}\n")
    watcher = FakeWatcher(basic_config)
    watcher.t.start()
    try:
        svc(basic_config).engine_key()
        old = enginekey.read(basic_config.engine_key_file)
        rules = before(basic_config)
        watcher.broken = True  # the engine rejects the next rules
        with pytest.raises(OpError, match="the key was not changed"):
            svc(basic_config).engine_key(new=True)
        assert enginekey.read(basic_config.engine_key_file) == old and before(basic_config) == rules
        assert not [n for n in os.listdir(os.path.dirname(basic_config.engine_key_file)) if n.startswith(".engine")]
        assert enginekey.rotation(basic_config.state_dir) == {}  # no rotation started
    finally:
        watcher.stop.set()
        watcher.t.join(2)


def test_an_invalid_key_file_is_not_overwritten(basic_config):
    with open(basic_config.engine_key_file, "w") as f:
        f.write("not a key\n")
    with pytest.raises(OpError, match="exists but is not a valid engine key"):
        svc(basic_config).engine_key()
    with open(basic_config.engine_key_file) as f:
        assert f.read() == "not a key\n"


# review of #13 (2), N1: replacing a rule (same name) keeps its counter collection
def test_rate_replace_keeps_the_collection(basic_config, watcher):
    s = svc(basic_config)
    for name in ("a", "b", "c", "d"):
        s.rate_add({"name": name, "limit": 5})
    before_replace = {r["name"]: r["collection"] for r in s.rate_list()}
    s.rate_remove("a")
    s.rate_add({"name": "d", "limit": 9}, replace=True)
    after = {r["name"]: r["collection"] for r in s.rate_list()}
    assert after == {n: before_replace[n] for n in ("b", "c", "d")}


# review of #13 (2), N4: a failed rename after the apply leaves rules and key file in step
def test_key_rotation_when_storing_the_key_fails(basic_config, monkeypatch):
    from conftest import FakeWatcher

    with open(basic_config.config_file, "a") as f:
        f.write("labels: {stricter_only: false}\n")
    watcher = FakeWatcher(basic_config)
    watcher.t.start()
    try:
        svc(basic_config).engine_key()
        old = enginekey.read(basic_config.engine_key_file)
        real_replace = os.replace

        def failing_replace(src, dst):
            if dst == basic_config.engine_key_file:
                raise OSError("disk full")
            return real_replace(src, dst)

        monkeypatch.setattr(os, "replace", failing_replace)
        with pytest.raises(OpError, match=r"cannot store the new key .*disk full.*previous key were applied again"):
            svc(basic_config).engine_key(new=True)
        monkeypatch.setattr(os, "replace", real_replace)
        assert enginekey.read(basic_config.engine_key_file) == old
        assert enginekey.digest(old) in before(basic_config)  # the rules match the key file again
        assert enginekey.rotation(basic_config.state_dir) == {}  # no previous key accepted
    finally:
        watcher.stop.set()
        watcher.t.join(2)


def test_concurrent_key_creation_gives_one_key(basic_config, watcher):
    import threading

    os.remove(basic_config.engine_key_file)
    created = []
    threads = [threading.Thread(target=lambda: created.append(svc(basic_config).engine_key()["created"]))
               for _ in range(3)]  # fmt: skip
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(created) == [False, False, True] and enginekey.read(basic_config.engine_key_file)


# review of #13 (2), nit: without the key, a ref that is not in labels.exclude_rules is a policy matter, not a key one
def test_ignored_kinds_without_the_key():
    permissive = Labels(stricter_only=False, exclude_rules=["913100"])
    app = {"settingsOnly": "true", "mode": "monitor", "excludeRules": "913100,942100", "paranoia": "3"}
    chain = labels.analyse(["app", "waf"], {"app": app, "waf": {"wafUrl": "http://e"}}, permissive, "a" * 40)
    kinds = {(i["setting"], str(i["value"])): i["kind"] for i in chain["ignored"]}
    assert kinds[("mode", "monitor")] == "key" and kinds[("exclude_rules", "['913100']")] == "key"
    assert kinds[("exclude_rules", "['942100']")] == "policy"  # not listed: ignored with the key too
    assert chain["applied"] == {"paranoia": 3} and kinds[("paranoia", "3")] == "note"


def test_status_line_without_a_key(basic_config, capsys):
    os.remove(basic_config.engine_key_file)
    _code, out, _ = run(capsys, "status")
    assert "engine key: MISSING - the engine refuses every request" in out
    assert "does not exist yet: the engine refuses every request" in out


# review of #15, M1 / #19: a hand-edited openwaf.yml (or one from an older version) applied with `openwaf apply` must
# keep every rule's counter collection across later hand edits - without openwaf.yml being rewritten (comments stay)
def test_apply_keeps_hand_edit_collections_without_rewriting_the_file(basic_config, watcher):
    import yaml

    names = [f"rule{i}" for i in range(1, 13)] + ["stable"]
    with open(basic_config.config_file, "a") as f:  # written by hand: no collections
        f.write("# my note\n" + yaml.safe_dump({"rate_limits": [{"name": n, "limit": 5} for n in names]}))
    with open(basic_config.config_file) as f:
        written = f.read()
    svc(basic_config).apply()
    with open(basic_config.config_file) as f:
        assert f.read() == written  # not rewritten
    before = {r["name"]: r["collection"] for r in svc(basic_config).rate_list()}
    assert all(before.values())
    # by hand again: four rules before it removed, one added
    data = yaml.safe_load(written)
    data["rate_limits"] = [*data["rate_limits"][4:], {"name": "new", "limit": 3}]
    with open(basic_config.config_file, "w") as f:
        f.write(yaml.safe_dump(data))
    assert {r["name"]: r["collection"] for r in svc(basic_config).rate_list()}["stable"] == before["stable"]
    svc(basic_config).apply()
    after = {r["name"]: r["collection"] for r in svc(basic_config).rate_list()}
    assert all(after[n] == before[n] for n in names[4:]) and after["new"]
    with open(basic_config.config_file) as f:
        assert "collection" not in f.read()
    assert svc(basic_config).status()["rules_in_sync"]
    assert audit.tail(basic_config.audit_trail)[-1]["command"] == "apply"


def test_apply_reports_a_rate_state_that_could_not_be_saved(basic_config, watcher, monkeypatch, caplog):
    from openwaf import ratestate

    s = svc(basic_config)
    s.rate_add({"name": "Login", "limit": 5, "path": "/login"})
    assert s.apply()["rate_state_saved"] is True

    def fail(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(ratestate, "save", fail)
    result = svc(basic_config).apply()
    assert result["ok"] and result["rate_state_saved"] is False
    assert any(r.levelname == "ERROR" and "could not save" in r.getMessage() for r in caplog.records)
