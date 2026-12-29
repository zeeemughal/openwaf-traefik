# SPDX-License-Identifier: Apache-2.0
"""Dry runs (preview a change: nothing saved, applied or audited) and the event statistics, through the service and
the REST API - both exist for the web UI (ui/), which previews every change before it makes it."""

import dataclasses
import hashlib
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest
from conftest import write_audit_log
from fastapi.testclient import TestClient

from openwaf import audit, collector, config, server, service
from openwaf.api import create_app
from openwaf.service import OpError, Service

CFG = config.loads("mode: monitor\nsites: {app.localhost: {mode: block}}")  # as recorded (tests/e2e/security.yml)

TOKEN = "test-token-0123456789abcdef"
H = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def client(basic_config):
    return TestClient(create_app(TOKEN, basic_config))


def snapshot(settings):
    """Everything a change may touch: openwaf.yml, the rule files, the audit trail."""
    out = {}
    for path in (settings.config_file, settings.audit_trail):
        out[path] = Path(path).read_bytes() if os.path.exists(path) else None
    for root, _dirs, names in os.walk(settings.rules_dir):
        for name in names:
            path = os.path.join(root, name)
            out[path] = Path(path).read_bytes()
    return out


# ---------------------------------------------------------------- dry run
def test_dry_run_changes_nothing(basic_config):
    before = snapshot(basic_config)
    s = Service(basic_config, interface="api", dry_run=True)  # no watcher: a real apply would time out
    r = s.ip("block", "add", "203.0.113.0/24")
    assert r["ok"] and r["dry_run"] and "apply" not in r
    assert "+- 203.0.113.0/24" in r["diff"] and r["diff"].startswith("--- openwaf.yml")
    assert set(r["files"]) >= {"openwaf-config.conf", "openwaf-before.conf", "openwaf-after.conf"}
    r = s.site_set("shop.example.com", mode="monitor", paranoia=2)
    assert "+  shop.example.com:" in r["diff"] and r["change"]["site"] == "shop.example.com"
    assert s.site_remove("monitor.example.com")["diff"].count("-  monitor.example.com:") == 1
    assert s.set_mode("monitor")["diff"].count("+mode: monitor") == 1
    assert s.exclusion_add("913100", site="app.example.com")["dry_run"]
    assert s.custom_rules_set('SecRule ARGS "@rx x" "id:10003,phase:2,deny"')["dry_run"]
    assert s.rate_preset("login")["change"]["rule"]["name"] == "Login brute force"
    assert s.labels_set(stricter_only=False)["diff"].count("+  stricter_only: false") == 1
    assert snapshot(basic_config) == before  # nothing saved, applied or audited


def test_dry_run_reports_errors_without_auditing(basic_config):
    s = Service(basic_config, interface="api", dry_run=True)
    with pytest.raises(OpError, match="is not in the block list"):
        s.ip("block", "del", "203.0.113.9")
    with pytest.raises(OpError):
        s.custom_rules_set('SecRule ARGS "@rx x" "id:10003,phase:2,exec:/bin/sh"')
    assert audit.tail(basic_config.audit_trail) == []


def test_dry_run_keeps_target_warnings(basic_config):
    r = Service(basic_config, dry_run=True).exclusion_add("942100", site="app.example.com", target="ARGS:json.q")
    assert r["dry_run"] and "ARGS:json.q" in r["warnings"][0]


def test_apply_dry_run_lists_the_files_that_would_change(basic_config, watcher):
    with pytest.raises(OpError, match="apply_preview"):
        Service(basic_config, dry_run=True).apply()
    preview = Service(basic_config).apply_preview()
    assert preview == {
        "ok": True,
        "dry_run": True,
        "changed": preview["changed"],
        "config_hash": preview["config_hash"],
    }
    files = Service(basic_config).generate(config.load(basic_config.config_file))
    assert preview["config_hash"] == service.config_hash(Path(basic_config.config_file).read_text(), files)
    assert "openwaf-before.conf" in preview["changed"]  # the engine still has the initial placeholder files
    Service(basic_config).apply()
    assert Service(basic_config).apply_preview()["changed"] == []
    with open(basic_config.config_file, "w") as f:
        f.write("mode: nonsense\n")
    with pytest.raises(OpError) as raised:
        Service(basic_config).apply_preview()
    assert raised.value.result["errors"]


def test_api_dry_run(client, basic_config):
    before = snapshot(basic_config)
    r = client.post("/api/ip/block?dry_run=true", headers=H, json={"ip": "203.0.113.0/24"})
    assert r.status_code == 200 and r.json()["dry_run"] and "203.0.113.0/24" in r.json()["diff"]
    r = client.put("/api/sites/shop.example.com?dry_run=1", headers=H, json={"mode": "off"})
    assert r.status_code == 200 and "mode: 'off'" in r.json()["diff"]
    r = client.post("/api/exclusions?dry_run=true", headers=H, json={"rules": ["913100"], "site": "app.example.com"})
    assert r.status_code == 200 and r.json()["dry_run"]
    assert client.post("/api/rate-limits/presets/api?dry_run=true", headers=H).json()["dry_run"]
    assert client.delete("/api/sites/nope.example.com?dry_run=true", headers=H).status_code == 409
    assert client.post("/api/ip/block?dry_run=maybe", headers=H, json={"ip": "203.0.113.1"}).status_code == 422
    assert client.post("/api/apply?dry_run=true", headers=H).json()["dry_run"]
    assert client.post("/api/ip/block?dry_run=true", json={"ip": "203.0.113.1"}).status_code == 401
    r = client.post("/api/lists/update?dry_run=true", headers=H)  # no preview for downloads: refused, not run
    assert r.status_code == 400 and "no dry run" in r.json()["error"]
    assert snapshot(basic_config) == before


# ---------------------------------------------------------------- statistics
def test_stats_empty(settings):
    now = int(time.time())
    out = collector.stats(settings.db_file, now - 3600, now, 300)
    assert out["totals"] == {"blocked": 0, "monitored": 0, "counted": 0, "logged": 0}
    assert len(out["series"]) in (12, 13) and all(b["blocked"] == 0 for b in out["series"])
    assert out["top_rules"] == [] and not os.path.exists(settings.db_file)


def test_stats_counts_and_tops(settings, events):
    write_audit_log(settings.audit_log, [e["entry"] for e in events])
    collector.Collector(settings.audit_log, settings.db_file, settings.state_dir, lambda ip: "ZZ").run(CFG)
    with closing(sqlite3.connect(settings.db_file)) as conn:  # one old event outside the window
        conn.execute("UPDATE events SET ts=ts-90000 WHERE id=1")
        conn.commit()
    stored = collector.query(settings.db_file, action="all", limit=1000)
    in_window = [e for e in stored if e["id"] != 1]
    now = int(time.time())
    out = collector.stats(settings.db_file, now - 86400, now, 3600)
    for label in ("blocked", "monitored", "counted", "logged"):
        assert out["totals"][label] == sum(1 for e in in_window if e["action"] == label)
        assert sum(b[label] for b in out["series"]) == out["totals"][label]
    assert [b["ts"] for b in out["series"]] == sorted(b["ts"] for b in out["series"])
    assert all(b["ts"] % 3600 == 0 for b in out["series"])
    attacks = [e for e in in_window if e["action"] in ("blocked", "monitored", "counted")]
    assert sum(t["count"] for t in out["top_sites"]) == len(attacks)
    assert out["top_ips"][0]["country"] == "ZZ" and out["top_countries"][0]["country"] == "ZZ"
    assert out["top_rules"][0]["count"] >= out["top_rules"][-1]["count"] and out["top_rules"][0]["rule_msg"]
    assert len(out["top_rules"]) <= collector.STATS_TOP and out["top_categories"]


def test_stats_service_and_api(client, basic_config):
    s = Service(basic_config)
    assert s.stats(1)["bucket"] == 300 and s.stats(48)["bucket"] == 3600 and s.stats(24 * 30)["bucket"] == 86400
    with pytest.raises(OpError, match="hours"):
        s.stats(0)
    r = client.get("/api/stats?hours=6", headers=H)
    assert r.status_code == 200 and r.json()["bucket"] == 300 and r.json()["totals"]["blocked"] == 0
    assert client.get("/api/stats?hours=0", headers=H).status_code == 422
    assert client.get("/api/stats?hours=100000", headers=H).status_code == 422
    assert client.get("/api/stats").status_code == 401


# ---------------------------------------------------------------- preview binding (review of #11, M1)
def test_preview_hash_binds_the_commit(basic_config, watcher):
    preview = Service(basic_config, dry_run=True).ip("block", "add", "203.0.113.7")
    assert preview["config_hash"] == service.config_hash(Path(basic_config.config_file).read_text())
    done = Service(basic_config, expect=preview["config_hash"]).ip("block", "add", "203.0.113.7")
    assert done["ok"] and "203.0.113.7" in Path(basic_config.config_file).read_text()
    # the same preview again: openwaf.yml changed in between (by the commit above) - refused, nothing changed
    before = snapshot(basic_config)
    with pytest.raises(OpError, match="changed since the preview") as stale:
        Service(basic_config, expect=preview["config_hash"]).ip("block", "add", "203.0.113.8")
    assert stale.value.status == 409 and stale.value.result["stale_preview"]
    assert snapshot(basic_config) == before  # not even audited: nothing was attempted
    now = service.config_hash(Path(basic_config.config_file).read_text())
    assert preview["config_hash"] != now != service.config_hash(None)


def test_rest_exclusion_removal_race(client, basic_config, watcher):
    """The reviewer's probe: two exclusions, the user previews "remove #0" (913100), another client removes #0 first;
    the user's confirm must not remove 942100, which was never previewed."""
    for rule in ("913100", "942100"):
        assert client.post("/api/exclusions", headers=H, json={"rules": [rule]}).status_code == 200
    preview = client.delete("/api/exclusions/0?dry_run=true", headers=H).json()
    assert preview["change"]["removed"]["rules"] == ["913100"]
    assert client.delete("/api/exclusions/0", headers=H).status_code == 200  # the other client
    r = client.delete(f"/api/exclusions/0?expect={preview['config_hash']}", headers=H)
    assert r.status_code == 409 and r.json()["stale_preview"] and "preview the change again" in r.json()["error"]
    assert [e["rules"] for e in client.get("/api/config", headers=H).json()["exclusions"]] == [["942100"]]
    fresh = client.delete("/api/exclusions/0?dry_run=true", headers=H).json()
    assert client.delete(f"/api/exclusions/0?expect={fresh['config_hash']}", headers=H).status_code == 200
    assert client.delete("/api/exclusions/0?expect=nothex", headers=H).status_code == 422


def test_apply_takes_the_preview_hash_too(client, basic_config, watcher):
    preview = client.post("/api/apply?dry_run=true", headers=H).json()
    assert client.post(f"/api/apply?expect={preview['config_hash']}", headers=H).status_code == 200
    Path(basic_config.config_file).write_text(Path(basic_config.config_file).read_text() + "paranoia: 2\n")
    assert client.post(f"/api/apply?expect={preview['config_hash']}", headers=H).json()["stale_preview"] is True


# ---------------------------------------------------------------- strict query parameters (review of #11, M2)
CHANGES = {"POST", "PUT", "DELETE"}
NOT_CHANGES = {"/api/validate", "/api/test", "/api/update/check"}  # POST, but change nothing


def _routes(app):
    from fastapi.routing import APIRoute

    for route in app.routes:
        if isinstance(route, APIRoute):
            for method in sorted(route.methods):
                yield route, method, re.sub(r"\{([a-z_]+)(:path)?\}", "x", route.path)


def _query_params(route):
    names, pending = set(), [route.dependant]
    while pending:
        dependant = pending.pop()
        names |= {p.alias for p in dependant.query_params}
        pending += dependant.dependencies
    return names


def test_every_route_refuses_undeclared_query_parameters(client):
    seen = 0
    for route, method, path in _routes(client.app):
        declared = _query_params(route)
        for bogus in ("dryrun=true", "dry-run=1", "x=1", "dry_run=true"):
            if bogus.split("=")[0] in declared:
                continue
            r = client.request(method, f"{path}?{bogus}", headers=H)
            assert r.status_code == 400, (method, path, bogus, r.status_code)
            assert "unknown query parameter" in r.json()["error"]
            seen += 1
        # every change of openwaf.yml can be previewed and bound to its preview; nothing else takes dry_run
        changes = method in CHANGES and route.path.startswith("/api/") and route.path not in NOT_CHANGES
        assert ({"dry_run", "expect"} <= declared) == changes, (method, route.path, declared)
    assert seen > 40


def test_misspelt_dry_run_never_changes_anything(client, basic_config):
    before = snapshot(basic_config)
    r = client.post("/api/ip/block?dryrun=true", headers=H, json={"ip": "203.0.113.0/24"})
    assert r.status_code == 400 and snapshot(basic_config) == before


# ---------------------------------------------------------------- dry runs have no side effects (review of #11, L2)
def data_snapshot(settings):
    out = snapshot(settings)
    for root, _dirs, names in os.walk(settings.data_dir):
        for name in names:
            path = os.path.join(root, name)
            out[path] = Path(path).read_bytes()
    return out


def test_dry_run_with_a_target_collects_nothing(basic_config, events):
    write_audit_log(basic_config.audit_log, [e["entry"] for e in events])  # uncollected events waiting
    before = data_snapshot(basic_config)
    r = Service(basic_config, dry_run=True).exclusion_add("942100", site="app.example.com", target="ARGS:json.q")
    assert r["dry_run"] and r["warnings"]  # the warning still comes (from the events stored so far)
    assert data_snapshot(basic_config) == before  # no events.db, no collector state


def test_dry_run_does_not_wait_for_a_running_apply(basic_config):
    from openwaf import apply as applymod

    with applymod.lock(basic_config.lock_file):  # an apply (up to OPENWAF_RELOAD_TIMEOUT) holds the lock
        started = time.monotonic()
        assert Service(basic_config, dry_run=True).set_mode("monitor")["dry_run"]
        assert time.monotonic() - started < 2


# ---------------------------------------------------------------- statistics cost (review of #11, L3)
def test_stats_are_cached_per_period(basic_config, monkeypatch):
    calls = []
    real = collector.stats
    monkeypatch.setattr(collector, "stats", lambda *a: calls.append(a) or real(*a))
    s = Service(basic_config)
    s.stats(720)
    s.stats(720)
    Service(basic_config).stats(720)  # another request, same period
    assert len(calls) == 1
    s.stats(24)
    assert len(calls) == 2
    monkeypatch.setattr(service, "STATS_CACHE_SECONDS", 0)
    s.stats(720)
    assert len(calls) == 3


# ---------------------------------------------------------------- audit actor (review of #11, L7 and nit)
def test_actor_from_a_forward_auth_header(basic_config, watcher):
    basic_config.api_actor_header = "Remote-User"
    c = TestClient(create_app(TOKEN, basic_config))
    assert c.put("/api/mode", headers={**H, "Remote-User": "alice <x>"}, json={"mode": "monitor"}).status_code == 200
    assert audit.tail(basic_config.audit_trail)[-1]["actor"] == "alicex@testclient"
    assert c.put("/api/mode", headers={**H, "Remote-User": "admin@10.0.0.1"}, json={"mode": "block"}).status_code == 200
    assert audit.tail(basic_config.audit_trail)[-1]["actor"] == "admin_at_10.0.0.1@testclient"  # no forged address
    assert c.put("/api/mode", headers=H, json={"mode": "block"}).status_code == 200
    assert audit.tail(basic_config.audit_trail)[-1]["actor"] == "testclient"
    plain = TestClient(create_app(TOKEN, dataclasses.replace(basic_config, api_actor_header="")))
    assert plain.put("/api/mode", headers={**H, "Remote-User": "mallory"}, json={"mode": "monitor"}).status_code == 200
    assert audit.tail(basic_config.audit_trail)[-1]["actor"] == "testclient"  # header ignored unless configured


def test_servers_never_trust_forwarded_headers(basic_config, monkeypatch):
    seen = []
    monkeypatch.setattr(server.uvicorn, "Config", lambda *a, **k: seen.append(k) or k)
    monkeypatch.setattr(server.uvicorn, "Server", lambda config: config)
    basic_config.api_enabled = basic_config.mcp_http_enabled = True
    server._servers(basic_config, TOKEN)
    assert len(seen) == 2 and all(k["proxy_headers"] is False for k in seen)


# review of #11, M1: removal by position can also name what it expects there (CLI and MCP have no preview step)
def test_exclusion_removal_checks_the_expected_exclusion(client, basic_config, watcher, capsys):
    from openwaf import cli

    for rule in ("913100", "942100"):
        client.post("/api/exclusions", headers=H, json={"rules": [rule], "site": "app.example.com"})
    r = client.request("DELETE", "/api/exclusions/0", headers=H, json={"rules": ["942100"]})
    assert r.status_code == 409 and "not the expected one" in r.json()["error"]
    assert len(client.get("/api/config", headers=H).json()["exclusions"]) == 2  # nothing removed
    r = client.request("DELETE", "/api/exclusions/0", headers=H, json={"rules": "913100", "site": "app.example.com"})
    assert r.status_code == 200 and r.json()["change"]["removed"]["rules"] == ["913100"]
    assert cli.main(["exclusion", "del", "0", "--rules", "913100"]) == 1  # 942100 is #0 now
    assert "not the expected one" in capsys.readouterr().err
    assert client.request("DELETE", "/api/exclusions/0", headers=H, json={"bogus": 1}).status_code == 422
    assert cli.main(["exclusion", "del", "0", "--rules", "942100"]) == 0


def test_lists_update_refuses_expect(client):
    r = client.post(f"/api/lists/update?expect={'0' * 64}", headers=H)
    assert r.status_code == 400 and "no expect" in r.json()["error"]


def test_mcp_exclusion_remove_expected_rules(basic_config, watcher):
    import anyio
    from mcp import Client

    from openwaf import mcp_server

    Service(basic_config).exclusion_add("913100")

    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            wrong = await c.call_tool("exclusion_remove", {"index": 0, "expected_rules": "942100"})
            right = await c.call_tool("exclusion_remove", {"index": 0, "expected_rules": "913100"})
            return wrong, right

    wrong, right = anyio.run(main)
    assert wrong.is_error and "not the expected one" in wrong.content[0].text
    assert not right.is_error and right.structured_content["change"]["removed"]["rules"] == ["913100"]


# review of #13, L4: an apply preview lists rule files that also depend on the lists and the engine key
def test_apply_binding_covers_the_generated_rules(client, basic_config, watcher):
    from openwaf import enginekey

    with open(basic_config.config_file, "a") as f:
        f.write("labels: {stricter_only: false}\n")
    preview = client.post("/api/apply?dry_run=true", headers=H).json()
    with open(basic_config.config_file, "a") as f:  # another change in between
        f.write("deny_status: 406\n")
    r = client.post(f"/api/apply?expect={preview['config_hash']}", headers=H)
    assert r.status_code == 409 and r.json()["stale_preview"]
    # the engine key is not part of the preview: creating or rotating it (or the apply dropping the previous key of
    # a rotation) never makes a preview stale
    preview = client.post("/api/apply?dry_run=true", headers=H).json()
    enginekey.create(basic_config.engine_key_file)
    r = client.post(f"/api/apply?expect={preview['config_hash']}", headers=H)
    assert r.status_code == 200, r.text


# review of #13, M3: accepting a large list change is explicit and per list; a refusal is visible
def test_accept_large_change_needs_names_and_refusals_show_in_status(client, basic_config, monkeypatch):
    from openwaf import lists

    r = client.post("/api/lists/update", headers=H, json={"accept_large_change": True})
    assert r.status_code == 400 and "needs the names" in r.json()["error"]
    r = client.post("/api/lists/update", headers=H, json={"names": ["tor"], "accept_large_change": True})
    assert r.status_code == 400 and "SHA-256 of the held list you reviewed" in r.json()["error"]
    lst = lists.Lists(basic_config.data_dir)
    refused = {
        "time": 1,
        "reason": "tor: the new list changes too much",
        "sha256": hashlib.sha256(b"198.51.100.7\n").hexdigest(),
    }
    lst._save_state({"tor": {"error": "x", "refused": refused}})
    assert "tor: the new list changes too much" not in client.get("/api/status", headers=H).json()["warnings"]
    assert any("its held list is missing" in w for w in client.get("/api/status", headers=H).json()["warnings"])
    with open(lst.refused_path("tor"), "w") as f:  # shown as held only with its held list (#77)
        f.write("198.51.100.7\n")
    assert "tor: the new list changes too much" in client.get("/api/status", headers=H).json()["warnings"]


def test_actor_keeps_distinct_users_apart(basic_config, watcher):
    basic_config.api_actor_header = "Remote-User"
    c = TestClient(create_app(TOKEN, basic_config))
    for user in ("a@lice.com", "al@ice.com"):
        c.put("/api/mode", headers={**H, "Remote-User": user}, json={"mode": "monitor"})
    actors = [e["actor"] for e in audit.tail(basic_config.audit_trail)[-2:]]
    assert actors == ["a_at_lice.com@testclient", "al_at_ice.com@testclient"]
    # #21: cut to 64 characters before "@" becomes "_at_", so the cut never splits "_at_"
    c.put("/api/mode", headers={**H, "Remote-User": "x" * 63 + "@y"}, json={"mode": "block"})
    assert audit.tail(basic_config.audit_trail)[-1]["actor"] == "x" * 63 + "_at_@testclient"


# review of #13 (2), N5: the UI polls status - the Traefik API is asked for the label check at most once a minute
def test_status_caches_the_label_check(basic_config, monkeypatch):
    from openwaf import discovery

    calls = []
    monkeypatch.setattr(discovery, "http_get_json", lambda url, timeout=5.0, auth="": calls.append(url) or [])
    monkeypatch.setattr(discovery, "http_get_text", lambda url, timeout=5.0, auth="": calls.append(url) or "[]")
    basic_config.traefik_api = "http://traefik:8080"
    for _ in range(3):
        Service(basic_config).status()
    # engine key check: middlewares (options + raw text) and rawdata; label check: routers + middlewares - once
    assert len(calls) == 5
    monkeypatch.setattr(service, "LABEL_WARNINGS_SECONDS", 0)
    Service(basic_config).status()
    assert len(calls) == 10
