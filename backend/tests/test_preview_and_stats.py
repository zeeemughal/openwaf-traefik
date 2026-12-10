# SPDX-License-Identifier: Apache-2.0
"""Dry runs (preview a change: nothing saved, applied or audited) and the event statistics, through the service and
the REST API - both exist for the web UI (ui/), which previews every change before it makes it."""

import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest
from conftest import write_audit_log
from fastapi.testclient import TestClient

from openwaf import audit, collector, config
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
    assert preview == {"ok": True, "dry_run": True, "changed": preview["changed"]}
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
