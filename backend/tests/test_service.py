# SPDX-License-Identifier: Apache-2.0
import json
import os

import pytest

from openwaf import apply as applymod
from openwaf import audit
from openwaf.service import OpError, Service


def svc(settings, interface="cli"):
    return Service(settings, interface=interface, actor="tester")


def test_apply_and_status(basic_config, watcher):
    s = svc(basic_config)
    assert s.status()["rules_in_sync"] is False
    r = s.apply()
    assert r["ok"] and r["result"] == "reloaded"
    st = s.status()
    assert (
        st["rules_in_sync"] and st["engine"]["result"] == "reloaded" and st["sites"]["monitor.example.com"] == "monitor"
    )
    assert s.apply()["result"] == "unchanged"
    trail = audit.tail(basic_config.audit_trail)
    assert [t["command"] for t in trail] == ["apply", "apply"] and trail[0]["interface"] == "cli"


def test_site_set_and_ip_lists(basic_config, watcher):
    s = svc(basic_config)
    r = s.site_set("New.Example.com", mode="monitor", paranoia=2)
    assert r["ok"] and r["apply"]["result"] == "reloaded"
    assert s.cfg_dict()["sites"]["new.example.com"]["paranoia"] == 2
    with open(os.path.join(basic_config.rules_dir, "openwaf-before.conf")) as f:
        assert "new\\\\.example\\\\.com" in f.read()
    s.ip("block", "add", "203.0.113.7/32")
    assert s.cfg_dict()["ip_block"] == ["203.0.113.7"]
    with pytest.raises(OpError, match="already"):
        s.ip("block", "add", "203.0.113.7")
    s.ip("block", "del", "203.0.113.7")
    assert s.cfg_dict()["ip_block"] == []
    with pytest.raises(OpError, match="invalid IP"):
        s.ip("allow", "add", "not-an-ip")
    trail = audit.tail(basic_config.audit_trail)
    assert [t["command"] for t in trail] == ["site set", "ip block add", "ip block add", "ip block del", "ip allow add"]
    assert trail[2]["result"]["ok"] is False and trail[0]["actor"] == "tester"


def test_rejected_rules_restore_config_and_rules(basic_config, watcher):
    s = svc(basic_config)
    s.apply()
    yml = open(basic_config.config_file).read()
    rules = applymod.managed_files(basic_config.rules_dir)
    with pytest.raises(OpError) as e:
        s.custom_rules_set('SecRule REQUEST_HEADERS:X-T "@streq x" "id:10002,phase:1,deny,nonsense_action"\n')
    assert "nonsense_action" in str(e.value) and "restored" in str(e.value)
    assert e.value.result["apply"]["rolled_back"] and e.value.result["apply"]["rollback_result"] == "reloaded"
    assert open(basic_config.config_file).read() == yml
    assert applymod.managed_files(basic_config.rules_dir) == rules
    last = audit.tail(basic_config.audit_trail)[-1]
    assert last["command"] == "custom-rules set" and last["result"]["ok"] is False


def test_invalid_change_is_not_saved(basic_config, watcher):
    s = svc(basic_config)
    yml = open(basic_config.config_file).read()
    with pytest.raises(OpError, match="not allowed"):
        s.custom_rules_set("Include /etc/passwd")
    with pytest.raises(OpError, match="invalid rule"):
        s.exclusion_add("drop table")
    assert open(basic_config.config_file).read() == yml


def test_engine_timeout_restores_config(basic_config):
    s = svc(basic_config)
    basic_config.reload_timeout = 0.3
    with pytest.raises(OpError, match="timeout"):
        s.set_mode("monitor")
    assert "mode: block" in open(basic_config.config_file).read()


def test_exclusions(basic_config, watcher):
    s = svc(basic_config)
    s.exclusion_add("913100", site="app.example.com", comment="scanner false positive")
    s.exclusion_add(["942100"], path="/search", target="ARGS:q")
    exs = s.cfg_dict()["exclusions"]
    assert len(exs) == 2 and exs[0]["rules"] == ["913100"]
    s.exclusion_remove(0)
    assert s.cfg_dict()["exclusions"][0]["rules"] == ["942100"]
    with pytest.raises(OpError, match="no exclusion"):
        s.exclusion_remove(5)


def test_validate(basic_config):
    s = svc(basic_config)
    assert s.validate()["ok"]
    r = s.validate("mode: nope")
    assert not r["ok"] and r["errors"][0].startswith("mode:")
    r = s.validate("anon: {tor: block}")
    assert not r["ok"] and "lists update" in r["errors"][0]


def test_logs_explain(basic_config, events):
    with open(basic_config.audit_log, "w") as f:
        for e in events:
            if e["expect_category"] != "Rate limit":
                f.write(json.dumps(e["entry"]) + "\n")
    s = svc(basic_config)
    rows = s.logs(action="blocked")
    assert rows and rows[0]["action"] == "blocked"
    ex = s.explain(rows[0]["unique_id"])
    assert ex["type"] == "event" and ex["messages"]
    assert ex["suggested_exclusion"]["rules"] and ex["suggested_exclusion"]["site"] == rows[0]["site"]
    assert s.explain(str(rows[0]["id"]))["unique_id"] == rows[0]["unique_id"]
    ipx = s.explain(rows[0]["ip"])
    assert ipx["type"] == "ip" and ipx["events"]
    assert s.explain("nothing-here")["type"] == "unknown"


def test_sites_with_discovery(basic_config, monkeypatch):
    from openwaf import discovery

    basic_config.traefik_api = "http://traefik:8080"
    monkeypatch.setattr(
        discovery,
        "http_get_json",
        lambda url, timeout=5.0, auth="": [
            {"name": "m@docker", "rule": "Host(`monitor.example.com`)", "entryPoints": ["web"]},
            {"name": "x@docker", "rule": "Host(`other.example.com`)", "entryPoints": ["web"]},
        ],
    )
    r = svc(basic_config).sites()
    assert r["discovery"] == "ok"
    assert {d["host"]: d["mode"] for d in r["discovered"]} == {
        "monitor.example.com": "monitor",
        "other.example.com": "block",
    }


def test_sites_discovery_error_is_reported(basic_config):
    basic_config.traefik_api = "http://127.0.0.1:9"
    r = svc(basic_config).sites()
    assert r["discovery"].startswith("error")


def test_canary_needs_target(basic_config):
    assert not svc(basic_config).canary()["ok"]
    assert "http(s)" in svc(basic_config).canary("ftp://x")["error"]


def test_write_failure_is_rolled_back_and_audited(basic_config, watcher, monkeypatch):
    """A7 at the service level: config restored, audit entry written, clear error."""
    import errno

    s = svc(basic_config)
    yml = open(basic_config.config_file).read()
    monkeypatch.setattr(
        applymod, "_write", lambda *a: (_ for _ in ()).throw(OSError(errno.EACCES, "Permission denied"))
    )
    with pytest.raises(OpError, match="Permission denied"):
        s.set_mode("monitor")
    assert open(basic_config.config_file).read() == yml
    last = audit.tail(basic_config.audit_trail)[-1]
    assert last["command"] == "mode set" and last["result"]["ok"] is False


def test_one_change_generates_the_rules_once(basic_config, watcher, monkeypatch):
    """Review finding A9: validate + lint + apply reuse one generated set."""
    from openwaf import generator

    calls = []
    real = generator.generate
    monkeypatch.setattr(generator, "generate", lambda *a, **k: calls.append(1) or real(*a, **k))
    s = svc(basic_config)
    s.custom_rules_set('SecRule REQUEST_HEADERS:X-T "@streq x" "id:10005,phase:1,deny"\n')
    assert len(calls) == 1
    calls.clear()
    s.apply()
    assert len(calls) == 1
