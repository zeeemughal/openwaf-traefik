# SPDX-License-Identifier: Apache-2.0
import json
import os
from pathlib import Path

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
    assert s.show_config()["sites"]["new.example.com"]["paranoia"] == 2
    with open(os.path.join(basic_config.rules_dir, "openwaf-before.conf")) as f:
        assert "new\\\\.example\\\\.com" in f.read()
    s.ip("block", "add", "203.0.113.7/32")
    assert s.show_config()["ip_block"] == ["203.0.113.7"]
    with pytest.raises(OpError, match="already"):
        s.ip("block", "add", "203.0.113.7")
    s.ip("block", "del", "203.0.113.7")
    assert s.show_config()["ip_block"] == []
    with pytest.raises(OpError, match="invalid IP"):
        s.ip("allow", "add", "not-an-ip")
    trail = audit.tail(basic_config.audit_trail)
    assert [t["command"] for t in trail] == ["site set", "ip block add", "ip block add", "ip block del", "ip allow add"]
    assert trail[2]["result"]["ok"] is False and trail[0]["actor"] == "tester"


def test_rejected_rules_restore_config_and_rules(basic_config, watcher):
    s = svc(basic_config)
    s.apply()
    yml = Path(basic_config.config_file).read_text()
    rules = applymod.managed_files(basic_config.rules_dir)
    with pytest.raises(OpError) as e:
        s.custom_rules_set('SecRule REQUEST_HEADERS:X-T "@streq x" "id:10002,phase:1,deny,nonsense_action"\n')
    assert "nonsense_action" in str(e.value) and "restored" in str(e.value)
    assert e.value.result["apply"]["rolled_back"] and e.value.result["apply"]["rollback_result"] == "reloaded"
    assert Path(basic_config.config_file).read_text() == yml
    assert applymod.managed_files(basic_config.rules_dir) == rules
    last = audit.tail(basic_config.audit_trail)[-1]
    assert last["command"] == "custom-rules set" and last["result"]["ok"] is False


def test_invalid_change_is_not_saved(basic_config, watcher):
    s = svc(basic_config)
    yml = Path(basic_config.config_file).read_text()
    with pytest.raises(OpError, match="not allowed"):
        s.custom_rules_set("Include /etc/passwd")
    with pytest.raises(OpError, match="invalid rule"):
        s.exclusion_add("drop table")
    assert Path(basic_config.config_file).read_text() == yml


def test_engine_timeout_restores_config(basic_config):
    s = svc(basic_config)
    basic_config.reload_timeout = 0.3
    with pytest.raises(OpError, match="timeout"):
        s.set_mode("monitor")
    assert "mode: block" in Path(basic_config.config_file).read_text()


def test_exclusions(basic_config, watcher):
    s = svc(basic_config)
    s.exclusion_add("913100", site="app.example.com", comment="scanner false positive")
    s.exclusion_add(["942100"], path="/search", target="ARGS:q")
    exs = s.show_config()["exclusions"]
    assert len(exs) == 2 and exs[0]["rules"] == ["913100"]
    s.exclusion_remove(0)
    assert s.show_config()["exclusions"][0]["rules"] == ["942100"]
    with pytest.raises(OpError, match="no exclusion"):
        s.exclusion_remove(5)


def test_validate(basic_config):
    s = svc(basic_config)
    assert s.validate()["ok"]
    with pytest.raises(OpError) as error:
        s.validate("mode: nope")
    assert error.value.result["errors"][0].startswith("mode:")
    with pytest.raises(OpError) as error:
        s.validate("anon: {tor: block}")
    assert "lists update" in error.value.result["errors"][0]


def test_logs_explain(basic_config, events):
    with open(basic_config.audit_log, "w") as f:
        for e in events:
            f.write(json.dumps(e["entry"]) + "\n")
    s = svc(basic_config)
    rows = [r for r in s.logs(action="blocked") if r["category"] == "SQL injection"]
    assert rows and rows[0]["action"] == "blocked"
    ex = s.explain(rows[0]["unique_id"])
    assert ex["type"] == "event" and ex["messages"]
    suggestion = ex["suggested_exclusions"][0]
    assert suggestion["rules"] and suggestion["site"] == rows[0]["site"] and suggestion["match"] == "exact"
    assert s.explain(str(rows[0]["id"]))["unique_id"] == rows[0]["unique_id"]
    ipx = s.explain(rows[0]["ip"])
    assert ipx["type"] == "ip" and ipx["events"]
    with pytest.raises(OpError) as error:
        s.explain("nothing-here")
    assert error.value.status == 404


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
    assert {d["host"]: d["config_mode"] for d in r["discovered"]} == {
        "monitor.example.com": "monitor",
        "other.example.com": "block",
    }
    # no OpenWAF middleware in their chains: not inspected, whatever openwaf.yml says
    assert {(d["mode"], d["inspected"]) for d in r["discovered"]} == {("none", "no")}


def test_sites_discovery_error_is_reported(basic_config, monkeypatch):
    from openwaf import discovery

    def refused(url, timeout=5.0, auth=""):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(discovery, "http_get_json", refused)
    basic_config.traefik_api = "http://traefik:8080"
    r = svc(basic_config).sites()
    assert r["discovery"].startswith("error")


def test_canary_needs_target(basic_config):
    with pytest.raises(OpError, match="no target") as error:
        svc(basic_config).canary()
    assert error.value.status == 400
    with pytest.raises(OpError, match="http"):
        svc(basic_config).canary("ftp://x")


def test_write_failure_is_rolled_back_and_audited(basic_config, watcher, monkeypatch):
    """A7 at the service level: config restored, audit entry written, clear error."""
    import errno

    s = svc(basic_config)
    yml = Path(basic_config.config_file).read_text()
    monkeypatch.setattr(
        applymod, "_write", lambda *a: (_ for _ in ()).throw(OSError(errno.EACCES, "Permission denied"))
    )
    with pytest.raises(OpError, match="Permission denied"):
        s.set_mode("monitor")
    assert Path(basic_config.config_file).read_text() == yml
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


def test_lists_update_reapplies_when_lists_changed(basic_config, watcher, monkeypatch):
    from openwaf import lists

    with open(basic_config.config_file, "a") as f:
        f.write("anon: {tor: block, allow_crawlers: false, allow_relay: false}\n")
    monkeypatch.setattr(
        lists,
        "http_get",
        lambda url, method="GET", timeout=0: ("\n".join(f"192.0.4.{i}" for i in range(1, 200)).encode(), {}),
    )
    result = svc(basic_config).lists_update()
    assert result["ok"] and result["lists"]["tor"]["updated"] and result["apply"]["result"] == "reloaded"
    rules = applymod.managed_files(basic_config.rules_dir)
    assert "openwaf-lists/tor.txt" in rules
    assert audit.tail(basic_config.audit_trail)[-1]["command"] == "lists update"


def test_lists_update_failure_raises(basic_config, monkeypatch):
    from openwaf import lists

    def down(url, method="GET", timeout=0):
        raise OSError("network down")

    monkeypatch.setattr(lists, "http_get", down)
    with pytest.raises(OpError, match="lists failed: tor") as error:
        svc(basic_config).lists_update(["tor"])
    assert error.value.status == 502


def test_lists_update_passes_the_countries_in_use(basic_config, monkeypatch):
    from openwaf import lists

    seen = {}

    def update(self, names, *args, geo_watch=None, **kwargs):
        seen["watch"] = geo_watch
        return {name: {"updated": False} for name in names}

    monkeypatch.setattr(lists.Lists, "update", update)
    with open(basic_config.config_file, "a") as f:
        f.write("countries: {mode: block, list: [CN]}\n")
    assert svc(basic_config).lists_update(["geo"])["ok"]
    assert seen["watch"] == (set(), {"CN"})


# 0.1.4 L, point 4: a held update may be used by a category in monitor mode, never for blocking
def test_monitor_uses_a_held_list_block_reverts_to_the_accepted_one(basic_config, watcher, monkeypatch):
    import gzip

    from openwaf import lists

    with gzip.open(os.path.join(os.path.dirname(__file__), "fixtures", "x4bnet-datacenter-in-use.txt.gz"), "rt") as f:
        accepted = f.read().split()
    served = {"entries": accepted}

    def fake(url, method="GET", timeout=0):
        v6 = url.endswith("ipv6.txt")
        return "\n".join(e for e in served["entries"] if (":" in e) == v6).encode(), {}

    monkeypatch.setattr(lists, "http_get", fake)
    conf = basic_config.config_file
    with open(conf, "a") as f:
        f.write("anon: {datacenter: monitor, allow_crawlers: false, allow_relay: false}\n")
    s = svc(basic_config)
    assert s.lists_update()["ok"]
    files = lambda: applymod.managed_files(basic_config.rules_dir)  # noqa: E731

    def rules() -> str:  # the datacenter list the rules load (its own file when it is a held list)
        now = files()
        return (now.get("openwaf-lists/datacenter-held.txt") or now["openwaf-lists/datacenter.txt"]).decode()

    assert "21.0.0.0/8" not in rules()

    served["entries"] = [*accepted, "21.0.0.0/8"]  # held (a /8 more)...
    with pytest.raises(OpError, match="updates held for review: datacenter") as held:
        s.lists_update()
    assert held.value.status == 502  # like a failed download: the list in use was kept
    assert held.value.result["lists"]["datacenter"]["held_changed"] and held.value.result["apply"]["ok"]
    assert "21.0.0.0/8" in rules()  # ... and used in monitor mode: it only logs
    assert "openwaf-lists/datacenter.txt" not in files()  # in its own file (never the name a block rule uses)
    st = s.status()
    assert st["lists"]["datacenter"]["refused"]["used_by_monitor"] is True
    assert any("update held - IPv4: added /8" in w for w in st["warnings"])

    with open(conf) as f:  # switching the category to block: the accepted list, not the held one
        text = f.read().replace("datacenter: monitor", "datacenter: block")
    with open(conf, "w") as f:
        f.write(text)
    assert s.apply()["ok"]
    assert "21.0.0.0/8" not in rules() and rules() == "".join(e + "\n" for e in accepted)
    assert s.status()["lists"]["datacenter"]["refused"]["used_by_monitor"] is False
    with pytest.raises(OpError, match="updates held"):  # still held the next day: block mode keeps the accepted list
        s.lists_update()
    assert "21.0.0.0/8" not in rules()


# review of #52, F3: a block rule on disk never points at a held list, also when the switch is interrupted
class Crash(BaseException):
    pass


@pytest.mark.parametrize("before, after", [("block", "monitor"), ("monitor", "block")])
def test_an_interrupted_switch_never_blocks_with_a_held_list(basic_config, watcher, monkeypatch, before, after):
    import gzip

    from openwaf import lists

    with gzip.open(os.path.join(os.path.dirname(__file__), "fixtures", "x4bnet-datacenter-in-use.txt.gz"), "rt") as f:
        accepted = f.read().split()
    served = {"entries": accepted}

    def fake(url, method="GET", timeout=0):
        v6 = url.endswith("ipv6.txt")
        return "\n".join(e for e in served["entries"] if (":" in e) == v6).encode(), {}

    monkeypatch.setattr(lists, "http_get", fake)
    conf = basic_config.config_file
    with open(conf, "a") as f:
        f.write(f"anon: {{datacenter: {before}, allow_crawlers: false, allow_relay: false}}\n")
    s = svc(basic_config)
    assert s.lists_update()["ok"]
    served["entries"] = [*accepted, "21.0.0.0/8"]
    with pytest.raises(OpError, match="held"):
        s.lists_update()
    with open(conf) as f:
        text = f.read().replace(f"datacenter: {before}", f"datacenter: {after}")
    with open(conf, "w") as f:
        f.write(text)
    real = applymod._write

    def crashing(rules_dir, relative, data):  # killed after the lists, before the conf files
        if not relative.startswith("openwaf-lists/"):
            raise Crash
        real(rules_dir, relative, data)

    monkeypatch.setattr(applymod, "_write", crashing)
    with pytest.raises(Crash):
        s.apply()
    on_disk = applymod.managed_files(basic_config.rules_dir)
    confs = b"".join(v for k, v in on_disk.items() if not k.startswith("openwaf-lists/")).decode()
    for line in confs.splitlines():
        if "deny" in line and "@ipMatchFromFile" in line and "datacenter" in line:
            listed = line.split("@ipMatchFromFile ")[1].split('"')[0].rsplit("/", 1)[1]
            assert listed == "datacenter.txt" and "21.0.0.0/8" not in on_disk[f"openwaf-lists/{listed}"].decode()


def test_beyond_hard_cap_needs_accept_and_is_audited(basic_config, monkeypatch):
    from openwaf import lists

    with pytest.raises(OpError, match="only goes with accept_large_change") as error:
        svc(basic_config).lists_update(["tor"], beyond_hard_cap=True)
    assert error.value.status == 400
    monkeypatch.setattr(lists, "http_get", lambda url, method="GET", timeout=0: (b"192.0.2.1\n" * 0, {}))
    with pytest.raises(OpError):
        svc(basic_config).lists_update(["tor"], accept_large_change=True, beyond_hard_cap=True, expected_sha256="ab")
    assert audit.tail(basic_config.audit_trail)[-1]["arguments"]["beyond_hard_cap"] is True


def test_an_accept_needs_one_list_and_the_reviewed_sha256(basic_config):
    s = svc(basic_config)
    with pytest.raises(OpError, match="needs the SHA-256 of the held list you reviewed") as error:
        s.lists_update(["tor"], accept_large_change=True)
    assert error.value.status == 400 and "openwaf lists status" in str(error.value)
    with pytest.raises(OpError, match="exactly one list"):
        s.lists_update(["tor", "vpn"], accept_large_change=True, expected_sha256="a" * 64)
    with pytest.raises(OpError, match="only goes with accept_large_change"):
        s.lists_update(["tor"], expected_sha256="a" * 64)
