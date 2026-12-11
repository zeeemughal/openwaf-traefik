# SPDX-License-Identifier: Apache-2.0
"""Engine authentication: every plugin -> engine request carries the engine key; the engine refuses everything else
before anything is counted, banned or logged under the X-Real-Ip it carries. Key file, rotation, status."""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from conftest import FakeWatcher, write_audit_log

from openwaf import collector, config, discovery, enginekey, generator, ruleids
from openwaf.choices import ENGINE_AUTH_STATUS
from openwaf.config import ConfigError
from openwaf.service import OpError, Service, config_hash
from openwaf.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
KEY = "auth-test-engine-key-0123456789abcdefghij"
OLD = "auth-test-previous-key-0123456789abcdefgh"


def rules_of(text):
    return [line for line in text.splitlines() if line.startswith(("SecRule", "SecAction"))]


def before(cfg_yaml="", key=KEY, previous=""):
    ctx = generator.Context(engine_key_sha1=enginekey.digest(key), engine_key_previous_sha1=enginekey.digest(previous))
    return generator.generate(config.loads(cfg_yaml), ctx)["openwaf-before.conf"]


KITCHEN = """
ip_allow: [192.0.2.1]
ip_block: [198.51.100.0/24]
url_allow: [{path: /health}]
access_rules: [{name: a, path: /admin/, action: only, ips: [192.0.2.0/24]}]
rate_limits: [{name: login, limit: 5, path: /login, penalty: 60}]
labels: {stricter_only: false}
custom_rules: 'SecRule ARGS "@contains x" "id:10001,phase:1,deny,status:403"'
"""


def test_the_refusal_is_the_first_decision_and_has_no_side_effects():
    rules = rules_of(before(KITCHEN))
    assert [
        f"id:{rid}," in rule
        for rid, rule in zip((ruleids.LABEL_KEY_SANITISE, ruleids.LABEL_KEY, ruleids.ENGINE_AUTH), rules, strict=False)
    ] == [True] * 3
    refusal = rules[2]
    for action in (f"deny,status:{ENGINE_AUTH_STATUS}", "nolog", "noauditlog", "ctl:auditEngine=Off", "phase:1"):
        assert action in refusal
    assert refusal.startswith('SecRule &TX:OPENWAF_AUTH "@eq 0"')  # a missing header cannot skip it
    # before the refusal: only the masking and the transaction flag - no collection, no counter, no allow
    for rule in rules[:2]:
        assert "initcol" not in rule and "allow" not in rule and "expirevar" not in rule
        assert "setvar" not in rule or "setvar:tx.openwaf_auth=1" in rule
    # every rule that counts, bans, allows or opens a collection comes after it
    text = before(KITCHEN)
    first = text.index(f"id:{ruleids.ENGINE_AUTH},")
    for marker in ("initcol:resource", "expirevar:", "allow,nolog", "@ipMatchFromFile", "id:10001,"):
        assert text.index(marker) > first, marker


def test_openwaf_config_conf_runs_before_but_only_sets_tx_variables():
    files = generator.generate(config.loads(KITCHEN), generator.Context(engine_key_sha1=enginekey.digest(KEY)))
    for rule in rules_of(files["openwaf-config.conf"]):
        actions = rule.split('"')[1]
        assert all(a.startswith(("id:", "phase:", "t:", "pass", "nolog", "setvar:tx.")) for a in actions.split(","))


def test_current_and_previous_key_during_a_rotation():
    rule = rules_of(before(key=KEY, previous=OLD))[1]
    assert f"@rx ^(?:{enginekey.digest(KEY)}|{enginekey.digest(OLD)})$" in rule
    assert KEY not in rule and OLD not in rule
    assert f"^(?:{enginekey.digest(KEY)})$" in rules_of(before(key=KEY, previous=KEY))[1]  # once


def test_no_key_refuses_everything():
    rules = rules_of(before(key=""))
    assert f"id:{ruleids.LABEL_KEY}," not in "\n".join(rules)
    assert f"id:{ruleids.ENGINE_AUTH}," in rules[1]


@pytest.mark.parametrize(
    "yaml_text",
    [
        "deny_status: 511",
        "access_rules: [{name: a, ips: [192.0.2.1], status: 511}]",
        "rate_limits: [{name: r, limit: 5, status: 511}]",
        "anon: {status: 511}",
        'custom_rules: \'SecRule ARGS "@contains x" "id:10001,phase:1,deny,status:511"\'',
        'custom_rules: \'SecRule ARGS "@contains x" "id:10001,phase:1,deny, status : 511"\'',
        "custom_rules: 'SecAction \"id:10001,phase:1,pass,setenv:OPENWAF_LABELS_RELAX=1\"'",
    ],
)
def test_the_refusal_status_is_reserved(yaml_text):
    """With failOpen, the plugin lets a request through on 511 - no rule may deny with it."""
    with pytest.raises(ConfigError):
        config.loads(yaml_text)


def test_rule_statuses_other_than_511_are_fine():
    assert config.loads("deny_status: 510\nrate_limits: [{name: r, limit: 5, status: 503}]").deny_status == 510


def test_collector_drops_entries_of_refused_requests(settings):
    forged = {
        "transaction": {"transaction_id": "forged", "remote_address": "198.51.100.77"},
        "request": {"request_line": "GET /?id=1%27%20UNION%20SELECT HTTP/1.1", "headers": {"Host": "app.example.com"}},
        "response": {"status": ENGINE_AUTH_STATUS},
        "audit_data": {"messages": [], "action": {"intercepted": True}},
    }
    real = json.loads(json.dumps(forged))
    real["transaction"]["transaction_id"] = "real"
    real["response"]["status"] = 403
    write_audit_log(settings.audit_log, [forged, real])
    reader = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir)
    assert reader.run(config.Config()) == 1
    assert collector.detail(settings.db_file, unique_id="forged") is None
    assert collector.detail(settings.db_file, unique_id="real")
    assert collector.recent_client_ips(settings.db_file, 0, 10) == ["198.51.100.77"]  # the real one only
    with open(os.path.join(settings.state_dir, "collector.json")) as f:
        assert json.load(f)["refused_unauthenticated"] == 1


def test_config_hash_leaves_out_the_key_rule():
    a = {"openwaf-before.conf": before(key=KEY)}
    b = {"openwaf-before.conf": before(key=OLD, previous=KEY)}
    assert (
        config_hash("x", a) == config_hash("x", b) != config_hash("x", {"openwaf-before.conf": before("mode: monitor")})
    )


# ---------------------------------------------------------------- service: key file and rotation
def svc(settings):
    return Service(settings, interface="cli", actor="tester")


def rules_text(settings):
    with open(os.path.join(settings.rules_dir, "openwaf-before.conf")) as f:
        return f.read()


def test_the_first_apply_creates_the_key(basic_config, watcher):
    os.remove(basic_config.engine_key_file)
    assert "does not exist yet" in " ".join(svc(basic_config).status()["warnings"])
    svc(basic_config).apply()
    key = enginekey.read(basic_config.engine_key_file)
    assert key and enginekey.digest(key) in rules_text(basic_config) and key not in rules_text(basic_config)
    assert oct(os.stat(basic_config.engine_key_file).st_mode & 0o777) == "0o600"
    status = svc(basic_config).status()
    assert status["engine_key"] and status["rules_in_sync"] and not any("engine key" in w for w in status["warnings"])


def test_an_invalid_key_file_stops_the_apply(basic_config, watcher):
    with open(basic_config.engine_key_file, "w") as f:
        f.write("not a key\n")
    old = rules_text(basic_config)
    with pytest.raises(OpError, match="not a valid key"):
        svc(basic_config).apply()
    assert rules_text(basic_config) == old  # never "refuse every request" because of a broken file
    with open(basic_config.engine_key_file) as f:
        assert f.read() == "not a key\n"


def test_rotation_accepts_both_keys_then_drops_the_previous_one(basic_config, watcher):
    basic_config.key_rotation_grace = 30
    svc(basic_config).apply()
    old = enginekey.read(basic_config.engine_key_file)
    result = svc(basic_config).engine_key(new=True)
    new = enginekey.read(basic_config.engine_key_file)
    assert result["rotated"] and new != old and result["previous_until"] >= time.time() + 25
    both = rules_text(basic_config)
    assert enginekey.digest(new) in both and enginekey.digest(old) in both
    assert abs(svc(basic_config).status()["engine_key_rotation"]["previous_until"] - result["previous_until"]) <= 1
    assert not svc(basic_config).finish_key_rotation()  # not due yet
    svc(basic_config).apply()  # within the grace period: both stay
    assert enginekey.digest(old) in rules_text(basic_config)
    # the grace period is over
    enginekey.rotation_start(basic_config.state_dir, enginekey.digest(old), now=time.time() - 31)
    status = svc(basic_config).status()
    assert status["rules_in_sync"]  # still what was applied - and the overdue rotation is reported
    assert any("previous key is still accepted" in w for w in status["warnings"])
    assert svc(basic_config).finish_key_rotation()
    assert enginekey.digest(old) not in rules_text(basic_config)
    assert enginekey.digest(new) in rules_text(basic_config)
    assert enginekey.rotation(basic_config.state_dir) == {}
    assert "engine_key_rotation" not in svc(basic_config).status()


def test_a_rejected_apply_keeps_the_previous_key_accepted(basic_config, monkeypatch):
    from openwaf import service

    monkeypatch.setattr(service, "_rotation_retry_at", 0.0)
    watcher = FakeWatcher(basic_config)
    watcher.t.start()
    try:
        svc(basic_config).apply()
        old = enginekey.read(basic_config.engine_key_file)
        svc(basic_config).engine_key(new=True)
        enginekey.rotation_start(basic_config.state_dir, enginekey.digest(old), now=time.time() - 1000)
        watcher.broken = True
        assert not svc(basic_config).finish_key_rotation()
        assert enginekey.rotation(basic_config.state_dir)["previous_sha1"] == enginekey.digest(old)  # still true
        watcher.broken = False
        assert not svc(basic_config).finish_key_rotation()  # backoff: not every collect round
        monkeypatch.setattr(service, "_rotation_retry_at", 0.0)
        assert svc(basic_config).finish_key_rotation()
        assert enginekey.rotation(basic_config.state_dir) == {}
    finally:
        watcher.stop.set()
        watcher.t.join(2)


def test_a_damaged_rotation_state_drops_the_previous_key(settings):
    os.makedirs(settings.state_dir, exist_ok=True)
    with open(os.path.join(settings.state_dir, enginekey.ROTATION_FILE), "w") as f:
        f.write('{"previous_sha1": "not hex", "since": 1}')
    assert enginekey.rotation(settings.state_dir) == {}


def test_rotation_grace_has_a_minimum(monkeypatch):
    monkeypatch.setenv("OPENWAF_KEY_ROTATION_GRACE", "1")
    assert Settings.from_env().key_rotation_grace == 10
    monkeypatch.setenv("OPENWAF_KEY_ROTATION_GRACE", "900")
    assert Settings.from_env().key_rotation_grace == 900


# ---------------------------------------------------------------- status: what Traefik's API shows
def traefik(monkeypatch, middlewares, rawdata=""):
    def text(url, timeout=5.0, auth=""):
        return rawdata or json.dumps({"middlewares": middlewares}) if url.endswith("/api/rawdata") else (
            json.dumps(middlewares))  # fmt: skip

    monkeypatch.setattr(discovery, "http_get_text", text)
    monkeypatch.setattr(discovery, "http_get_json", lambda url, timeout=5.0, auth="": json.loads(text(url)))


def key_warnings(settings):
    return [w for w in svc(settings).status()["warnings"] if "engineKey" in w or "engine key" in w]


def test_status_warns_when_the_key_is_visible_in_traefiks_api(basic_config, monkeypatch):
    basic_config.traefik_api = "http://traefik:8080"
    key = enginekey.read(basic_config.engine_key_file)
    good = {"wafUrl": "http://openwaf-engine:8080", "engineKeyFile": "/dynamic/openwaf/engine-key"}
    traefik(monkeypatch, [{"name": "waf@file", "plugin": {"openwaf": good}}])
    assert key_warnings(basic_config) == []
    # pasted into another middleware's options (e.g. a headers middleware) - only /api/rawdata shows everything
    traefik(monkeypatch, [{"name": "waf@file", "plugin": {"openwaf": good}}], rawdata=f'{{"x": "{key}"}}')
    service_module = __import__("openwaf.service", fromlist=["_label_cache"])
    service_module._label_cache.clear()
    warnings = key_warnings(basic_config)
    assert len(warnings) == 1 and "visible in Traefik's API" in warnings[0] and key not in warnings[0]


def test_status_warns_about_inline_keys_and_missing_key_files(basic_config, monkeypatch):
    basic_config.traefik_api = "http://traefik:8080"
    key = enginekey.read(basic_config.engine_key_file)
    traefik(monkeypatch, [
        {"name": "inline@file", "plugin": {"openwaf": {"wafUrl": "http://e:8080", "engineKey": key}}},
        {"name": "nofile@file", "plugin": {"openwaf": {"wafUrl": "http://e:8080"}}},
        {"name": "app@docker", "plugin": {"openwaf": {"settingsOnly": "true", "mode": "block"}}},
    ])  # fmt: skip
    __import__("openwaf.service", fromlist=["_label_cache"])._label_cache.clear()
    warnings = key_warnings(basic_config)
    assert any("visible in Traefik's API" in w for w in warnings)
    assert any(w.startswith("inline@file has an inline engineKey") for w in warnings)
    assert any(w.startswith("nofile@file has no engineKeyFile") for w in warnings)
    assert not any("app@docker" in w for w in warnings)  # a settings instance never talks to the engine
    assert not any(key in w for w in warnings)


# ---------------------------------------------------------------- engine-only bootstrap (deploy/engine-key.sh)
@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_engine_key_script_writes_the_generated_rule(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    shutil.copy(ROOT / "engine" / "rules" / "openwaf-before.conf", rules)
    script = str(ROOT / "deploy" / "engine-key.sh")
    out = subprocess.run(["sh", script, str(tmp_path / "openwaf"), str(rules)], capture_output=True, text=True,
                         check=True).stdout  # fmt: skip
    key = enginekey.read(str(tmp_path / "openwaf" / "engine-key"))
    assert enginekey.KEY_RE.match(key) and key not in out
    assert oct((tmp_path / "openwaf" / "engine-key").stat().st_mode & 0o777) == "0o600"
    written = rules_of((rules / "openwaf-before.conf").read_text())
    assert written == generator.engine_auth_rules([enginekey.digest(key)])  # the same rules as the backend's
    subprocess.run(["sh", script, str(tmp_path / "openwaf"), str(rules)], capture_output=True, check=True)
    assert enginekey.read(str(tmp_path / "openwaf" / "engine-key")) == key  # kept
    assert rules_of((rules / "openwaf-before.conf").read_text()) == written
