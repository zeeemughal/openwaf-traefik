# SPDX-License-Identifier: Apache-2.0
"""Engine authentication: every plugin -> engine request carries the engine key; the engine refuses everything else
before anything is counted, banned or logged under the X-Real-Ip it carries. Key file, rotation, status."""

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from conftest import FakeWatcher, write_audit_log

from openwaf import collector, config, discovery, enginekey, generator, ruleids
from openwaf.choices import ENGINE_AUTH_STATUS
from openwaf.config import ConfigError
from openwaf.engineprobe import check_once as _real_check_once  # imported before the fixture replaces it
from openwaf.service import OpError, Service, config_hash
from openwaf.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
KEY = "auth-test-engine-key-0123456789abcdefghij"
OLD = "auth-test-previous-key-0123456789abcdefgh"


def rules_of(text):
    return [line for line in text.splitlines() if line.startswith(("SecRule ", "SecAction "))]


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


def gate(key=KEY, previous=""):
    ctx = generator.Context(engine_key_sha1=enginekey.digest(key), engine_key_previous_sha1=enginekey.digest(previous))
    return generator.generate(config.loads(""), ctx)[generator.GATE]


GATE_LINE_RE = re.compile(r'\ADefine OPENWAF_KEY_RX "\^\(\?:([0-9a-f]{40}(?:\|[0-9a-f]{40})?)\)\$"\Z')


def test_the_gate_file_holds_only_digests():
    """openwaf-gate.conf is included by engine/waf-vhosts.conf (the outer layer, outside ModSecurity): one Define
    with the accepted SHA-1 digests - never the key, nothing else (it is Apache configuration)."""
    lines = [line for line in gate().splitlines() if not line.startswith("#")]
    assert len(lines) == 1 and GATE_LINE_RE.match(lines[0]), lines
    assert KEY not in gate() and enginekey.digest(KEY) in gate()
    assert generator.GATE in generator.CONF_FILES and not generator.GATE.endswith(
        ("-config.conf", "-before.conf", "-after.conf"))  # fmt: skip  # never loaded as ModSecurity rules


def test_authentication_is_no_modsecurity_rule():
    """The refusal is the gate, not a rule a custom rule could remove (review of #22 round 3): the inner rules only
    mask the header and flag requests with an accepted key (the flag the relaxing label rules are chained on)."""
    text = before(KITCHEN)
    rules = rules_of(text)
    assert f"id:{ruleids.LABEL_KEY_SANITISE}," in rules[0] and f"id:{ruleids.LABEL_KEY}," in rules[1]
    assert "status:511" not in text and "4108007" not in text
    for rule in rules[:2]:
        assert "deny" not in rule and "initcol" not in rule and "allow" not in rule


def test_openwaf_config_conf_runs_before_but_only_sets_tx_variables():
    files = generator.generate(config.loads(KITCHEN), generator.Context(engine_key_sha1=enginekey.digest(KEY)))
    for rule in rules_of(files["openwaf-config.conf"]):
        actions = rule.split('"')[1]
        assert all(a.startswith(("id:", "phase:", "t:", "pass", "nolog", "setvar:tx.")) for a in actions.split(","))


def test_current_and_previous_key_during_a_rotation():
    assert f"^(?:{enginekey.digest(KEY)}|{enginekey.digest(OLD)})$" in gate(KEY, OLD)
    rule = rules_of(before(key=KEY, previous=OLD))[1]
    assert f"@rx ^(?:{enginekey.digest(KEY)}|{enginekey.digest(OLD)})$" in rule
    assert KEY not in rule and OLD not in rule
    assert f"^(?:{enginekey.digest(KEY)})$" in gate(KEY, KEY)  # once


def test_no_key_refuses_everything():
    assert f'"{generator.GATE_NO_KEY}"' in gate(key="")  # matches no SHA-1 (also the default in waf-vhosts.conf)
    assert f"id:{ruleids.LABEL_KEY}," not in before(key="")
    vhosts = (ROOT / "engine" / "waf-vhosts.conf").read_text()
    assert f'Define OPENWAF_KEY_RX "{generator.GATE_NO_KEY}"' in vhosts
    assert vhosts.index("Define OPENWAF_KEY_RX") < vhosts.index(
        f"IncludeOptional /etc/modsecurity.d/owasp-crs/plugins/{generator.GATE}"
    )


def test_both_public_ports_are_gated_with_modsecurity_off():
    """engine/waf-vhosts.conf: ${PORT} and ${SSL_PORT} only check the key (ModSecurity off) and proxy to the inner
    listener on 127.0.0.1, which trusts X-Real-Ip from 127.0.0.1 only; the refusal header is never passed on."""
    text = (ROOT / "engine" / "waf-vhosts.conf").read_text()
    blocks = re.findall(r"<VirtualHost ([^>]+)>(.*?)</VirtualHost>", text, re.S)
    outer = {address: body for address, body in blocks if address != "127.0.0.1:8081"}
    assert set(outer) == {"*:${PORT}", "*:${SSL_PORT}"}
    for body in outer.values():
        for needed in ("SecRuleEngine Off", "SecRequestBodyAccess Off", "SecAuditEngine Off",
                       "RewriteCond expr \"! sha1(req('X-OpenWAF-Key')) =~ /${OPENWAF_KEY_RX}/\"",
                       "RewriteRule ^ - [R=511,L,E=OPENWAF_ENGINE_AUTH:refused]",
                       "Header unset X-OpenWAF-Engine-Auth", "Header always unset X-OpenWAF-Engine-Auth",
                       "ProxyPass / http://127.0.0.1:8081/"):  # fmt: skip
            assert needed in body, needed
        assert body.index("Header always unset") < body.index("Header always set X-OpenWAF-Engine-Auth refused")
    inner = dict(blocks)["127.0.0.1:8081"]
    assert "RemoteIPInternalProxy 127.0.0.1\n" in inner and "SecRuleEngine" not in inner
    assert "Listen 127.0.0.1:8081" in text and "\nProxyPass " not in text.split("<VirtualHost", 1)[0]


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


# ---------------------------------------------------------------- OPENWAF_ENGINE_KEY_GID (Traefik as a non-root user)
def mode_of(path):
    return os.stat(path).st_mode & 0o777


@pytest.fixture
def fchown_calls(monkeypatch):
    """The real os.fchown, recorded (the test's own group: always allowed, also as an unprivileged user)."""
    calls, real = [], os.fchown
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: (calls.append((uid, gid)), real(fd, uid, gid))[1])
    return calls


def test_the_key_is_0600_without_a_group(tmp_path, fchown_calls):
    path = str(tmp_path / "engine-key")
    enginekey.create(path)
    assert mode_of(path) == 0o600 and fchown_calls == []
    assert enginekey.access_problem(path, None) == ""


def test_with_a_group_the_key_is_0640_and_in_that_group(tmp_path, fchown_calls):
    path, gid = str(tmp_path / "engine-key"), os.getgid()
    enginekey.create(path, gid)
    assert mode_of(path) == 0o640 and os.stat(path).st_gid == gid and fchown_calls == [(-1, gid)]
    assert enginekey.access_problem(path, gid) == ""


def test_a_group_the_backend_is_not_in_writes_nothing(tmp_path, monkeypatch):
    path = str(tmp_path / "engine-key")
    enginekey.write(path, KEY)

    def refused(fd, uid, gid):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchown", refused)
    with pytest.raises(PermissionError, match=r'group_add: \["4242"\]'):
        enginekey.write(path, OLD, 4242)
    assert enginekey.read(path) == KEY and os.listdir(tmp_path) == ["engine-key"]  # no temp file left


BAD_GIDS = ["0", "-1", "abc", "1_0", "+5", "1e3", "2147483648", "99999999999", " 1 2 ", " 65532 ", "065532", "00", " "]


@pytest.mark.parametrize("value", BAD_GIDS)
def test_an_invalid_group_is_an_error(monkeypatch, value):
    monkeypatch.setenv("OPENWAF_ENGINE_KEY_GID", value)
    with pytest.raises(ValueError, match="OPENWAF_ENGINE_KEY_GID must be a numeric group id"):
        Settings.from_env()


def test_the_group_setting(monkeypatch):
    for value, expected in (("", None), ("65532", 65532), ("1", 1), ("2147483647", 2**31 - 1)):
        monkeypatch.setenv("OPENWAF_ENGINE_KEY_GID", value)
        assert Settings.from_env().engine_key_gid == expected


def test_the_cli_reports_an_invalid_group(settings, monkeypatch, capsys):
    from openwaf import cli

    monkeypatch.setenv("OPENWAF_ENGINE_KEY_GID", "docker")
    assert cli.main(["status"]) == 1
    assert "OPENWAF_ENGINE_KEY_GID must be a numeric group id" in capsys.readouterr().err


def test_create_and_rotation_keep_the_group(basic_config, watcher, fchown_calls):
    gid = os.getgid()
    basic_config.engine_key_gid = gid
    os.remove(basic_config.engine_key_file)
    svc(basic_config).apply()  # creates the key
    path = basic_config.engine_key_file
    assert mode_of(path) == 0o640 and os.stat(path).st_gid == gid
    old = enginekey.read(path)
    assert svc(basic_config).engine_key(new=True)["rotated"]
    assert enginekey.read(path) != old and mode_of(path) == 0o640 and os.stat(path).st_gid == gid
    assert fchown_calls == [(-1, gid), (-1, gid)]
    assert not any("engine key" in w for w in svc(basic_config).status()["warnings"])


def test_status_reports_a_key_written_before_the_group_was_set(basic_config, watcher):
    svc(basic_config).apply()
    assert mode_of(basic_config.engine_key_file) == 0o600
    basic_config.engine_key_gid = os.getgid()
    warnings = svc(basic_config).status()["warnings"]
    assert any("mode 0600, not group" in w and "openwaf key --rotate" in w for w in warnings)
    svc(basic_config).engine_key(new=True)
    assert mode_of(basic_config.engine_key_file) == 0o640
    assert not any("not group" in w for w in svc(basic_config).status()["warnings"])


# ---------------------------------------------------------------- engine-only bootstrap (deploy/engine-key.sh)
@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_engine_key_script_writes_the_generated_gate(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    script = str(ROOT / "deploy" / "engine-key.sh")
    out = subprocess.run(["sh", script, str(tmp_path / "openwaf"), str(rules)], capture_output=True, text=True,
                         check=True).stdout  # fmt: skip
    key = enginekey.read(str(tmp_path / "openwaf" / "engine-key"))
    assert enginekey.KEY_RE.match(key) and key not in out
    assert oct((tmp_path / "openwaf" / "engine-key").stat().st_mode & 0o777) == "0o600"

    def define(text):
        return [line for line in text.splitlines() if line.startswith("Define")]

    written = (rules / generator.GATE).read_text()
    assert define(written) == define(generator.gate_conf([enginekey.digest(key)]))  # the same as the backend's
    assert oct((rules / generator.GATE).stat().st_mode & 0o777) == "0o644"
    subprocess.run(["sh", script, str(tmp_path / "openwaf"), str(rules)], capture_output=True, check=True)
    assert enginekey.read(str(tmp_path / "openwaf" / "engine-key")) == key  # kept
    assert (rules / generator.GATE).read_text() == written


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_engine_key_script_with_a_group(tmp_path):
    script, key_dir = str(ROOT / "deploy" / "engine-key.sh"), tmp_path / "openwaf"
    gid = os.getgid()
    env = {**os.environ, "OPENWAF_ENGINE_KEY_GID": str(gid)}
    if gid and os.geteuid():  # as root the script chowns to 999 (not this test's business)
        subprocess.run(["sh", script, str(key_dir)], capture_output=True, check=True, env=env)
        assert mode_of(key_dir / "engine-key") == 0o640 and (key_dir / "engine-key").stat().st_gid == gid
    for bad in ("0", "abc", "2147483648", "-5"):
        run = subprocess.run(["sh", script, str(tmp_path / bad)], capture_output=True, text=True,
                             env={**env, "OPENWAF_ENGINE_KEY_GID": bad})  # fmt: skip
        assert run.returncode == 1 and "must be a numeric group id" in run.stderr
        assert not (tmp_path / bad).exists()  # checked before anything is written


# ---------------------------------------------------------------- custom rules cannot touch OpenWAF's rules (#18)
@pytest.mark.parametrize(
    "body",
    [
        'SecRuleRemoveById "4108007"',  # review of #22, M1 (verified: the engine then answered 200 without a key)
        "SecRuleRemoveById '4108007'",
        'SecRuleUpdateActionById "4108007" "pass"',
        'SecRuleUpdateActionById "4108000-4108010" "pass"',
        "SecRuleRemoveById 1-9999999",  # a wide range
        "SecRuleRemoveById 942100 4108007",  # the second argument
        'SecRuleRemoveById "942100 4108007"',  # a list inside one argument
        "SecRuleRemoveById 942100,4108007",
        "SecRuleRemoveById \\\n    4108007",  # a continuation line (refused outright)
        "SecRuleRemoveById 41080\\\n07",  # review of #22 round 2, M2: Apache joins this to 4108007
        'SecRule ARGS "@rx x" "id:10001,phase:1,deny,\\\nstatus:511"',
        'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:511abc"',  # ModSecurity reads the leading digits
        'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:abc"',
        'SecRuleUpdateActionById 949110 "status:511"',
        'SecRuleRemoveByMsg "[[:alpha:]]"',  # round 2, L6: a PCRE class Python reads differently
        'SecRuleRemoveByMsg "^D"',
        'SecRuleUpdateTargetById 4108007:1 "!ARGS"',
        'SecRuleUpdateTargetById "4104011" "!ARGS:x"',
        'SecAction "id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=4108007"',
        "SecAction \"id:10001,phase:1,pass,nolog,ctl:ruleRemoveById='4104000-4104999'\"",
        'SecAction "id:10001,phase:1,pass,nolog,ctl:ruleRemoveTargetById=4100000-4100010;ARGS:x"',
        'SecRule ARGS "@rx x" "id:10001,phase:1,pass,nolog,\\\n    ctl:ruleRemoveById=4108007"',
        "SecRuleRemoveById abc",  # not an id: cannot be checked, refused
        'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:0511"',  # review of #22, L1
        'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:+511"',
    ],
)
def test_custom_rules_by_id_are_parsed_like_apache(body):
    with pytest.raises(ConfigError):
        config.loads(f"custom_rules: {json.dumps(body)}")


@pytest.mark.parametrize(
    "body",
    [
        "SecRuleRemoveById 942100",
        "SecRuleRemoveById 942100-942199 920350",
        "SecRuleUpdateActionById 942100 \"msg:'4108007'\"",  # digits in an action string are no id
        "SecAction \"id:10001,phase:1,pass,nolog,msg:'remove 4108007, really'\"",
        'SecAction "id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"',
        'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:503"',
    ],
)
def test_custom_rules_that_do_not_touch_openwaf_are_fine(body):
    config.loads(f"custom_rules: {json.dumps(body)}")


@pytest.mark.parametrize(
    ("body", "refused"),
    [
        ('SecRuleRemoveByMsg "."', True),  # every rule with a msg
        ("SecRuleRemoveByMsg Rate", True),
        ("SecRuleRemoveByTag openwaf", True),
        ('SecRuleUpdateTargetByTag "openwaf/ratelimit" "!ARGS"', True),
        ("SecAction \"id:10001,phase:1,pass,nolog,ctl:ruleRemoveByTag='open.*'\"", True),
        ('SecAction "id:10001,phase:1,pass,nolog,ctl:ruleRemoveByMsg=Direct"', True),
        ('SecRuleRemoveByTag "("', True),  # cannot be checked
        ("SecRuleRemoveByTag attack-sqli", False),  # CRS tags only
        ('SecRuleRemoveByMsg "SQL Injection"', False),
    ],
)
def test_custom_rules_by_tag_or_msg_are_checked_against_the_generated_rules(body, refused):
    """Regex characters are refused at once (config); literal text is matched against the generated rules."""
    text = KITCHEN.replace("custom_rules:", "# ") + f"custom_rules: {json.dumps(body)}\n"
    try:
        cfg = config.loads(text)
    except ConfigError:
        assert refused
        return
    files = generator.generate(cfg, generator.Context(engine_key_sha1=enginekey.digest(KEY)))
    assert bool(generator.custom_rule_conflicts(files, cfg.custom_rules)) == refused


@pytest.mark.parametrize("value", ["511", "511abc", "0511", "+511", " 511", "5110", "abc", "51", "", "99", "600"])
def test_status_values_are_plain_digits_without_511(value):
    """Structural, independent of the CUSTOM_FORBIDDEN_RE pattern: ModSecurity takes the leading digits."""
    with pytest.raises(ValueError, match="3 plain digits"):
        config._check_actions(1, f'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:\'{value}\'"')
    config._check_actions(1, 'SecRule ARGS "@rx x" "id:10001,phase:1,deny,status:403"')


def test_actions_are_split_like_modsecurity():
    actions = config.rule_actions(config.conf_args('SecRule A "@rx x" "id:1,msg:\'a\\\\\',b\',status:403"'))
    assert actions[1][0] == "msg" and ("status", "403") in actions


def test_the_engine_auth_rules_have_no_tag_or_msg():
    """No SecRuleRemoveByTag / ...ByMsg pattern can reach them (verified in the engine: `SecRuleRemoveByMsg "."`
    removes the direct-IP rule, a request without the key still gets 511)."""
    for rule in generator.engine_auth_rules([enginekey.digest(KEY), enginekey.digest(OLD)]):
        assert "tag:" not in rule and "msg:" not in rule


def test_a_conflicting_custom_rule_stops_the_apply(basic_config, watcher):
    before_text = rules_text(basic_config)
    with open(basic_config.config_file, "a") as f:
        f.write('custom_rules: "SecRuleRemoveByMsg Direct"\n')
    with pytest.raises(OpError, match="would also match OpenWAF's own rules"):
        svc(basic_config).apply()
    assert rules_text(basic_config) == before_text


# ---------------------------------------------------------------- every apply proves authentication is enforced
def test_apply_proves_the_engine_refuses_requests_without_the_key(basic_config, watcher, engine_auth_enforced):
    svc(basic_config).apply()
    key = enginekey.read(basic_config.engine_key_file)
    url, used, hosts = engine_auth_enforced.calls[-1]  # keyless + keyed, with the file's key, also for real sites
    assert (url, used) == (basic_config.engine_url, key) and "app.example.com" in hosts
    assert svc(basic_config).status()["engine_auth"] == "enforced"


def test_an_apply_the_engine_does_not_enforce_is_rolled_back(basic_config, watcher, engine_auth_enforced):
    svc(basic_config).apply()
    good = rules_text(basic_config)
    engine_auth_enforced.problem = "a request without the engine key got 200 from the engine, not 511"
    with pytest.raises(OpError, match="engine loaded the new rules, but a request without the engine key got 200"):
        svc(basic_config).set_mode("monitor")
    assert rules_text(basic_config) == good  # previous rules back
    assert "mode: block" in Path(basic_config.config_file).read_text()  # and openwaf.yml
    status = svc(basic_config).status()
    assert status["engine_auth"] == "not enforced"
    assert status["engine_auth_reason"].startswith("a request without the engine key got 200")
    assert any(w.startswith("engine authentication not enforced") for w in status["warnings"])
    with pytest.raises(OpError, match="got 200"):  # nothing changed, but not enforced: reported, not "ok"
        svc(basic_config).apply()


def test_a_long_lived_service_forgets_an_earlier_failed_apply(basic_config, monkeypatch):
    """Review of #22, L2: _prepare_key's flags from a failed apply must not drop a later rotation's previous key."""
    from openwaf import service

    monkeypatch.setattr(service, "_rotation_retry_at", 0.0)
    watcher = FakeWatcher(basic_config)
    watcher.t.start()
    try:
        long_lived = svc(basic_config)
        first, second = "a" * 40, "b" * 40  # digests of earlier keys
        enginekey.rotation_start(basic_config.state_dir, first, now=time.time())  # a rotation, not due yet
        long_lived.apply()
        assert first in rules_text(basic_config)
        enginekey.rotation_start(basic_config.state_dir, first, now=time.time() - 1000)  # now due
        watcher.broken = True
        with pytest.raises(OpError):
            long_lived.apply()  # would drop the previous key, fails
        watcher.broken = False
        enginekey.rotation_start(basic_config.state_dir, second, now=time.time())  # a new rotation, not due
        long_lived.apply()
        assert second in rules_text(basic_config)  # accepted: the earlier failed apply's flags are gone
        assert enginekey.rotation(basic_config.state_dir)["previous_sha1"] == second
    finally:
        watcher.stop.set()
        watcher.t.join(2)


def test_an_unreadable_key_file_is_reported_as_such(basic_config, watcher):
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    os.chmod(basic_config.engine_key_file, 0)
    try:
        with pytest.raises(OpError, match="cannot read the engine key file"):
            svc(basic_config).apply()
    finally:
        os.chmod(basic_config.engine_key_file, 0o600)


REAL_BUDGET = __import__("openwaf.engineprobe", fromlist=["BUDGET"]).BUDGET  # before the fixture shortens it


def test_the_check_is_bounded_for_the_apply_lock():
    assert REAL_BUDGET <= 15


def test_engineprobe_against_a_real_http_server():
    """check_once itself (the fixture replaces it elsewhere): 511 without the key for a random host, a random path and
    every site host; anything else with the key. Not predictable: a server that refuses only "the check's" host or
    path is caught."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from openwaf import engineprobe

    mode = {"enforced": True, "only_host": "", "gate_header": True}
    seen: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.headers.get("Host"), self.path))
            keyed = self.headers.get("X-OpenWAF-Key") == KEY
            refuse = mode["enforced"] and (not mode["only_host"] or self.headers.get("Host") == mode["only_host"])
            self.send_response(200 if keyed or not refuse else 511)
            if refuse and not keyed and mode["gate_header"]:
                self.send_header("X-OpenWAF-Engine-Auth", "refused")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        assert _real_check_once(url, KEY, ["app.example.com"]) == (engineprobe.ENFORCED, "")
        hosts = [h for h, _ in seen]
        assert "app.example.com" in hosts and len(set(hosts)) == 3 and len({p for _, p in seen}) == 3  # random
        state, why = _real_check_once(url, OLD, [])
        assert state == engineprobe.NOT_ENFORCED and "refuses the backend's own engine key" in why
        mode["only_host"] = "openwaf-auth-check.invalid"  # a rule that answers only a fixed check host
        assert _real_check_once(url, KEY, ["app.example.com"])[0] == engineprobe.NOT_ENFORCED
        mode["only_host"], mode["gate_header"] = "", False  # a 511 that is not the gate's (relayed from elsewhere)
        assert _real_check_once(url, KEY, [])[0] == engineprobe.NOT_ENFORCED
        mode["gate_header"] = True
        mode["only_host"], mode["enforced"] = "", False
        state, why = _real_check_once(url, KEY, [])
        assert state == engineprobe.NOT_ENFORCED and "got 200 (X-OpenWAF-Engine-Auth: -)" in why
    finally:
        server.shutdown()
        server.server_close()
    assert _real_check_once(url, KEY, [], timeout=1.0)[0] == engineprobe.UNKNOWN


def test_an_unreachable_engine_is_unknown_and_the_check_is_bounded(basic_config, watcher, engine_auth_enforced):
    from openwaf import engineprobe

    engine_auth_enforced.problem = "unknown: cannot reach the engine at http://openwaf-engine:8080"
    status = svc(basic_config).status()
    assert status["engine_auth"] == "unknown"
    assert any(w.startswith("engine authentication unknown") for w in status["warnings"])
    start = time.monotonic()
    result = engineprobe.check("http://x", KEY, [], budget=1.0)
    assert result[0] == engineprobe.UNKNOWN and time.monotonic() - start < 2.5  # retried, within its budget
