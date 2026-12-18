# SPDX-License-Identifier: Apache-2.0
"""A body the engine cannot finish parsing (#35): ModSecurity answers 500 before phase 2; engine/waf-vhosts.conf's
error document answers 400 (block) / 200 (monitor) instead, from markers the rules set. Behaviour:
tests/e2e/70-body-limits.sh; here: the rules, the files and the Apache configuration agree."""

import json
import os
import re

from openwaf import collector, engine_files, generator, ruleids
from openwaf.config import Config

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")


def read(*path: str) -> str:
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def rules_of(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith(("SecRule", "SecAction"))]


def rule(text: str, rule_id: int) -> str:
    return next(line for line in rules_of(text) if f"id:{rule_id}," in line)


def test_markers_first_phase2_and_last_phase1_rule():
    files = generator.generate(Config.model_validate({"sites": {"a.example.com": {"mode": "monitor"}}}))
    before, after = files[generator.BEFORE], files[generator.AFTER]
    phase2 = [line for line in rules_of(before) if "phase:2" in line]
    assert phase2[0] == generator.BODY_READ_RULE  # the first OpenWAF phase-2 rule
    assert "setenv:OPENWAF_BODY_READ=1" in generator.BODY_READ_RULE
    assert rules_of(after)[-1] == generator.PHASE1_DONE_RULE  # the last phase-1 rule (after the CRS)
    assert "setenv:OPENWAF_PHASE1_DONE=1" in generator.PHASE1_DONE_RULE
    assert "setenv:OPENWAF_MONITOR=1" in rule(before, ruleids.LIMIT_MONITOR_NO_200002)


def test_phase5_log_rules():
    before = generator.generate(Config())[generator.BEFORE]
    block, monitor = rule(before, ruleids.BODY_UNPARSED), rule(before, ruleids.BODY_UNPARSED_MONITOR)
    for line in (block, monitor):
        assert "phase:5" in line and "pass,log,auditlog" in line and "openwaf/not-fully-inspected" in line
    assert 'TX:OPENWAF_MONITOR "!@eq 1"' in block and "would be blocked" not in block
    assert 'TX:OPENWAF_MONITOR "@eq 1"' in monitor and "would be blocked" in monitor
    chain = before[before.index(f"id:{ruleids.BODY_UNPARSED},") :].splitlines()[1:4]
    assert [c.split('"')[0].strip() for c in chain] == [
        "SecRule REQBODY_ERROR",
        "SecRule &ENV:REDIRECT_OPENWAF_BODY_READ",
        "SecRule &ENV:REDIRECT_OPENWAF_PHASE1_DONE",
    ]


def test_engine_only_rules_have_the_markers():
    before, after = read("engine", "rules", "openwaf-before.conf"), read("engine", "rules", "openwaf-after.conf")
    assert generator.BODY_READ_RULE in rules_of(before)
    assert rules_of(after)[-1] == generator.PHASE1_DONE_RULE
    assert f"id:{ruleids.BODY_UNPARSED}," in before


def test_support_files():
    for name in (engine_files.BODY_PASS, engine_files.BODY_REFUSED, engine_files.ENGINE_ERROR):
        assert name in engine_files.SUPPORT_FILES and name in generator.CONF_FILES
        assert read("engine", "rules", name) == engine_files.SUPPORT_FILES[name]
    assert engine_files.BODY_PASS_ASIS.startswith("Status: 200 ")
    assert engine_files.BODY_REFUSED_ASIS.startswith("Status: 400 ")
    assert engine_files.ENGINE_ERROR_ASIS.startswith("Status: 500 ")


def test_vhost_error_document():
    """Only the inner layer, only a 500 after phase 1 without phase 2; monitor first; everything else stays 500."""
    conf = read("engine", "waf-vhosts.conf")
    inner = conf[conf.index("<VirtualHost 127.0.0.1:8081>") :]
    outer = conf[: conf.index("<VirtualHost 127.0.0.1:8081>")]
    assert "ErrorDocument" not in outer.split("Listen 127.0.0.1:8081")[1]
    assert "ErrorDocument 500 /.openwaf-engine/error" in inner
    rewrites = re.findall(r"^\s*(RewriteCond|RewriteRule) (.*)$", inner, re.M)
    blocks: list[list[str]] = [[]]
    for kind, rest in rewrites:
        blocks[-1].append(rest)
        if kind == "RewriteRule":
            blocks.append([])
    blocks = [b for b in blocks if b]
    targets = [b[-1].split()[1].rsplit("/", 1)[1] for b in blocks]
    assert targets == [engine_files.BODY_PASS, engine_files.BODY_REFUSED, engine_files.ENGINE_ERROR]
    for b in blocks:
        assert b[0] == "%{ENV:REDIRECT_STATUS} =500"
        assert b[-1].startswith("^/\\.openwaf-engine/error$ ") and b[-1].endswith("[H=send-as-is,END]")
    assert blocks[0][1:-1] == [
        "%{ENV:REDIRECT_OPENWAF_PHASE1_DONE} =1",
        "%{ENV:REDIRECT_OPENWAF_BODY_READ} !=1",
        "%{ENV:REDIRECT_OPENWAF_MONITOR} =1",
    ]
    assert blocks[1][1:-1] == blocks[0][1:-2]
    assert blocks[2][1:-1] == []


def test_custom_rules_cannot_set_the_markers():
    for env in ("OPENWAF_MONITOR", "OPENWAF_PHASE1_DONE", "OPENWAF_BODY_READ"):
        text = f'SecRule ARGS "@rx x" "id:1000001,phase:1,pass,nolog,setenv:{env}=1"'
        try:
            Config.model_validate({"custom_rules": text + "\n"})
        except ValueError:
            continue
        raise AssertionError(f"custom rule may set {env}")


def test_collector_counts_it_as_blocked():
    message = (
        f'Warning. Operator EQ matched 1 at REQBODY_ERROR. [file "/x.conf"] [line "1"] [id "{ruleids.BODY_UNPARSED}"] '
        f'[msg "{generator.BODY_UNPARSED_MSG}"] [data "JSON parser error: parse error: premature EOF"] '
        '[severity "CRITICAL"] [tag "openwaf"] [tag "openwaf/not-fully-inspected"] [hostname "a.example.com"]'
    )
    entry = {
        "transaction": {"remote_address": "198.51.100.7"},
        "request": {"request_line": "POST /x HTTP/1.1", "headers": {"Host": "a.example.com"}},
        "response": {"status": 400},
        "audit_data": {"messages": [message]},
    }
    modes = {"global_mode": "block", "hosts": {}, "thresholds": {}, "inbound_threshold": 5}
    action, category, rule_id, *_ = collector.classify(json.loads(json.dumps(entry)), modes)  # type: ignore[arg-type]
    assert (action, category, rule_id) == ("blocked", "Not fully inspected", str(ruleids.BODY_UNPARSED))
    monitored = json.loads(json.dumps(entry).replace(str(ruleids.BODY_UNPARSED), str(ruleids.BODY_UNPARSED_MONITOR)))
    monitored["response"]["status"] = 200
    action, category, *_ = collector.classify(monitored, modes)  # type: ignore[arg-type]
    assert (action, category) == ("monitored", "Not fully inspected")
