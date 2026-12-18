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
    assert "setenv:OPENWAF_MONITOR" not in before  # monitor mode refuses a cut-off body too (no monitor marker)


def test_phase5_log_rules():
    before = generator.generate(Config())[generator.BEFORE]
    block, monitor = rule(before, ruleids.BODY_UNPARSED), rule(before, ruleids.BODY_UNPARSED_MONITOR)
    engine_error = rule(before, ruleids.BODY_ENGINE_ERROR)
    for line in (block, monitor, engine_error):
        assert "phase:5" in line and "pass,log,auditlog" in line and "openwaf/not-fully-inspected" in line
        assert "refused" in line and "would be blocked" not in line
    assert 'TX:OPENWAF_MONITOR "!@eq 1"' in block and "monitor mode" not in block
    assert 'TX:OPENWAF_MONITOR "@eq 1"' in monitor and "malformed body: refused in monitor mode too" in monitor
    lines = before.splitlines()

    def links(rule_id: int) -> list[str]:
        """The rule's chain: variable and operator of each link."""
        start = next(n for n, line in enumerate(lines) if f'"id:{rule_id},' in line)
        out = [lines[start]]
        while out[-1].rstrip().endswith(',chain"'):
            out.append(lines[start + len(out)])
        return [" ".join(line.split()[:3]) for line in out]

    markers = ['SecRule &ENV:REDIRECT_OPENWAF_BODY_READ "@eq', 'SecRule &ENV:REDIRECT_OPENWAF_PHASE1_DONE "@eq']
    assert links(ruleids.BODY_UNPARSED)[1:] == ['SecRule REQBODY_ERROR "!@eq', *markers]
    assert links(ruleids.BODY_UNPARSED_MONITOR)[1:] == ['SecRule REQBODY_ERROR "!@eq', *markers]
    assert links(ruleids.BODY_ENGINE_ERROR) == ['SecRule REQBODY_ERROR "@eq', *markers]


def test_engine_only_rules_have_the_markers():
    before, after = read("engine", "rules", "openwaf-before.conf"), read("engine", "rules", "openwaf-after.conf")
    assert generator.BODY_READ_RULE in rules_of(before)
    assert rules_of(after)[-1] == generator.PHASE1_DONE_RULE
    assert f"id:{ruleids.BODY_UNPARSED}," in before and f"id:{ruleids.BODY_ENGINE_ERROR}," in before


def test_support_files():
    assert not any(name.endswith(".asis") and "pass" in name for name in engine_files.SUPPORT_FILES)
    for name in (engine_files.BODY_REFUSED, engine_files.ENGINE_ERROR):
        assert name in engine_files.SUPPORT_FILES and name in generator.CONF_FILES
        assert read("engine", "rules", name) == engine_files.SUPPORT_FILES[name]
    assert engine_files.BODY_REFUSED_ASIS.startswith("Status: 400 ")
    assert engine_files.ENGINE_ERROR_ASIS.startswith("Status: 500 ")


def test_vhost_error_document():
    """Only the inner layer, only a 500 after phase 1 without phase 2 (400 in either mode); everything else stays
    500. The labels-relax header survives the error document's redirect."""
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
    assert targets == [engine_files.BODY_REFUSED, engine_files.ENGINE_ERROR]
    for b in blocks:
        assert b[0] == "%{ENV:REDIRECT_STATUS} =500"
        assert b[-1].startswith("^/\\.openwaf-engine/error$ ") and b[-1].endswith("[H=send-as-is,END]")
    assert blocks[0][1:-1] == ["%{ENV:REDIRECT_OPENWAF_PHASE1_DONE} =1", "%{ENV:REDIRECT_OPENWAF_BODY_READ} !=1"]
    assert blocks[1][1:-1] == []
    assert "MONITOR" not in inner
    assert (
        'Header always set X-OpenWAF-Labels-Relax "%{REDIRECT_OPENWAF_LABELS_RELAX}e" env=REDIRECT_OPENWAF_LABELS_RELAX'
        in inner
    )


def test_custom_rules_cannot_set_the_markers():
    actions = [f"setenv:{env}=1" for env in ("OPENWAF_PHASE1_DONE", "OPENWAF_BODY_READ", "OPENWAF_LABELS_RELAX")]
    # a macro in the name could expand to OPENWAF_* (review of #60, L5)
    actions += ["setvar:tx.n=OPENWAF_PHASE1_DONE,setenv:%{tx.n}=1", "setenv:'%{tx.n}=1'", "setenv:x%{TX.n}=1"]
    for env in actions:
        text = f'SecRule ARGS "@rx x" "id:1000001,phase:1,pass,nolog,{env}"'
        try:
            Config.model_validate({"custom_rules": text + "\n"})
        except ValueError:
            continue
        raise AssertionError(f"custom rule may set {env}")
    # a macro in the value is fine
    Config.model_validate({"custom_rules": 'SecRule ARGS "@rx x" "id:1000001,phase:1,pass,nolog,setenv:x=%{tx.n}"\n'})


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
    action, category, *_ = collector.classify(monitored, modes)  # type: ignore[arg-type]
    assert (action, category) == ("blocked", "Not fully inspected")  # refused in monitor mode too
    engine_error = json.loads(json.dumps(entry).replace(str(ruleids.BODY_UNPARSED), str(ruleids.BODY_ENGINE_ERROR)))
    action, category, *_ = collector.classify(engine_error, modes)  # type: ignore[arg-type]
    assert (action, category) == ("blocked", "Not fully inspected")
