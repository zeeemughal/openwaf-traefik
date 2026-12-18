# SPDX-License-Identifier: Apache-2.0
"""Multipart file parts with an empty file name must be empty (rules 4109021-4109024 + openwaf-multipart.lua). The
script's behaviour is tested in the engine (tests/e2e/70-body-limits.sh); here: the files and the generated rules."""

import os
import re

from openwaf import collector, engine_files, generator, ruleids
from openwaf.config import Config

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
ENGINE_RULES = os.path.join(ROOT, "engine", "rules")


def read(name: str) -> str:
    with open(os.path.join(ENGINE_RULES, name), encoding="utf-8") as f:
        return f.read()


def test_support_files_identical_to_engine_copies():
    """engine/rules/ (engine-only setups) ships the same support files the backend writes."""
    for name, content in engine_files.SUPPORT_FILES.items():
        assert read(name) == content, name


def test_generated_files_include_the_script():
    files = generator.generate(Config())
    assert files[engine_files.MULTIPART_SCRIPT] == engine_files.MULTIPART_LUA
    assert engine_files.MULTIPART_SCRIPT in generator.CONF_FILES


def _rules(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith(("SecRule", "SecRuleScript", "SecAction"))]


def test_generated_rules_block_and_monitor():
    before = generator.generate(Config())[generator.BEFORE]
    lines = _rules(before)
    ids = [int(m) for line in lines for m in re.findall(r"\bid:(\d+)", line)]
    skip, script = ruleids.MULTIPART_SKIP, ruleids.MULTIPART_CHECK
    deny, monitor = ruleids.MULTIPART_EMPTY_NAME, ruleids.MULTIPART_EMPTY_NAME_MONITOR
    assert ids.index(skip) + 1 == ids.index(script) < ids.index(deny) < ids.index(monitor)
    by_id = {int(re.search(r"\bid:(\d+)", line).group(1)): line for line in lines if "id:" in line}
    # no file part: the script does not run (skip:1 skips exactly the next rule, the script)
    assert by_id[skip].startswith('SecRule &FILES "@eq 0"') and "skip:1" in by_id[skip]
    assert by_id[script].startswith(f"SecRuleScript {engine_files.MULTIPART_SCRIPT} ")
    assert all("phase:2" in by_id[i] for i in (skip, script, deny, monitor))
    assert "deny,status:400" in by_id[deny] and 'TX:OPENWAF_MONITOR "!@eq 1"' in by_id[deny]
    assert "pass,log" in by_id[monitor] and 'TX:OPENWAF_MONITOR "@eq 1"' in by_id[monitor]
    assert "openwaf/multipart" in by_id[deny] and "openwaf/multipart" in by_id[monitor]


def test_generated_rules_come_before_custom_rules_and_the_crs():
    cfg = Config.model_validate({"custom_rules": 'SecRule ARGS "@rx zz" "id:1000001,phase:2,deny,status:403"\n'})
    before = generator.generate(cfg)[generator.BEFORE]
    assert before.index(f"id:{ruleids.MULTIPART_EMPTY_NAME},") < before.index(generator.CUSTOM_MARKER)


def test_engine_only_rules_have_the_check():
    """engine/rules/openwaf-before.conf (before the backend's first apply): the same check, block mode only."""
    text = read("openwaf-before.conf")
    assert f"SecRuleScript {engine_files.MULTIPART_SCRIPT} " in text
    for rule_id in (ruleids.MULTIPART_SKIP, ruleids.MULTIPART_CHECK, ruleids.MULTIPART_EMPTY_NAME):
        assert f"id:{rule_id}," in text
    deny = next(line for line in text.splitlines() if f"id:{ruleids.MULTIPART_EMPTY_NAME}," in line)
    assert "deny,status:400" in deny and generator.MULTIPART_MSG in deny


def test_script_reads_the_parts_it_needs():
    lua = engine_files.MULTIPART_LUA
    for variable in ("FILES_SIZES", "MULTIPART_PART_HEADERS"):
        assert f'm.getvars("{variable}", "none")' in lua
    assert 'm.setvar("tx.openwaf_multipart"' in lua
    assert "function main()" in lua


def test_category():
    message = {"id": "4109023", "msg": generator.MULTIPART_MSG, "tags": ["openwaf", "openwaf/multipart"]}
    assert collector.categorize([message]) == "Protocol violation"  # type: ignore[list-item]
