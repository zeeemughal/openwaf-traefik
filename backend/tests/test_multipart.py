# SPDX-License-Identifier: Apache-2.0
"""Multipart file parts with an empty file name must be empty (rules 4109021-4109024 + openwaf-multipart.lua). The
script's behaviour is tested in the engine (tests/e2e/70-body-limits.sh); here: the files and the generated rules."""

import os
import re

import pytest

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


# ---------------------------------------------------------------- the script itself (Lua 5.3, as in the engine)
lupa = pytest.importorskip("lupa.lua53")


CD = "content-disposition:"


def part_name(lines: list[str], n: int) -> str:
    """The part's name as ModSecurity names its variables (MULTIPART_PART_HEADERS:<name>, FILES_SIZES:<name>): the
    Content-Disposition name parameter (p<n> for a part without one)."""
    for line in lines:
        found = re.search(r'(?:^|;)\s*name="([^"]*)"', line.partition(":")[2])
        if line.lower().startswith(CD) and found:
            return found.group(1)
    return f"p{n}"


def run_script(
    parts: list[tuple[list[str], int | None]], fail: bool = False, script: str | None = None
) -> tuple[str | None, str | None]:
    """Run openwaf-multipart.lua (or `script`) with a fake ModSecurity `m`: parts = (header lines, size or None for a
    field). The variables carry the parts' real names, as in the engine. Returns (main's result, the value given to
    m.setvar)."""
    runtime = lupa.LuaRuntime(unpack_returned_tuples=True)
    seen: dict[str, str] = {}
    names = [part_name(lines, n) for n, (lines, _) in enumerate(parts)]
    headers = [{"name": f"MULTIPART_PART_HEADERS:{names[n]}", "value": line} for n, (lines, _) in enumerate(parts)
               for line in lines]  # fmt: skip
    sizes = [{"name": f"FILES_SIZES:{names[n]}", "value": str(size)} for n, (_, size) in enumerate(parts)
             if size is not None]  # fmt: skip

    def getvars(name, _transform):
        if fail:
            raise RuntimeError("engine error")
        rows = {"FILES_SIZES": sizes, "MULTIPART_PART_HEADERS": headers}[name]
        return runtime.table_from([runtime.table_from(row) for row in rows])

    def setvar(name, value):
        seen[name] = value

    runtime.globals().m = runtime.table_from({"getvars": getvars, "setvar": setvar})
    runtime.execute(script if script is not None else engine_files.MULTIPART_LUA)
    result = runtime.globals().main()
    return result, seen.get("tx.openwaf_multipart")


def cd(params: str) -> str:
    return "Content-Disposition: form-data; " + params


def test_script_cases():
    assert run_script([([cd('name="a"')], None), ([cd('name="f"; filename="x.txt"')], 5)]) == (None, None)
    assert run_script([([cd('name="f"; filename=""')], 0)]) == (None, None)  # an empty file input
    result, value = run_script([([cd('name="f"; filename=""'), "Content-Type: text/plain"], 3)])
    assert result == value == "multipart file part 1 has an empty file name and 3 bytes of content"
    # same name, one empty input, one real file: pairs by position, not by name
    assert run_script([([cd('name="d"; filename=""')], 0), ([cd('name="d"; filename="a.pdf"')], 9)])[0] is None
    assert run_script([([cd('name="d"; filename="a.pdf"')], 0), ([cd('name="d"; filename=""')], 9)])[0] == (
        "multipart file part 2 has an empty file name and 9 bytes of content"
    )
    assert run_script([([cd('name="q"; filename="x"; filename*=UTF-8\'\'')], 4)])[0] is not None
    assert run_script([([cd('name="q"; filename=""; filename="x"')], 4)])[0] is not None
    assert run_script([([cd("name=\"q\"; filename*=UTF-8''")], None)])[0] is None  # a field: inspected by the CRS
    unmatched = run_script([([cd('name="f"; filename="x"')], 1), ([cd('name="g"; filename="y"')], None)])[0]
    assert "could not be matched" in unmatched


# part names as a client may send them: macros, quotes, and text that looks like a log line or another reason
PART_NAMES = ("%{REQUEST_HEADERS.Host}", "%{REQUEST_METHOD}", "%{tx.0}", "plain-part-name", "a b;c",
              "multipart file part 9 has an empty file name", "x' [id 1] [msg y]")  # fmt: skip


def reason_is_fixed_text(value: str | None, result: str | None, name: str) -> bool:
    """The reason the script set: also its result, and no request text (the part name) or macro syntax in it."""
    if not value or value != result:
        return False
    return "%" not in value and "{" not in value and name not in value


def test_part_names_reach_the_script_as_in_the_engine():
    """Control: the fake engine names the variables after the real part names, so the reason check below sees them."""
    assert part_name([cd('name="%{REQUEST_METHOD}"; filename=""')], 0) == "%{REQUEST_METHOD}"
    assert part_name([cd('filename=""; name="a b;c"')], 0) == "a b;c"
    assert part_name(["Content-Type: text/plain"], 3) == "p3"


def test_script_never_puts_request_text_into_the_reason():
    """m.setvar expands %{...} macros in its value: request text (a part name) must never reach it."""
    for name in PART_NAMES:
        result, value = run_script([([cd(f'name="{name}"; filename=""')], 7)])
        assert reason_is_fixed_text(value, result, name), (name, value)
        assert value == "multipart file part 1 has an empty file name and 7 bytes of content"


REASON = 'string.format("multipart file part %d has an empty file name and %d bytes of content", i, size)'


@pytest.mark.parametrize(
    "altered_reason",
    [  # a reason that carries the variable name (the part name) - what the check above must catch
        REASON + ' .. " (" .. sizes[i].name .. ")"',
        'string.format("multipart file part %s has an empty file name and %d bytes of content", sizes[i].name, size)',
    ],
)
def test_the_reason_check_catches_a_part_name_in_the_reason(altered_reason):
    """The test above fails on a script that puts the part name into the reason (checked on altered copies)."""
    assert REASON in engine_files.MULTIPART_LUA
    altered = engine_files.MULTIPART_LUA.replace(REASON, altered_reason)
    for name in PART_NAMES:
        result, value = run_script([([cd(f'name="{name}"; filename=""')], 7)], script=altered)
        assert value and name in value, (name, value)  # the altered script ran and named the part
        assert not reason_is_fixed_text(value, result, name), (name, value)


def test_script_error_refuses():
    """A runtime error must not let the request through (ModSecurity treats a script error as no match)."""
    assert run_script([([cd('name="f"; filename="x"')], 1)], fail=True) == ("multipart check failed",) * 2


def test_script_is_linear_on_padded_header_lines():
    """Long header lines with runs of whitespace (about 120 KB in all) must not cost noticeable time."""
    import time

    pad = [f"X-Pad-{n}: a" + " " * 4000 + "b" for n in range(30)]
    parts = [([cd('name="f"; filename="x.txt"'), *pad], 1), ([cd('name="g"; filename="y"' + " " * 4000)], 1)]
    start = time.perf_counter()
    for _ in range(5):
        assert run_script(parts)[0] is None
    assert (time.perf_counter() - start) / 5 < 0.1
