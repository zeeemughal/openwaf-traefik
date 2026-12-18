# SPDX-License-Identifier: Apache-2.0
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from openwaf import apply as applymod
from openwaf.engine_files import SUPPORT_FILES
from openwaf.generator import CONF_FILES

GOOD = {
    "openwaf-config.conf": "# c\n",
    "openwaf-before.conf": 'SecRule ARGS "@rx x" "id:4100500,phase:1,deny"\n',
    "openwaf-after.conf": "# a\n",
    "openwaf-gate.conf": "# g\n",
    **{name: "-- support file\n" for name in SUPPORT_FILES},
    "openwaf-lists/ip_block.txt": "203.0.113.9\n",
}


def snapshot(d):
    return applymod.managed_files(d)


def test_apply_success(settings, watcher):
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    assert r.ok and r.result == "reloaded", r
    assert Path(os.path.join(settings.rules_dir, "openwaf-lists/ip_block.txt")).read_text() == "203.0.113.9\n"
    assert oct(os.stat(os.path.join(settings.rules_dir, "openwaf-before.conf")).st_mode & 0o777) == "0o644"
    assert not [n for n in os.listdir(settings.rules_dir) if n.startswith(applymod.TMP_PREFIX)]
    again = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    assert again.ok and again.result == "unchanged"


def test_invalid_rules_are_rolled_back_byte_identical(settings, watcher):
    applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    before = snapshot(settings.rules_dir)
    bad = dict(GOOD)
    bad["openwaf-before.conf"] = 'SecRule ARGS "@rx x" "id:4100500,phase:1,deny,nonsense_action"\n'
    bad["openwaf-lists/new.txt"] = "192.0.2.1\n"
    del bad["openwaf-lists/ip_block.txt"]
    r = applymod.apply_files(bad, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    assert not r.ok and r.result == "invalid" and r.rolled_back and r.rollback_result == "reloaded"
    assert "nonsense_action" in r.message
    assert snapshot(settings.rules_dir) == before  # previous files restored, new list removed


def test_timeout_rolls_back(settings):
    before = snapshot(settings.rules_dir)
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 0.3, 0.02)
    assert not r.ok and r.result == "timeout" and r.rolled_back and "did not confirm" in r.message
    assert snapshot(settings.rules_dir) == before


def test_conf_files_required(settings):
    with pytest.raises(ValueError):
        applymod.apply_files(
            {"openwaf-config.conf": ""}, settings.rules_dir, settings.engine_rules_dir, settings.status_file
        )


def test_conf_files_never_deleted(settings, watcher):
    applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    small = {k: v for k, v in GOOD.items() if k in CONF_FILES}
    applymod.apply_files(small, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    assert sorted(os.listdir(settings.rules_dir)) == sorted([*list(CONF_FILES), "openwaf-lists"])
    assert os.listdir(os.path.join(settings.rules_dir, "openwaf-lists")) == []


@pytest.mark.skipif(not (shutil.which("md5sum") or shutil.which("md5")), reason="needs md5sum or md5")
def test_checksum_matches_watcher_shell_pipeline(tmp_path):
    """The Python checksum equals engine/watcher.sh's `find | md5sum | sort | md5sum` (BSD `md5 -r` on macOS)."""
    d = tmp_path / "plugins"
    (d / "openwaf-lists").mkdir(parents=True)
    for name, text in GOOD.items():
        (d / name).write_text(text)
    (d / "openwaf-lists" / "same.txt").write_text("# c\n")  # identical content: sort falls back to the path
    if shutil.which("md5sum"):
        pipeline = 'find "$1" -type f -exec md5sum {} + 2>/dev/null | sort | md5sum | cut -c1-32'
    else:  # md5 -r prints "hash path" (one space), md5sum "hash  path"; md5 -q of stdin prints the bare hash
        pipeline = "find \"$1\" -type f -exec md5 -r {} + 2>/dev/null | sed 's/ /  /' | sort | md5 -q"
    out = subprocess.run(
        ["sh", "-c", pipeline, "sh", str(d)],
        capture_output=True,
        text=True,
        env={"LC_ALL": "C", "PATH": os.environ["PATH"]},
    )
    assert out.stdout.strip() == applymod.watcher_checksum(str(d), str(d))


# ---- review findings A5-A7 ----
def write_status(settings, result, checksum):
    import json

    with open(settings.status_file, "w") as f:
        json.dump({"result": result, "time": 1, "checksum": checksum, "message": "AH00526: broken"}, f)


def test_unchanged_but_engine_rejected_it_is_not_ok(settings):
    """A5: files already in place are only 'unchanged / ok' if the engine reports it loaded exactly them."""
    applymod.write_files(settings.rules_dir, {k: v.encode() for k, v in GOOD.items()}, snapshot(settings.rules_dir))
    checksum = applymod.watcher_checksum(settings.rules_dir, settings.engine_rules_dir)
    write_status(settings, "invalid", checksum)
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 0.3, 0.02)
    assert not r.ok and r.result == "invalid" and "AH00526" in r.message
    write_status(settings, "reloaded", "someotherchecksum")  # engine never confirmed these files
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 0.3, 0.02)
    assert not r.ok and r.result == "timeout"
    write_status(settings, "reloaded", checksum)
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 0.3, 0.02)
    assert r.ok and r.result == "unchanged"


def test_rollback_restores_exactly_the_previous_set(settings):
    """A6: files that did not exist before are deleted on rollback, conf files included."""
    for name in os.listdir(settings.rules_dir):
        os.remove(os.path.join(settings.rules_dir, name))
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 0.3, 0.02)
    assert not r.ok and r.rolled_back
    leftovers = [
        os.path.relpath(os.path.join(d, f), settings.rules_dir) for d, _s, fs in os.walk(settings.rules_dir) for f in fs
    ]
    assert leftovers == []


def test_write_failure_rolls_back(settings, watcher, monkeypatch):
    """A7: an OSError while writing (ENOSPC, EACCES) restores the previous files and reports an error."""
    import errno

    before = snapshot(settings.rules_dir)
    real, calls = applymod._write, []

    def failing(rules_dir, rel, data):
        calls.append(rel)
        if len(calls) == 2:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(rules_dir, rel, data)

    monkeypatch.setattr(applymod, "_write", failing)
    r = applymod.apply_files(GOOD, settings.rules_dir, settings.engine_rules_dir, settings.status_file, 3, 0.02)
    assert not r.ok and r.result == "error" and "No space left" in r.message and r.rolled_back
    assert snapshot(settings.rules_dir) == before


def test_support_files_are_written_before_the_conf_files(tmp_path, monkeypatch):
    """The engine's watcher may load the rules between two writes: a .conf must never refer to a support file (the
    Lua script) that is not there yet."""
    order: list[str] = []
    real = applymod._write
    monkeypatch.setattr(applymod, "_write", lambda d, rel, data: (order.append(rel), real(d, rel, data)))
    applymod.write_files(str(tmp_path), {k: v.encode() for k, v in GOOD.items()}, {})
    confs = [i for i, rel in enumerate(order) if rel.endswith(".conf")]
    others = [i for i, rel in enumerate(order) if not rel.endswith(".conf")]
    assert others and confs and max(others) < min(confs)
    assert "openwaf-multipart.lua" in order


def test_lint_checks_script_rule_ids():
    from openwaf.lint import lint

    text = 'SecRuleScript x.lua "phase:2,pass"\nSecRule ARGS "@rx a" "id:5,phase:1,pass"\n'
    assert any("rule without id" in p for p in lint({"a.conf": text}))
    dup = 'SecRuleScript x.lua "id:5,phase:2,pass"\nSecRule ARGS "@rx a" "id:5,phase:1,pass"\n'
    assert any("duplicate id 5" in p for p in lint({"a.conf": dup}))
