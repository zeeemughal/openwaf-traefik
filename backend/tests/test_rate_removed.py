# SPDX-License-Identifier: Apache-2.0
"""#20: counters of removed rate rules are deleted from clients' records (ratestate + generator.rate_rules), so
replacing rules can never make a record too large to be stored. The engine side: tests/e2e/40-labels-rate.sh."""

import logging
import os
import re

import pytest

from openwaf import generator, ratestate
from openwaf.config import Config
from openwaf.service import Service


def cfg_with(*rules: tuple[str, str]) -> Config:
    """rules: (name, collection)."""
    return Config.model_validate(
        {"rate_limits": [{"name": n, "collection": c, "limit": 5, "window": 60, "path": f"/{n}/"} for n, c in rules]}
    )


def key(name: str) -> str:
    return generator.rate_key(cfg_with((name, "resource")).rate_limits[0])


def init_rule(files: dict[str, str], collection: str) -> str:
    return next(line for line in files[generator.BEFORE].splitlines() if f"{ratestate_init(collection)}" in line)


def ratestate_init(collection: str) -> str:
    return generator.RATE_INIT[collection]


def deleted(files: dict[str, str]) -> set[tuple[str, str]]:
    return set(re.findall(r"setvar:!(resource|session|user)\.(rl[0-9a-f]{6})\b", files[generator.BEFORE]))


# ---------------------------------------------------------------- generator
def test_deletes_counter_and_its_expiry_when_the_collection_is_opened():
    cfg = cfg_with(("kept", "resource"), ("other", "session"))
    ctx = generator.Context(removed_rate_keys=(("resource", key("gone")), ("session", key("gone2"))))
    files = generator.generate(cfg, ctx)
    resource = init_rule(files, "resource")
    assert f"setvar:!resource.{key('gone')},setvar:!resource.__expire_{key('gone')}" in resource
    assert key("gone2") not in resource  # each collection deletes only its own counters
    assert f"setvar:!session.{key('gone2')},setvar:!session.__expire_{key('gone2')}" in init_rule(files, "session")
    assert deleted(files) == {("resource", key("gone")), ("session", key("gone2"))}


def test_a_rule_with_the_same_name_never_deletes_its_own_counter():
    cfg = cfg_with(("kept", "resource"))
    files = generator.generate(cfg, generator.Context(removed_rate_keys=(("resource", key("kept")),)))
    assert deleted(files) == set()


def test_no_deletes_without_removed_rules_and_the_rules_are_found_again():
    files = generator.generate(cfg_with(("a", "resource"), ("b", "user")), generator.Context())
    assert deleted(files) == set()
    assert generator.rate_keys_in_rules(files[generator.BEFORE]) == {("resource", key("a")), ("user", key("b"))}


# ---------------------------------------------------------------- state
def test_update_adds_removed_drops_current_and_old():
    now = 1_800_000_000
    old = [
        {"collection": "user", "key": "rl000001", "removed": now - generator.REMOVED_RATE_KEEP},  # expired
        {"collection": "user", "key": "rl000002", "removed": now - 10},
        {"collection": "user", "key": "rl000003", "removed": now - 10},  # re-added: in current
    ]
    live = {("resource", "rl00000a"), ("resource", "rl00000b"), ("user", "rl000003")}
    current = {("resource", "rl00000b"), ("user", "rl000003")}
    out = ratestate.update(old, live, current, now)
    assert {(e["collection"], e["key"], e["removed"]) for e in out} == {
        ("user", "rl000002", now - 10),
        ("resource", "rl00000a", now),
    }


def test_update_is_bounded(caplog):
    now = 1_800_000_000
    live = {("resource", f"rl{n:06x}") for n in range(ratestate.MAX_ENTRIES + 5)}
    with caplog.at_level(logging.WARNING):
        out = ratestate.update([], live, set(), now)
    assert len(out) == ratestate.MAX_ENTRIES and "no longer deleted" in caplog.text


def test_state_round_trip(tmp_path):
    state = ratestate.State(5, {("user", "rl000009")}, [{"collection": "user", "key": "rl000002", "removed": 5}])
    ratestate.save(str(tmp_path), state)
    assert ratestate.load(str(tmp_path)) == state


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        "[]",
        '"x"',
        '{"applied_at": NaN, "keys": [], "removed": []}',
        '{"applied_at": Infinity, "keys": [], "removed": []}',
        '{"applied_at": 1.5, "keys": [], "removed": []}',
        '{"applied_at": true, "keys": [], "removed": []}',
        '{"applied_at": 1, "keys": [], "removed": [{"collection": "user", "key": "rl000002", "removed": NaN}]}',
        '{"applied_at": 1, "keys": [], "removed": [{"collection": "user", "key": "rl000002", "removed": -Infinity}]}',
        '{"applied_at": 1, "keys": [["user", "rl000002\\n"]], "removed": []}',
        '{"applied_at": 1, "keys": [], "removed": [{"collection": "user", "key": "rl000002\\n", "removed": 1}]}',
        '{"applied_at": 1, "keys": [["ip", "rl000002"]], "removed": []}',
        '{"applied_at": 1, "keys": {}, "removed": []}',
        '{"applied_at": 1, "keys": [], "removed": ["junk"]}',
    ],
)
def test_a_bad_state_file_is_an_empty_state(tmp_path, caplog, text):
    """Hand-edited or damaged: never stops apply or status (review of #60, L3)."""
    (tmp_path / ratestate.STATE_FILE).write_text(text)
    with caplog.at_level(logging.WARNING):
        assert ratestate.load(str(tmp_path)) == ratestate.State()
    assert "unreadable" in caplog.text


def test_a_bad_state_file_does_not_stop_apply_or_status(settings, watcher):
    write_config(settings, RULES)
    os.makedirs(settings.state_dir, exist_ok=True)
    with open(os.path.join(settings.state_dir, ratestate.STATE_FILE), "w") as f:
        f.write('{"applied_at": NaN, "keys": [["user", "rl000002\\n"]], "removed": []}')
    s = Service(settings, interface="cli", actor="t")
    assert s.apply()["ok"] and s.status()["rules_in_sync"] is True
    assert ratestate.load(settings.state_dir).applied_at > 0  # rewritten by the apply


# ---------------------------------------------------------------- service: apply, restart, 2 h
RULES = "rate_limits:\n" + "".join(
    f"  - {{name: {n}, collection: {c}, limit: 2, window: 60, path: /{n}/, penalty: 600}}\n"
    for n, c in (("a", "resource"), ("b", "resource"), ("c", "session"))
)


def write_config(settings, text: str) -> None:
    with open(settings.config_file, "w") as f:
        f.write("mode: block\n" + text)


def before(settings) -> str:
    with open(os.path.join(settings.rules_dir, generator.BEFORE)) as f:
        return f.read()


def test_service_deletes_removed_counters_for_two_hours(settings, watcher, monkeypatch):
    clock = [1_800_000_000.0]
    monkeypatch.setattr("openwaf.service.time.time", lambda: clock[0])
    write_config(settings, RULES)
    Service(settings, interface="cli", actor="t").apply()
    assert deleted({generator.BEFORE: before(settings)}) == set()
    # "a" removed, "b" replaced by a rule with the same name (same counter), "c" kept
    write_config(
        settings,
        RULES.replace("  - {name: a,", "  - {name: z,").replace(
            "limit: 2, window: 60, path: /b/", "limit: 9, window: 60, path: /b/"
        ),
    )
    Service(settings, interface="cli", actor="t").apply()
    assert deleted({generator.BEFORE: before(settings)}) == {("resource", key("a"))}
    # survives a restart (a new Service reads the state) and a later unrelated apply
    removed_at = int(clock[0])
    state = ratestate.load(settings.state_dir)
    assert [(e["collection"], e["key"], e["removed"]) for e in state.removed] == [("resource", key("a"), removed_at)]
    clock[0] += 3600
    s = Service(settings, interface="cli", actor="t")
    assert s.status()["rules_in_sync"] is True
    s.apply()
    assert deleted({generator.BEFORE: before(settings)}) == {("resource", key("a"))}
    # the deletes ending after REMOVED_RATE_KEEP is no config change: the rules stay "in sync" until the next apply
    clock[0] = removed_at + generator.REMOVED_RATE_KEEP + 60
    assert Service(settings, interface="cli", actor="t").status()["rules_in_sync"] is True
    # preview agrees with status (same clock), and applying that preview is not refused as stale
    preview = Service(settings, interface="cli", actor="t").apply_preview()
    assert preview["changed"] == []
    assert Service(settings, interface="cli", actor="t", expect=preview["config_hash"]).apply()["ok"]
    assert deleted({generator.BEFORE: before(settings)}) == set()  # that apply aged it out
    write_config(settings, RULES.replace("  - {name: a,", "  - {name: z,") + "custom_rules: '# x'\n")
    Service(settings, interface="cli", actor="t").apply()
    assert deleted({generator.BEFORE: before(settings)}) == set()
    assert ratestate.load(settings.state_dir).removed == []


def test_readding_a_removed_rule_keeps_its_counter(settings, watcher):
    write_config(settings, RULES)
    Service(settings, interface="cli", actor="t").apply()
    write_config(settings, RULES.replace("  - {name: a,", "  - {name: z,"))
    Service(settings, interface="cli", actor="t").apply()
    assert ("resource", key("a")) in deleted({generator.BEFORE: before(settings)})
    write_config(settings, RULES)  # "a" is back
    Service(settings, interface="cli", actor="t").apply()
    assert ("resource", key("a")) not in deleted({generator.BEFORE: before(settings)})


def test_a_rule_disabled_first_then_removed_is_still_deleted(settings, watcher):
    """A disabled rule is not in the rule files: the last applied config's keys (state) remember it."""
    write_config(settings, RULES)
    Service(settings, interface="cli", actor="t").apply()
    write_config(settings, RULES.replace("  - {name: a,", "  - {enabled: false, name: a,"))
    Service(settings, interface="cli", actor="t").apply()
    assert deleted({generator.BEFORE: before(settings)}) == set()  # disabled: its counter is kept for re-enabling
    write_config(settings, RULES.replace("  - {name: a,", "  - {name: z,"))
    Service(settings, interface="cli", actor="t").apply()
    assert deleted({generator.BEFORE: before(settings)}) == {("resource", key("a"))}
