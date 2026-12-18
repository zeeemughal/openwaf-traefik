# SPDX-License-Identifier: Apache-2.0
"""Per-app settings from Traefik / Docker labels: the plugin sends X-OpenWAF-* headers with the engine key, the
generated engine rules apply them within openwaf.yml `labels:` (admin locks) - and only with the key."""

import re

import pytest

from openwaf import config, enginekey, generator, ruleids
from openwaf.config import ConfigError
from openwaf.lint import lint

KEY = "test-engine-key-0123456789abcdefghijklmnop"
DIGEST = enginekey.digest(KEY)


def before(labels=None, key=KEY, **extra):
    cfg = config.parse({"labels": labels or {}, **extra})
    files = generator.generate(cfg, generator.Context(engine_key_sha1=enginekey.digest(key)))
    assert lint(generator.without_custom_rules(files)) == []
    return files["openwaf-before.conf"]


def rule(text, rule_id):
    """The rule (chain) with this id, as one string."""
    lines = text.splitlines()
    start = next(i for i, x in enumerate(lines) if f"id:{rule_id}," in x)
    out = [lines[start]]
    for x in lines[start + 1 :]:
        if not x.startswith("    "):
            break
        out.append(x)
    return "\n".join(out)


def test_defaults_allow_stricter_settings_only():
    labels = config.parse({}).labels
    assert (labels.allowed, labels.stricter_only, labels.exclude_rules) == (True, True, [])
    text = before()
    assert rule(text, ruleids.LABEL_MODE["block"]).endswith(',phase:1,t:none,pass,nolog,setvar:tx.openwaf_monitor=0"')
    for relaxing in ("monitor", "off"):
        assert f"id:{ruleids.LABEL_MODE[relaxing]}," not in text
    assert all(f"id:{rule_id}," not in text for rule_id in ruleids.LABEL_PARANOIA.values())  # no "set" rules
    raise_rule = rule(text, ruleids.LABEL_RAISE[3]).splitlines()
    assert '"@streq 3"' in raise_rule[0] and 'TX:BLOCKING_PARANOIA_LEVEL "@lt 3"' in raise_rule[1]
    assert "setvar:tx.blocking_paranoia_level=3" in raise_rule[1]  # side effects on the last link
    assert "X-OpenWAF-Exclude" not in text and "OPENWAF_LABELS_RELAX" not in text
    assert 'TX:OPENWAF_AUTH "@eq 1"' not in text  # stricter only: no label rule relaxes anything


RELAXING = {"stricter_only": False, "exclude_rules": "942100, tag:attack-sqli,920350-920359"}


def relaxing_ids():
    excl = [ruleids.BLOCKS["label_exclusions"].id(n) for n in (1, 2, 3)]
    return [ruleids.LABEL_RELAX, ruleids.LABEL_MODE["monitor"], ruleids.LABEL_MODE["off"],
            *ruleids.LABEL_PARANOIA.values(), *excl]  # fmt: skip


# review of #10, finding 1: the engine took X-OpenWAF-* headers from anybody
def test_every_relaxing_label_rule_needs_the_engine_key():
    text = before(RELAXING)
    key_rule = rule(text, ruleids.LABEL_KEY)
    assert key_rule == (
        f'SecRule REQUEST_HEADERS:X-OpenWAF-Key "@rx ^(?:{DIGEST})$" "id:{ruleids.LABEL_KEY},phase:1,t:none,t:sha1,'
        't:hexEncode,pass,nolog,setvar:tx.openwaf_auth=1"'
    )
    assert KEY not in text  # only its SHA-1 is in the rules
    for rule_id in relaxing_ids():  # every request needs the key anyway; the label rules check it again
        assert rule(text, rule_id).startswith('SecRule TX:OPENWAF_AUTH "@eq 1"'), rule_id


# review of #13, M1: settings that only tighten protection are not chained on the key flag (they apply under
# stricter_only too); without a key the engine refuses every request before any label rule
@pytest.mark.parametrize("labels", [{}, RELAXING])
@pytest.mark.parametrize("key", [KEY, ""])
def test_tightening_label_rules_are_not_chained_on_the_key(labels, key):
    text = before(labels, key=key)
    tightening = [ruleids.LABEL_MODE["block"], *ruleids.LABEL_RAISE.values(), *ruleids.LABEL_DETECTION.values()]
    for rule_id in tightening:
        assert "OPENWAF_AUTH" not in rule(text, rule_id), rule_id


def test_key_check_and_masking_come_before_anything_that_allows():
    text = before(RELAXING, ip_allow=["192.0.2.1"], url_allow=[{"path": "/health"}])
    sanitise = text.index(f"id:{ruleids.LABEL_KEY_SANITISE},")
    key = text.index(f"id:{ruleids.LABEL_KEY},")
    relax = text.index(f"id:{ruleids.LABEL_RELAX},")
    assert sanitise < key < relax < text.index(f"id:{ruleids.IP_ALLOW},")
    assert "sanitiseRequestHeader:X-OpenWAF-Key" in rule(text, ruleids.LABEL_KEY_SANITISE)


@pytest.mark.parametrize("labels", [{}, {"stricter_only": False, "exclude_rules": [942100]}])
def test_without_an_engine_key_only_tightening_settings_apply(labels):
    """Fail closed: no key file = the gate refuses every request (test_engine_auth), no key rule, no relaxing label rule
    and no relax announcement; the key header is still masked."""
    text = before(labels, key="")
    assert f"id:{ruleids.LABEL_KEY}," not in text
    assert "X-OpenWAF-Exclude" not in text and "@streq monitor" not in text and "@streq off" not in text
    assert 'TX:OPENWAF_AUTH "@eq 1"' not in text and "OPENWAF_LABELS_RELAX" not in text
    assert "sanitiseRequestHeader:X-OpenWAF-Key" in text
    assert 'X-OpenWAF-Mode "@streq block"' in text and f"id:{ruleids.LABEL_RAISE[2]}," in text


def test_labels_not_allowed_generate_nothing():
    text = before({"allowed": False, "stricter_only": False, "exclude_rules": [942100]})
    assert "X-OpenWAF-Mode" not in text and "OPENWAF_LABELS_RELAX" not in text and 'OPENWAF_AUTH "@eq 1"' not in text


def test_relaxing_settings_when_allowed():
    text = before({"stricter_only": False, "exclude_rules": "942100, tag:attack-sqli,920350-920359"})
    assert "setvar:tx.openwaf_monitor=1" in rule(text, ruleids.LABEL_MODE["monitor"])
    assert "ctl:ruleEngine=Off" in rule(text, ruleids.LABEL_MODE["off"])
    assert "setvar:tx.blocking_paranoia_level=1" in rule(text, ruleids.LABEL_PARANOIA[1])
    excl = ruleids.BLOCKS["label_exclusions"]
    first = rule(text, excl.id(1))
    assert '"@contains ,942100,"' in first and "ctl:ruleRemoveById=942100" in first
    assert "ctl:ruleRemoveByTag=attack-sqli" in rule(text, excl.id(2))
    assert "ctl:ruleRemoveById=920350-920359" in rule(text, excl.id(3))
    assert "setenv:OPENWAF_LABELS_RELAX=1" in rule(text, ruleids.LABEL_RELAX)


# review of #10, finding 15: under stricter_only a label paranoia level set the detection level to the label's,
# lowering a site's higher detection level; both levels are now only ever raised
def test_stricter_only_never_lowers_the_detection_level():
    text = before()
    for level in (2, 3, 4):
        blocking = rule(text, ruleids.LABEL_RAISE[level])
        detection = rule(text, ruleids.LABEL_DETECTION[level])
        assert f'TX:BLOCKING_PARANOIA_LEVEL "@lt {level}"' in blocking
        assert "detection_paranoia_level" not in blocking
        assert f'TX:DETECTION_PARANOIA_LEVEL "@lt {level}"' in detection
        assert detection.endswith(f'"t:none,setvar:tx.detection_paranoia_level={level}"')


def test_label_rules_run_after_site_settings_and_before_the_monitor_threshold():
    text = before({"stricter_only": False}, sites={"app.example.com": {"mode": "block", "paranoia": 2}})
    site = text.index(f"id:{ruleids.BLOCKS['site_settings'].id(1)},")
    label = text.index(f"id:{ruleids.LABEL_MODE['monitor']},")
    threshold = text.index(f"id:{ruleids.MONITOR_THRESHOLD},")
    assert site < label < threshold


def test_exclude_rules_validation_and_limit():
    with pytest.raises(ConfigError, match="invalid rule"):
        config.parse({"labels": {"exclude_rules": ["942100;ctl:ruleEngine=Off"]}})
    limit = ruleids.LIMITS["label_exclusions"]
    with pytest.raises(ConfigError, match=r"labels\.exclude_rules: at most"):
        config.parse({"labels": {"exclude_rules": [str(100000 + i) for i in range(limit + 1)]}})
    assert config.parse({"labels": {"exclude_rules": "942100 942100"}}).labels.exclude_rules == ["942100"]


def test_unknown_label_option_is_an_error():
    with pytest.raises(ConfigError, match=r"labels\.permissive"):
        config.parse({"labels": {"permissive": True}})


def test_engine_key_file(tmp_path, caplog):
    path = str(tmp_path / "data" / "engine-key")
    assert enginekey.read(path) == ""
    key = enginekey.create(path)
    assert enginekey.KEY_RE.match(key) and enginekey.read(path) == key
    assert (tmp_path / "data" / "engine-key").stat().st_mode & 0o777 == 0o600
    assert enginekey.create(path) != key  # a new one each time (rotation)
    (tmp_path / "data" / "engine-key").write_text("short\n")
    assert enginekey.read(path) == "" and "the engine refuses requests with it" in caplog.text
    assert "short" not in caplog.text  # the (invalid) key is never logged
    assert enginekey.digest("") == "" and len(enginekey.digest(key)) == 40


def test_the_engines_initial_rules_mask_the_key_like_the_generated_ones():
    """The engine's initial rules (before the backend's first apply, or without a backend) mask the key header with
    the same rule the generator writes; authentication itself is the gate in engine/waf-vhosts.conf."""
    from pathlib import Path

    initial = (Path(__file__).resolve().parents[2] / "engine" / "rules" / "openwaf-before.conf").read_text()
    rules = [line for line in initial.splitlines() if line.startswith(("SecRule", "SecAction"))]
    assert rules[0] == generator.engine_auth_rules([DIGEST])[0]
    # the rest: exactly the multipart check (tests/test_multipart.py) and the cut-off body rules
    # (tests/test_body_unparsed.py)
    rest = sorted(int(m) for r in rules[1:] for m in re.findall(r"\bid:(\d+)", r))
    assert rest == sorted(
        [ruleids.MULTIPART_SKIP, ruleids.MULTIPART_CHECK, ruleids.MULTIPART_EMPTY_NAME, ruleids.BODY_UNPARSED,
         ruleids.BODY_READ_ENV, ruleids.BODY_ENGINE_ERROR]
    )  # fmt: skip
