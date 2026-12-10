# SPDX-License-Identifier: Apache-2.0
"""Per-app settings from Traefik / Docker labels: the plugin sends X-OpenWAF-* headers, the generated engine rules
apply them within openwaf.yml `labels:` (admin locks)."""

import pytest

from openwaf import config, generator, ruleids
from openwaf.config import ConfigError
from openwaf.lint import lint


def before(labels=None, **extra):
    cfg = config.parse({"labels": labels or {}, **extra})
    files = generator.generate(cfg)
    assert lint(generator.without_custom_rules(files)) == []
    return files["openwaf-before.conf"]


def line(text, rule_id):
    return next(x for x in text.splitlines() if f"id:{rule_id}," in x)


def test_defaults_allow_stricter_settings_only():
    labels = config.parse({}).labels
    assert (labels.allowed, labels.stricter_only, labels.exclude_rules) == (True, True, [])
    text = before()
    assert 'X-OpenWAF-Mode "@streq block"' in line(text, ruleids.LABEL_MODE["block"])
    assert "setvar:tx.openwaf_monitor=0" in line(text, ruleids.LABEL_MODE["block"])
    for relaxing in ("monitor", "off"):
        assert f"id:{ruleids.LABEL_MODE[relaxing]}," not in text
    assert f"id:{ruleids.LABEL_PARANOIA[1]}," not in text  # level 1 is never stricter
    raise_rule = text.splitlines()
    index = next(i for i, x in enumerate(raise_rule) if f"id:{ruleids.LABEL_PARANOIA[3]}," in x)
    assert '"@streq 3"' in raise_rule[index] and "chain" in raise_rule[index]
    assert 'TX:BLOCKING_PARANOIA_LEVEL "@lt 3"' in raise_rule[index + 1]
    assert "setvar:tx.blocking_paranoia_level=3" in raise_rule[index + 1]  # side effects on the last link
    assert "X-OpenWAF-Exclude" not in text and "OPENWAF_LABELS_RELAX" not in text


def test_labels_not_allowed_generate_nothing():
    text = before({"allowed": False, "stricter_only": False, "exclude_rules": [942100]})
    assert "X-OpenWAF" not in text and "OPENWAF_LABELS_RELAX" not in text


def test_relaxing_settings_when_allowed():
    text = before({"stricter_only": False, "exclude_rules": "942100, tag:attack-sqli,920350-920359"})
    assert "setvar:tx.openwaf_monitor=1" in line(text, ruleids.LABEL_MODE["monitor"])
    assert "ctl:ruleEngine=Off" in line(text, ruleids.LABEL_MODE["off"])
    assert "setvar:tx.blocking_paranoia_level=1" in line(text, ruleids.LABEL_PARANOIA[1])
    excl = ruleids.BLOCKS["label_exclusions"]
    assert '"@contains ,942100,"' in line(text, excl.id(1)) and "ctl:ruleRemoveById=942100" in line(text, excl.id(1))
    assert "ctl:ruleRemoveByTag=attack-sqli" in line(text, excl.id(2))
    assert "ctl:ruleRemoveById=920350-920359" in line(text, excl.id(3))
    # the plugin learns from every engine answer that relaxing per-app settings are allowed: first rule after the
    # host normaliser (before the allow lists, which switch the engine off)
    lines = text.splitlines()
    assert "setenv:OPENWAF_LABELS_RELAX=1" in lines[2]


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
