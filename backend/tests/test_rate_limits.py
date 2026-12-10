# SPDX-License-Identifier: Apache-2.0
"""Rate limits (ported from OpenWAF for aaPanel): config validation and the generated ModSecurity rules."""

import pytest

from openwaf import config, generator, ruleids
from openwaf.choices import RATE_PRESETS
from openwaf.config import ConfigError
from openwaf.lint import lint

LOGIN = {"name": "Login", "path": "/login", "methods": "post", "limit": 3, "window": 60, "penalty": 120}
COUNT = {"name": "API count", "path": "/api/", "limit": 5, "window": 10, "action": "count", "count_static": True}


def before(*rules, **extra):
    cfg = config.parse({"rate_limits": list(rules), **extra})
    files = generator.generate(cfg)
    assert lint(generator.without_custom_rules(files)) == []
    return files["openwaf-before.conf"]


def rule_lines(text, rule_id):
    """The lines of the rule (chain) with this id."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if f"id:{rule_id}," in line)
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if not line.startswith("    "):
            break
        out.append(line)
    return out


def test_defaults_and_normalisation():
    rule = config.parse({"rate_limits": [{"name": "x", "limit": 10, "methods": "get, Post"}]}).rate_limits[0]
    assert (rule.enabled, rule.window, rule.action, rule.penalty, rule.status, rule.match) == (
        True,
        60,
        "block",
        0,
        429,
        "prefix",
    )
    assert rule.methods == ["GET", "POST"]
    counted = config.parse({"rate_limits": [dict(COUNT, penalty=600)]}).rate_limits[0]
    assert counted.penalty == 0  # counting never bans


@pytest.mark.parametrize(
    "bad,message",
    [
        ({"name": "x", "limit": 0}, "limit"),
        ({"name": "x", "limit": 5, "window": 45}, "window must be one of"),
        ({"name": "x", "limit": 5, "methods": ["TRACE"]}, "unknown method"),
        ({"name": "x'y", "limit": 5}, "name"),
        ({"name": "x", "limit": 5, "action": "drop"}, "action"),
        ({"name": "x", "limit": 5, "path": "admin"}, "invalid path"),
        ({"name": "x", "limit": 5, "site": "bad host!"}, "invalid host"),
        ({"name": "x", "limit": 5, "penalty": 90000}, "penalty"),
    ],
)
def test_validation(bad, message):
    with pytest.raises(ConfigError, match=message):
        config.parse({"rate_limits": [bad]})


def test_names_are_unique():
    with pytest.raises(ConfigError, match="names must be unique"):
        config.parse({"rate_limits": [{"name": "Login", "limit": 1}, {"name": "login", "limit": 2}]})


def test_limit_on_rule_count():
    limit = ruleids.LIMITS["rate_limits"]
    rules = [{"name": f"r{i}", "limit": 5} for i in range(limit)]
    before(*rules)  # at the limit: fine, and the ids fit below the country block
    with pytest.raises(ConfigError, match=f"rate_limits: at most {limit}"):
        config.parse({"rate_limits": [*rules, {"name": "one more", "limit": 5}]})
    last_id = ruleids.BLOCKS["rate_limits"].id(limit) + ruleids.RATE_IDS_PER_RULE - 1
    assert last_id < ruleids.BLOCKS["country_exempt_paths"].first


def test_nothing_generated_without_enabled_rules():
    text = before(dict(LOGIN, enabled=False))
    assert "OPENWAF_RATE_BEGIN" not in text and "initcol" not in text


def test_block_rule_with_penalty():
    text = before(LOGIN)
    base = ruleids.BLOCKS["rate_limits"].id(1)
    key = generator.rate_key(config.parse({"rate_limits": [LOGIN]}).rate_limits[0])
    assert 'initcol:ip=%{REMOTE_ADDR}"' in text  # the real client (REMOTE_ADDR after mod_remoteip)
    scope = rule_lines(text, base)
    assert "@beginsWith /login" in scope[0] and "t:urlDecodeUni,t:normalizePath,t:lowercase" in scope[0]
    assert "@within POST" in scope[1] and "!@eq 1" in scope[2]  # methods, static files are not counted
    assert f"setvar:tx.{key}=1" in scope[-1] and "setvar" not in "".join(scope[:-1])  # side effects: last link
    ban = rule_lines(text, base + 1)
    assert "deny,status:429,nolog,noauditlog" in ban[0] and f"IP:{key.upper()}_BAN" in ban[1]
    assert "ctl:auditEngine=Off,setenv:OPENWAF_RETRY=120" in ban[1]
    first = rule_lines(text, base + 4)
    assert "log,auditlog" in first[0] and "openwaf/ratelimit" in first[0] and "more than 3 requests in 60 s" in first[0]
    assert "setvar" not in first[0] + first[1]
    assert f"expirevar:ip.{key}_ban=120" in first[2] and "setenv:OPENWAF_RETRY=120" in first[2]
    repeat = rule_lines(text, base + 5)
    assert "nolog,noauditlog" in repeat[0] and "ctl:auditEngine=Off" in repeat[1]  # one log event per episode


def test_block_rule_without_penalty_retries_after_the_window():
    text = before(dict(LOGIN, penalty=0))
    base = ruleids.BLOCKS["rate_limits"].id(1)
    assert f"id:{base + 1}," not in text  # no ban rule
    assert "setenv:OPENWAF_RETRY=60" in rule_lines(text, base + 4)[2]


def test_count_rule_only_logs():
    text = before(COUNT)
    base = ruleids.BLOCKS["rate_limits"].id(1)
    first = rule_lines(text, base + 4)
    assert ",pass,log,auditlog," in first[0] and "deny" not in "".join(first)
    assert "OPENWAF_RETRY" not in text and f"id:{base + 5}," not in text and "_ban" not in text
    assert "tx.openwaf_static" not in text  # count_static: no static detection needed


def test_static_detection_get_head_only_and_no_path_info():
    text = before(dict(LOGIN, methods=[]))
    static = rule_lines(text, ruleids.RATE_SHARED[2])
    assert "^(?:GET|HEAD)$" in static[0]
    assert "css|js" in static[1] and "!@rx" in static[2] and "php[0-9]?" in static[2]
    assert "setvar:tx.openwaf_static=1" in static[2]


def test_site_and_regex_path():
    text = before(dict(LOGIN, site="App.Example.com", path="^/(?:Login|signin)", match="regex"))
    scope = rule_lines(text, ruleids.BLOCKS["rate_limits"].id(1))
    assert "@rx (?i)^/(?:Login|signin)" in scope[0]
    assert "TX:openwaf_host" in scope[1] and "app\\\\.example\\\\.com" in scope[1]


def test_rule_without_conditions_counts_every_request():
    text = before({"name": "All", "limit": 600, "count_static": True})
    base = ruleids.BLOCKS["rate_limits"].id(1)
    assert rule_lines(text, base)[0].startswith(f'SecAction "id:{base},')


def test_rate_limits_run_after_own_lists_and_before_the_monitor_settings():
    text = before(LOGIN, mode="monitor")
    assert text.index("OPENWAF_RATE_BEGIN") < text.index(f"id:{ruleids.MONITOR_FLAG},")
    assert text.index("OPENWAF_DIRECTIP_END") < text.index("OPENWAF_RATE_BEGIN")


def test_key_is_stable_per_name():
    a = config.parse({"rate_limits": [LOGIN]}).rate_limits[0]
    b = config.parse({"rate_limits": [dict(LOGIN, limit=99, name="LOGIN")]}).rate_limits[0]
    assert generator.rate_key(a) == generator.rate_key(b)
    c = config.parse({"rate_limits": [dict(LOGIN, name="Other")]}).rate_limits[0]
    assert generator.rate_key(a) != generator.rate_key(c)


def test_hostile_name_is_quoted_safely():
    text = before({"name": "Login (admin) /x", "limit": 5})
    assert "Rate limit exceeded [Login (admin) /x]" in text


@pytest.mark.parametrize("preset", sorted(RATE_PRESETS))
def test_presets_are_valid(preset):
    before(dict(RATE_PRESETS[preset]))


def test_preset_names_match_the_presets():
    from openwaf.choices import RATE_PRESET_NAMES

    assert set(RATE_PRESET_NAMES) == set(RATE_PRESETS)
