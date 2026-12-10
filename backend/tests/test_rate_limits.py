# SPDX-License-Identifier: Apache-2.0
"""Rate limits (ported from OpenWAF for aaPanel): config validation and the generated ModSecurity rules."""

import re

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
        ({"name": "x", "limit": 5, "penalty": 3601}, "penalty"),
    ],
)
def test_validation(bad, message):
    with pytest.raises(ConfigError, match=message):
        config.parse({"rate_limits": [bad]})


def test_names_are_unique():
    with pytest.raises(ConfigError, match="names must be unique"):
        config.parse({"rate_limits": [{"name": "Login", "limit": 1}, {"name": "login", "limit": 2}]})


def balanced_names(per_collection=ruleids.RATE_RULES_PER_COLLECTION):
    """Rule names that fill every collection exactly up to per_collection."""
    count = dict.fromkeys(ruleids.RATE_COLLECTIONS, 0)
    names, i = [], 0
    while len(names) < per_collection * len(count):
        name, i = f"r{i}", i + 1
        if count[ruleids.rate_collection(name)] < per_collection:
            count[ruleids.rate_collection(name)] += 1
            names.append(name)
    return names


def test_limit_on_rule_count():
    limit = ruleids.LIMITS["rate_limits"]
    rules = [{"name": name, "limit": 5} for name in balanced_names()]
    assert len(rules) == limit
    before(*rules)  # at the limit: fine, and the ids fit below the country block
    with pytest.raises(ConfigError, match=f"rate_limits: at most {limit}"):
        config.parse({"rate_limits": [*rules, {"name": "one more", "limit": 5, "enabled": False}]})
    last_id = ruleids.BLOCKS["rate_limits"].id(limit) + ruleids.RATE_IDS_PER_RULE - 1
    assert last_id < ruleids.BLOCKS["country_exempt_paths"].first
    used = {int(i) for i in re.findall(r"\bid:(\d+)", before(*rules)) if i.startswith("4104")}
    assert max(used) <= last_id and ruleids.RATE_IDS_PER_RULE <= ruleids.BLOCKS["rate_limits"].step


def test_nothing_generated_without_enabled_rules():
    text = before(dict(LOGIN, enabled=False))
    assert "OPENWAF_RATE_BEGIN" not in text and "initcol" not in text


def test_block_rule_with_penalty():
    text = before(LOGIN)
    base = ruleids.BLOCKS["rate_limits"].id(1)
    key = generator.rate_key(config.parse({"rate_limits": [LOGIN]}).rate_limits[0])
    collection = ruleids.rate_collection("Login")
    var, VAR = f"{collection}.{key}", f"{collection.upper()}:{key.upper()}"
    scope = rule_lines(text, base)
    assert "@beginsWith /login" in scope[0] and "t:urlDecodeUni,t:normalizePath,t:lowercase" in scope[0]
    assert "@rx ^(?:POST)$" in scope[1] and "!@eq 1" in scope[2]  # methods (exact), static files are not counted
    flags = f"setvar:tx.{key}=1,setvar:tx.openwaf_rl_{collection}=1"
    assert flags in scope[-1] and "setvar" not in "".join(scope[:-1])
    # the collection is opened only when a rule applies, for the real client (REMOTE_ADDR after mod_remoteip)
    init = rule_lines(text, ruleids.RATE_COLLECTIONS[collection])
    assert init[0].startswith(f'SecRule TX:OPENWAF_RL_{collection.upper()} "@eq 1"') and "rl:%{REMOTE_ADDR}" in init[0]
    assert text.index(f"id:{base},") < text.index(init[0]) < text.index(f"id:{base + 1},")
    start = rule_lines(text, base + 1)
    assert f"&{VAR}" in start[1] and f"setvar:{var}=+0,expirevar:{var}=60" in start[1]  # relative: see generator
    count = rule_lines(text, base + 2)
    assert f'{VAR} "@le 3"' in count[1] and f"setvar:{var}=+1" in count[1]  # stops at limit + 1 (bounded record)
    first = rule_lines(text, base + 3)
    assert "deny,status:429,log,auditlog" in first[0] and "openwaf/ratelimit" in first[0]
    assert "more than 3 requests in 60 s" in first[0] and "setvar" not in first[0] + first[1]
    # over the limit, not exactly limit + 1: concurrent increments are merged and can skip a value
    sentinel = generator.RATE_SENTINEL
    assert f'{VAR} "@gt 3"' in first[1] and f'{VAR} "@lt {sentinel}"' in first[2]
    assert f"setvar:{var}={sentinel},expirevar:{var}=120," in first[2]  # logged once; the ban: expiry = penalty
    retry = f"setvar:tx.openwaf_retry=%{{{collection}.__expire_{key}}},setvar:tx.openwaf_retry=-%{{TIME_EPOCH}},"
    assert retry + "setenv:OPENWAF_RETRY=%{tx.openwaf_retry}" in first[2]  # Retry-After = the time left
    assert first[2].index("expirevar") < first[2].index("__expire_")  # the new expiry first
    repeat = rule_lines(text, base + 4)
    assert "deny,status:429,nolog,noauditlog" in repeat[0]  # one log event per episode
    assert f'{VAR} "@ge {sentinel}"' in repeat[1] and "ctl:auditEngine=Off" in repeat[1] and retry in repeat[1]
    assert sentinel > 1000000 + 1000 and len(str(sentinel)) == 7  # above every limit; record size as measured
    assert f"id:{base + 5}," not in text and "_ban" not in text and "_l=" not in text  # one variable per rule


def test_block_rule_without_penalty_retries_after_the_window():
    text = before(dict(LOGIN, penalty=0))
    base = ruleids.BLOCKS["rate_limits"].id(1)
    first = rule_lines(text, base + 3)
    assert "expirevar" not in first[2] and "setenv:OPENWAF_RETRY=%{tx.openwaf_retry}" in first[2]


def test_count_rule_only_logs():
    text = before(COUNT)
    base = ruleids.BLOCKS["rate_limits"].id(1)
    first = rule_lines(text, base + 3)
    assert ",pass,log,auditlog," in first[0] and "deny" not in "".join(first)
    assert "OPENWAF_RETRY" not in text and f"id:{base + 4}," not in text and ".rl" in text
    assert "tx.openwaf_static" not in text  # count_static: no static detection needed


def test_static_detection_get_head_only_and_no_path_info():
    text = before(dict(LOGIN, methods=[]))
    static = rule_lines(text, ruleids.RATE_SHARED[1])
    assert "^(?:GET|HEAD)$" in static[0]
    assert "css|js" in static[1] and "!@rx" in static[2] and "php|php3" in static[2]
    assert "setvar:tx.openwaf_static=1" in static[2]


# review PR #10, finding 6: Tomcat / Spring drop `;...` path parameters - /api/x;.js is /api/x, not a static file
@pytest.mark.parametrize(
    "path,static",
    [
        ("/app.css", True),
        ("/img/logo.PNG", True),
        ("/api/users;.js", False),
        ("/api/users;jsessionid=1.css", False),
        ("/wp-login.php/x.css", False),
        ("/x.php5/a.js", False),
        ("/api/users", False),
    ],
)
def test_static_regexes(path, static):
    import re

    is_static = bool(re.search(generator.STATIC_RX, path.lower())) and not re.search(
        generator.NOT_STATIC_RX, path.lower()
    )
    assert is_static is static


# review PR #10, finding 13: `@within GET POST` is a substring match ("ET", "OS" matched)
def test_methods_are_matched_exactly():
    text = before(dict(LOGIN, methods=["GET", "POST"]))
    assert "@within" not in text and '"@rx ^(?:GET|POST)$"' in text


# review PR #10, finding 5: every counter of one IP lives in one ~1 KB SDBM record; ModSecurity silently drops a
# record that does not fit (verified in the e2e engine: 8 rules on one path stopped counting entirely)
def test_rules_are_spread_over_collections_with_bounded_records():
    limit = ruleids.LIMITS["rate_limits"]
    assert limit == len(ruleids.RATE_COLLECTIONS) * ruleids.RATE_RULES_PER_COLLECTION
    rules = [{"name": name, "limit": 1000000, "penalty": 3600} for name in balanced_names()]
    text = before(*rules)
    keys = [generator.rate_key(rule) for rule in config.parse({"rate_limits": rules}).rate_limits]
    for collection, rule_id in ruleids.RATE_COLLECTIONS.items():
        assert f"id:{rule_id}," in text
        used = [k for k in keys if f"setvar:{collection}.{k}=+1" in text]
        assert len(used) == ruleids.RATE_RULES_PER_COLLECTION, collection
    assert "setsid:rl:%{REMOTE_ADDR}" in text and "setuid:rl:%{REMOTE_ADDR}" in text
    assert "initcol:resource=rl:%{REMOTE_ADDR}" in text
    # review of #13, M2: `ip` stays the CRS's (default collections, DoS plugins)
    assert "initcol:ip" not in text and "IP:RL" not in text
    # one variable (plus its expiry) per rule, short names, values bounded (7 digits)
    assert all(len(k) == 8 for k in keys) and "_c=" not in text


# review of #13, M2: a rule's collection depends on its name only - removing or disabling other rules never moves
# its counter (which would reset it and lift its bans)
def test_a_rules_collection_survives_edits_of_other_rules():
    names = balanced_names(4)

    def placement(rules):
        text = before(*rules)
        out = {}
        for r in rules:
            if r.get("enabled", True):
                key = generator.rate_key(config.parse({"rate_limits": [r]}).rate_limits[0])
                out[r["name"]] = re.search(r"setvar:(\w+)\." + key + r"=\+1", text).group(1)
        return out

    full = [{"name": n, "limit": 5} for n in names]
    base = placement(full)
    assert base == {n: ruleids.rate_collection(n) for n in names}
    assert placement(full[3:]) == {n: base[n] for n in names[3:]}  # the first three removed
    disabled = [dict(r, enabled=(i % 2 == 0)) for i, r in enumerate(full)]
    assert placement(disabled) == {n: base[n] for i, n in enumerate(names) if i % 2 == 0}


def test_a_full_counter_record_is_a_clear_error():
    crowded = [n for n in (f"x{i}" for i in range(200)) if ruleids.rate_collection(n) == "session"][:11]
    with pytest.raises(ConfigError, match=r"share one counter record of the engine .* rename or disable one"):
        config.parse({"rate_limits": [{"name": n, "limit": 5} for n in crowded]})
    config.parse({"rate_limits": [{"name": n, "limit": 5, "enabled": n != crowded[0]} for n in crowded]})


def test_colliding_counter_keys_are_an_error(monkeypatch):
    monkeypatch.setattr(generator, "rate_key", lambda rule: "rl000000")
    cfg = config.parse({"rate_limits": [{"name": "a", "limit": 1}, {"name": "b", "limit": 1}]})
    with pytest.raises(generator.GenerateError, match="same counter key"):
        generator.generate(cfg)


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


# review of #13, L1: one list for the plugin and the rate limits (plugin/testdata/static-files.json)
def test_static_file_lists_match_the_shared_fixture():
    import json
    from pathlib import Path

    fixture = json.loads((Path(__file__).resolve().parents[2] / "plugin/testdata/static-files.json").read_text())
    assert list(generator.STATIC_EXTENSIONS) == fixture["static_extensions"]
    assert list(generator.SCRIPT_EXTENSIONS) == fixture["script_extensions"]

    def static(path):
        lowered = path.lower()
        return bool(re.search(generator.STATIC_RX, lowered)) and not re.search(generator.NOT_STATIC_RX, lowered)

    assert [p for p in fixture["not_static"] if static(p)] == []
    assert [p for p in fixture["static"] if not static(p)] == []
    assert not static("/api/x%2f..%2fadmin.css")  # what is left of a double encoding after one decode
