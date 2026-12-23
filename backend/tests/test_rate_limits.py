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


def names(n=ruleids.LIMITS["rate_limits"]):
    return [f"rule{i}" for i in range(1, n + 1)]


def test_limit_on_rule_count():
    limit = ruleids.LIMITS["rate_limits"]
    rules = [{"name": name, "limit": 5} for name in names()]  # any names: rule1..rule30 (21 failed before)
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
    collection = "resource"  # the first rule goes into the first collection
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
    # the window starts for every counter of an opened collection that has no expiry (not only for requests this
    # rule counts): every request that stores the record loaded each counter together with its expiry
    assert start[0].startswith(f'SecRule TX:OPENWAF_RL_{collection.upper()} "@eq 1"')
    assert f'&{collection.upper()}:__EXPIRE_{key.upper()} "@eq 0"' in start[1]
    assert f"setvar:{var}=+0,expirevar:{var}=60" in start[1]  # relative: see generator
    assert text.index(init[0]) < text.index(start[0]) < text.index(f"id:{base + 2},")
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
    # a blocked request SETS the ban's end to `penalty` from now again (sliding ban), before Retry-After is read
    assert f"ctl:auditEngine=Off,expirevar:{var}=120,setvar:tx.openwaf_retry=" in repeat[1]
    # an expiry is changed relatively only right after it is set to now (5.): never a sum of timestamps
    assert f"{collection}.__expire_{key}=+2" in text and text.count(f"{collection}.__expire_{key}=+") == 1


# concurrency: parallel requests that all find the counter over the limit each set the sentinel; ModSecurity merges
# their changes (about the sentinel each) into one sum, which must stay a valid 32-bit value
def test_the_sentinel_is_above_any_count_and_merges_without_overflow():
    sentinel, max_limit = generator.RATE_SENTINEL, 1000000
    assert config.RateLimit.model_fields["limit"].metadata[-1].le == max_limit
    assert sentinel >= max_limit + 100000  # above every limit + any number of requests counted at the same time
    assert 1900 * sentinel < 2**31  # 1900 simultaneous first hits (the engine runs at most 400 requests at a time)
    assert len(str(sentinel)) == 7
    text = before(dict(LOGIN, limit=max_limit))
    assert f'"@lt {sentinel}"' in text and f'"@ge {sentinel}"' in text


def test_block_rule_without_penalty_has_no_ban():
    text = before(dict(LOGIN, penalty=0))
    base = ruleids.BLOCKS["rate_limits"].id(1)
    assert "expirevar" not in "".join(rule_lines(text, base + 4))  # nothing to re-arm: blocked until the window ends
    assert f"id:{base + 6}," not in text and "_ban" not in text and "_l=" not in text  # one variable per rule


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
    rules = [{"name": name, "limit": 1000000, "penalty": 3600} for name in names()]
    text = before(*rules)
    keys = [generator.rate_key(rule) for rule in config.parse({"rate_limits": rules}).rate_limits]
    for collection, rule_id in ruleids.RATE_COLLECTIONS.items():
        assert f"id:{rule_id}," in text
        used = [k for k in keys if f"setvar:{collection}.{k}=+1" in text]
        assert len(used) == ruleids.RATE_RULES_PER_COLLECTION, collection
    assert "setsid:rl:%{REMOTE_ADDR}" in text and "setuid:rl:%{REMOTE_ADDR}" in text
    # setrsc, not initcol:resource=...: parallel updates of a collection opened with initcol:resource were not merged
    assert "setrsc:rl:%{REMOTE_ADDR}" in text and "initcol:resource" not in text
    # review of #13, M2: `ip` stays the CRS's (default collections, DoS plugins)
    assert "initcol:ip" not in text and "IP:RL" not in text
    # one variable (plus its expiry) per rule, short names, values bounded (7 digits)
    assert all(len(k) == 8 for k in keys) and "_c=" not in text


# review of #13, M2 / review of #13 (2), N1: a rule's collection is stored in openwaf.yml - assigned to the least-full
# collection when the rule is created, never changed: removing, disabling or reordering other rules never moves its
# counter (which would reset it and lift its bans), and any 30 names fit
def test_collections_are_assigned_once_and_kept():
    cfg = config.parse({"rate_limits": [{"name": n, "limit": 5} for n in names(6)]})
    assert [r.collection for r in cfg.rate_limits] == ["resource", "session", "user"] * 2  # least-full, in order
    stored = config.to_dict(cfg)["rate_limits"]  # what openwaf.yml keeps
    assert all(r["collection"] for r in stored)
    kept = [dict(r, enabled=r["name"] != "rule5") for r in stored if r["name"] != "rule1"]  # remove one, disable one
    edited = [*reversed(kept), {"name": "new", "limit": 1}]  # reordered, one added
    after = {r.name: r.collection for r in config.parse({"rate_limits": edited}).rate_limits}
    assert {n: after[n] for n in names(6)[1:]} == {r["name"]: r["collection"] for r in stored[1:]}
    assert after["new"] == "resource"  # the least-full one (rule1 left it; disabled rules keep their place)


def test_a_config_without_collections_migrates_deterministically():
    old = {"rate_limits": [{"name": n, "limit": 5} for n in names()]}  # written by an older version
    first = config.to_dict(config.parse(old))["rate_limits"]
    assert first == config.to_dict(config.parse(old))["rate_limits"]
    assert sorted(r["collection"] for r in first).count("user") == ruleids.RATE_RULES_PER_COLLECTION


# #19: the collections of the last apply (the backend's state) fill rules without one; one in the file wins
def test_stored_collections_fill_rules_without_one():
    rules = [{"name": n, "limit": 5} for n in names(3)]
    stored = {config.rate_counter_key("rule1"): "user", config.rate_counter_key("RULE2"): "user"}
    cfg = config.parse({"rate_limits": [*rules, {"name": "x", "limit": 5, "collection": "session"}]}, stored)
    got = {r.name: r.collection for r in cfg.rate_limits}
    assert got == {"rule1": "user", "rule2": "user", "rule3": "resource", "x": "session"}
    assert all(generator.rate_key(r) == config.rate_counter_key(r.name) for r in cfg.rate_limits)
    in_file = config.parse({"rate_limits": [dict(rules[0], collection="session")]}, stored)
    assert in_file.rate_limits[0].collection == "session"  # the file wins
    full = [{"name": f"s{i}", "limit": 5, "collection": "user"} for i in range(10)]
    cfg = config.parse({"rate_limits": [*full, rules[0]]}, stored)  # its stored collection is full: the least-full
    assert cfg.rate_limits[-1].collection == "resource"
    with pytest.raises(ConfigError):  # a wrong type is a readable error, not a crash
        config.parse({"rate_limits": [dict(rules[0], collection=[])]}, stored)


def test_a_hand_written_overfull_collection_is_a_clear_error():
    rules = [{"name": n, "limit": 5, "collection": "session"} for n in names(11)]
    with pytest.raises(ConfigError, match="more than 10 rules have collection session"):
        config.parse({"rate_limits": rules})
    config.parse({"rate_limits": [*rules[:10], {"name": "x", "limit": 5}]})  # 10 + an unassigned one: fine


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

    def static(path):  # on the UTF-8 bytes, like the engine (PCRE without UTF mode)
        lowered = path.lower().encode()
        return bool(re.search(generator.STATIC_RX.encode(), lowered)) and not re.search(
            generator.NOT_STATIC_RX.encode(), lowered
        )

    assert [p for p in fixture["not_static"] if static(p)] == []
    assert [p for p in fixture["static"] if not static(p)] == []
    assert not static("/api/x%2f..%2fadmin.css")  # what is left of a double encoding after one decode


# concurrency: a request stores the whole record it loaded and merges only what it changed - so the rule that opens a
# collection touches every counter of that collection's rules (relative +0, merged), never an expiry variable
def test_opening_a_collection_touches_its_rules_counters():
    rules = [dict(LOGIN, name=f"r{i}", collection=c) for i, c in enumerate(["resource", "session", "resource"])]
    rules.append(dict(LOGIN, name="off", collection="resource", enabled=False))
    cfg = config.parse({"rate_limits": rules})
    keys = {r.name: generator.rate_key(r) for r in cfg.rate_limits}
    text = before(*rules)
    init = rule_lines(text, ruleids.RATE_COLLECTIONS["resource"])[0]
    assert init.endswith(f'setrsc:rl:%{{REMOTE_ADDR}},setvar:resource.{keys["r0"]}=+0,setvar:resource.{keys["r2"]}=+0"')
    assert keys["r1"] not in init and keys["off"] not in init  # other collections, disabled rules: not touched
    assert (
        f'setsid:rl:%{{REMOTE_ADDR}},setvar:session.{keys["r1"]}=+0"'
        in rule_lines(text, ruleids.RATE_COLLECTIONS["session"])[0]
    )
    # +0 on an expiry would be merged into a sum (the only relative change: right after it is set to now, see 5.)
    assert not re.search(r"setvar:\w+\.__expire_\w+=\+0", text)  # +0 on an expiry: merged into a sum of timestamps


# concurrency: a request in progress across the end of a window loaded the old expiry (now or past); before the record
# is stored it is set to now + 2 s with setvar - a merged change of a few seconds (the new window keeps its expiry or
# gets a little longer), never expirevar (writes the old value back) and never + window (parallel requests add up)
def test_a_request_from_the_previous_window_sets_its_old_expiry_to_now():
    text = before(LOGIN)
    base = ruleids.BLOCKS["rate_limits"].id(1)
    key = generator.rate_key(config.parse({"rate_limits": [LOGIN]}).rate_limits[0])
    late = rule_lines(text, base + 5)
    assert ",phase:5," in late[0] and late[0].startswith('SecRule TX:OPENWAF_RL_RESOURCE "@eq 1"')
    # only an expiry already due (equal to now = expired): a margin would move the end of every window forward for a
    # client that sends steadily, so its counter would never reset (e2e: "a steady client below the limit")
    assert f'RESOURCE:__EXPIRE_{key.upper()} "@le %{{TIME_EPOCH}}"' in late[1]
    assert "openwaf_rl_due" not in text
    # now + 2 s: a variable whose own expiry has passed is not stored at all; not + window (parallel requests)
    expiry = f"resource.__expire_{key}"
    assert late[1].endswith(f'"t:none,setvar:{expiry}=%{{TIME_EPOCH}},setvar:{expiry}=+2"')
    assert "expirevar" not in late[1]
