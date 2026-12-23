# SPDX-License-Identifier: Apache-2.0
import os
import re

import pytest

from openwaf import config, generator
from openwaf.generator import GenerateError
from openwaf.lint import lint

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
LISTS = {
    "tor": "192.0.2.1\n",
    "vpn": "192.0.2.0/24\n",
    "datacenter": "198.51.100.0/24\n",
    "crawlers": "198.51.100.64/27\n",
    "relay": "203.0.113.32/27\n",
}
GEO = {"RU": ["198.51.100.0/24"], "GB": ["192.0.2.0/25", "2001:db8::/33"], "PK": ["203.0.113.0/25"]}
CTX = generator.Context(geo_nets=lambda cc: GEO.get(cc, []), list_text=LISTS.get)


def full():
    return config.load(os.path.join(FIX, "full.yml"))


def gen(text="", ctx=CTX):
    return generator.generate(config.loads(text), ctx)


def test_full_config_is_well_formed():
    files = generator.generate(full(), CTX)
    assert set(generator.CONF_FILES) <= set(files)
    plain = full().model_copy(update={"custom_rules": ""})
    assert lint(generator.generate(plain, CTX)) == []


def test_defaults_are_well_formed_and_minimal():
    files = gen()
    assert lint(files) == []
    assert set(files) == set(generator.CONF_FILES)  # no list files when no lists are used
    assert "4100110" not in files["openwaf-before.conf"]
    assert "setvar:tx.openwaf_monitor=0" in files["openwaf-before.conf"]


def test_ids_stay_in_reserved_range():
    plain = full().model_copy(update={"custom_rules": ""})
    files = generator.generate(plain, CTX)
    ids = [int(i) for f in generator.CONF_FILES for i in re.findall(r"\bid:(\d+)", files[f])]
    assert ids and all(4100000 <= i <= 4199999 for i in ids)


def test_sites_are_matched_by_host_header_never_server_name():
    files = generator.generate(full(), CTX)
    before = files["openwaf-before.conf"]
    assert "SERVER_NAME" not in before
    assert 'SecRule TX:openwaf_host "@rx ^(?:app\\\\.example\\\\.com|www\\\\.app\\\\.example\\\\.com)$"' in before


@pytest.mark.parametrize(
    "host,ok",
    [
        ("app.example.com", True),
        ("www.app.example.com", True),
        ("evilapp.example.com", False),
        ("app.example.com.evil.test", False),
    ],
)
def test_site_regex_semantics(host, ok):
    rx = generator.site_rx(["app.example.com", "www.app.example.com"])
    assert bool(re.match(rx, host.lower())) is ok


def test_wildcard_site_regex():
    rx = generator.site_rx(["*.wild.example.com"])
    assert re.match(rx, "a.wild.example.com") and not re.match(rx, "a.b.wild.example.com")


def test_monitor_mode_and_per_site_modes():
    before = gen("mode: monitor\nsites: {a.example.com: {mode: block, paranoia: 3}, b.example.com: {mode: off}}")[
        "openwaf-before.conf"
    ]
    assert "setvar:tx.openwaf_monitor=1" in before
    line = next(x for x in before.splitlines() if "a\\\\.example" in x and "openwaf_monitor=0" in x)
    # both paranoia levels: CRS 901500 rejects detection < blocking
    assert "setvar:tx.blocking_paranoia_level=3" in line and "setvar:tx.detection_paranoia_level=3" in line
    assert "setvar:tx.inbound_anomaly_score_threshold=1000000" in before
    off = next(x for x in before.splitlines() if "b\\\\.example" in x)
    assert "allow" in off and "ctl:ruleEngine=Off" in off


def test_global_paranoia_in_config_file():
    conf = gen("paranoia: 2\ninbound_threshold: 7")["openwaf-config.conf"]
    assert "setvar:tx.blocking_paranoia_level=2" in conf and "setvar:tx.detection_paranoia_level=2" in conf
    assert "setvar:tx.inbound_anomaly_score_threshold=7" in conf


def test_monitor_does_not_soften_own_rules():
    before = gen("mode: monitor\nip_block: [203.0.113.9]")["openwaf-before.conf"]
    rule = next(x for x in before.splitlines() if "id:4100110" in x)
    assert "deny" in rule


def test_lists_are_files_in_the_lists_dir():
    files = gen("ip_allow: [198.51.100.0/24]\nip_block: [203.0.113.9, '2001:db8::/32']")
    assert files["openwaf-lists/ip_block.txt"] == "203.0.113.9\n2001:db8::/32\n"
    assert (
        "@ipMatchFromFile /etc/modsecurity.d/owasp-crs/plugins/openwaf-lists/ip_allow.txt"
        in files["openwaf-before.conf"]
    )


def test_lists_path_follows_engine_dir():
    files = generator.generate(
        config.loads("ip_block: [203.0.113.9]"), generator.Context(lists_path="/x/openwaf-lists")
    )
    assert "@ipMatchFromFile /x/openwaf-lists/ip_block.txt" in files["openwaf-before.conf"]


def test_exclusions():
    files = generator.generate(full(), CTX)
    before, after = files["openwaf-before.conf"], files["openwaf-after.conf"]
    assert "ctl:ruleRemoveTargetById=942100;ARGS:comment" in before
    assert "ctl:ruleRemoveTargetById=941100-941999;ARGS:comment" in before
    assert "ctl:ruleRemoveByTag=attack-sqli" in before
    assert "SecRuleRemoveById 920350" in after
    assert 'SecRuleUpdateTargetByTag "attack-xss" "!REQUEST_COOKIES:pref"' in after
    assert 'SecRuleUpdateActionById 949110 "status:406"' in after


def test_countries_global_allow_adds_private_nets_and_site_rules():
    files = gen(
        "countries: {mode: allow, list: [GB, PK], sites: {shop.example.com: {setting: own, own_list: [RU]},"
        " open.example.com: {setting: 'off'}}}"
    )
    geo = files["openwaf-lists/geo.txt"].split()
    assert "192.0.2.0/25" in geo and "203.0.113.0/25" in geo and "192.168.0.0/16" in geo
    assert files["openwaf-lists/geo-1.txt"] == "198.51.100.0/24\n"
    before = files["openwaf-before.conf"]
    assert "!@ipMatchFromFile /etc/modsecurity.d/owasp-crs/plugins/openwaf-lists/geo.txt" in before
    assert "setvar:tx.openwaf_geo=999" in before  # site with country rules off skips them
    assert lint(files) == []


def test_country_rules_without_database_are_refused():
    with pytest.raises(GenerateError, match="lists update"):
        gen("countries: {mode: allow, list: [GB]}", ctx=generator.Context())


def test_anon_without_list_is_refused():
    with pytest.raises(GenerateError, match="tor list"):
        gen("anon: {tor: block}", ctx=generator.Context())


def test_anon_rules():
    files = gen("anon: {tor: block, vpn: monitor, allow_relay: false}")
    before = files["openwaf-before.conf"]
    assert "openwaf-lists/crawlers.txt" in before and "relay.txt" not in before
    tor = next(x for x in before.splitlines() if "id:4107051" in x)
    vpn = next(x for x in before.splitlines() if "id:4107052" in x)
    assert "deny,status:403" in tor and ",pass," in vpn
    assert files["openwaf-lists/tor.txt"] == LISTS["tor"]


def test_access_rules_put_side_effects_on_last_link():
    files = gen("access_rules: [{name: Admin, site: a.example.com, path: /admin/, action: only, ips: [192.0.2.0/24]}]")
    assert lint(files) == []
    assert "!@ipMatchFromFile" in files["openwaf-before.conf"]


def test_url_allow_ctl_on_last_link():
    files = gen("url_allow: [{path: /hook, match: exact, site: a.example.com}]")
    lines = files["openwaf-before.conf"].splitlines()
    i = next(n for n, x in enumerate(lines) if "id:4102001" in x)
    assert "ctl:" not in lines[i] and "ctl:ruleEngine=Off" in lines[i + 1]


def test_custom_rules_go_last_in_before_file():
    files = gen('custom_rules: \'SecRule REQUEST_HEADERS:X-T "@streq a" "id:10001,phase:1,deny"\'')
    assert files["openwaf-before.conf"].rstrip().endswith('"id:10001,phase:1,deny"')


def test_hostile_values_are_escaped():
    cfg = config.loads("access_rules: [{name: Admin, ips: [192.0.2.1]}]")
    hostile = config.UrlAllow.model_construct(path="/a\"b'c", match="prefix", site="")  # validation would reject it
    cfg = cfg.model_copy(update={"url_allow": [hostile]})
    assert lint(generator.generate(cfg, CTX)) == []


def test_site_modes_map():
    from openwaf import sites

    m = sites.site_modes(full())
    assert m["global_mode"] == "block" and m["hosts"]["second.example.com"] == "monitor"
    assert m["hosts"]["www.app.example.com"] == "block" and m["thresholds"]["*.wild.example.com"] == 10


def not_inspected(after):
    lines = after.splitlines()
    block = next(i for i, x in enumerate(lines) if "id:4100005," in x)
    monitor = next(i for i, x in enumerate(lines) if "id:4100006," in x)
    return lines, block, monitor


def test_not_fully_inspected_rules_come_last_in_the_after_file():
    # issue #30: a CRS rule whose regex hits SecPcreMatchLimit is skipped (no match) and ModSecurity sets
    # TX:MSC_PCRE_LIMITS_EXCEEDED; the flag only covers rules that already ran, so the rules are the last of the
    # after file (included after the CRS rules), after the global exclusions
    files = generator.generate(full(), CTX)
    lines, block, monitor = not_inspected(files["openwaf-after.conf"])
    assert block > max(i for i, x in enumerate(lines) if x.startswith(("SecRuleRemove", "SecRuleUpdate")))
    assert "4100005" not in files["openwaf-before.conf"]
    rule = lines[block] + lines[block + 1]
    assert 'SecRule TX:MSC_PCRE_LIMITS_EXCEEDED "@eq 1"' in rule and "phase:2" in rule
    assert "deny,status:406" in rule  # the configured block status (full.yml)
    assert "msg:'Not fully inspected: PCRE limits exceeded'" in rule and "tag:'openwaf/not-fully-inspected'" in rule
    assert lines[block + 1].strip() == 'SecRule TX:OPENWAF_MONITOR "!@eq 1" "t:none"'
    rule = lines[monitor] + lines[monitor + 1]
    assert "pass,log,auditlog" in rule and "deny" not in rule
    assert lines[monitor + 1].strip() == 'SecRule TX:OPENWAF_MONITOR "@eq 1" "t:none"'


@pytest.mark.parametrize("text", ["", "mode: monitor", "deny_status: 429"])
def test_not_fully_inspected_rules_in_every_mode(text):
    files = gen(text)
    assert lint(files) == []
    lines, block, _monitor = not_inspected(files["openwaf-after.conf"])
    assert f"deny,status:{429 if '429' in text else 403}," in lines[block]
    # the flag the rules read is set in every config (monitor mode: logged by 4100006 instead)
    assert "setvar:tx.openwaf_monitor=" in files["openwaf-before.conf"]


def test_engine_rules_without_backend_block_not_fully_inspected_requests():
    path = os.path.join(os.path.dirname(FIX), "..", "..", "engine", "rules", "openwaf-after.conf")
    with open(path) as f:
        rules = [x for x in f.read().splitlines() if x.startswith("SecRule")]
    assert len(rules) == 1
    assert 'TX:MSC_PCRE_LIMITS_EXCEEDED "@eq 1" "id:4100005,phase:2,t:none,deny,status:403,' in rules[0]
    assert "tag:'openwaf/not-fully-inspected'" in rules[0]


@pytest.mark.parametrize("text", ["", "mode: monitor"])
def test_monitor_mode_removes_the_images_msc_rule(text):
    # the image's 200005 (TX:/^MSC_/ -> deny, phase 2 before the CRS) blocks phase-1 PCRE limit hits; monitor mode
    # only logs: its PCRE flags are removed per request once the monitor flag is final (after site and label settings)
    before = gen(text)["openwaf-before.conf"].splitlines()
    rule = next(i for i, x in enumerate(before) if "id:4100007," in x)
    threshold = next(i for i, x in enumerate(before) if "id:4100002," in x)
    assert rule == threshold + 1
    assert before[rule] == (
        'SecRule TX:OPENWAF_MONITOR "@eq 1" "id:4100007,phase:1,t:none,pass,nolog,'
        'ctl:ruleRemoveTargetById=200005;TX:MSC_PCRE_LIMITS_EXCEEDED,ctl:ruleRemoveTargetById=200005;TX:MSC_PCRE_ERROR"'
    )
