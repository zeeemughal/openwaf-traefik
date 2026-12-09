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
CTX = {"geo_nets": lambda cc: GEO.get(cc, []), "list_text": LISTS.get}


def full():
    return config.to_dict(config.load(os.path.join(FIX, "full.yml")))


def gen(text="", ctx=CTX):
    return generator.generate(config.to_dict(config.loads(text)), ctx)


def test_full_config_is_well_formed():
    files = generator.generate(full(), CTX)
    assert set(generator.CONF_FILES) <= set(files)
    plain = full()
    plain["custom_rules"] = ""
    assert lint(generator.generate(plain, CTX)) == []


def test_defaults_are_well_formed_and_minimal():
    files = gen()
    assert lint(files) == []
    assert set(files) == set(generator.CONF_FILES)  # no list files when no lists are used
    assert "4100110" not in files["openwaf-before.conf"]
    assert "setvar:tx.openwaf_monitor=0" in files["openwaf-before.conf"]


def test_ids_stay_in_reserved_range():
    plain = full()
    plain["custom_rules"] = ""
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
    line = [x for x in before.splitlines() if "a\\\\.example" in x and "openwaf_monitor=0" in x][0]
    # both paranoia levels: CRS 901500 rejects detection < blocking
    assert "setvar:tx.blocking_paranoia_level=3" in line and "setvar:tx.detection_paranoia_level=3" in line
    assert "setvar:tx.inbound_anomaly_score_threshold=1000000" in before
    off = [x for x in before.splitlines() if "b\\\\.example" in x][0]
    assert "allow" in off and "ctl:ruleEngine=Off" in off


def test_global_paranoia_in_config_file():
    conf = gen("paranoia: 2\ninbound_threshold: 7")["openwaf-config.conf"]
    assert "setvar:tx.blocking_paranoia_level=2" in conf and "setvar:tx.detection_paranoia_level=2" in conf
    assert "setvar:tx.inbound_anomaly_score_threshold=7" in conf


def test_monitor_does_not_soften_own_rules():
    before = gen("mode: monitor\nip_block: [203.0.113.9]")["openwaf-before.conf"]
    rule = [x for x in before.splitlines() if "id:4100110" in x][0]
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
        config.to_dict(config.loads("ip_block: [203.0.113.9]")), {"lists_path": "/x/openwaf-lists"}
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
        gen("countries: {mode: allow, list: [GB]}", ctx={})


def test_anon_without_list_is_refused():
    with pytest.raises(GenerateError, match="tor list"):
        gen("anon: {tor: block}", ctx={})


def test_anon_rules():
    files = gen("anon: {tor: block, vpn: monitor, allow_relay: false}")
    before = files["openwaf-before.conf"]
    assert "openwaf-lists/crawlers.txt" in before and "relay.txt" not in before
    tor = [x for x in before.splitlines() if "id:4107051" in x][0]
    vpn = [x for x in before.splitlines() if "id:4107052" in x][0]
    assert "deny,status:403" in tor and ",pass," in vpn
    assert files["openwaf-lists/tor.txt"] == LISTS["tor"]


def test_access_rules_put_side_effects_on_last_link():
    files = gen("access_rules: [{name: Admin, site: a.example.com, path: /admin/, action: only, ips: [192.0.2.0/24]}]")
    assert lint(files) == []
    assert "!@ipMatchFromFile" in files["openwaf-before.conf"]


def test_url_allow_ctl_on_last_link():
    files = gen("url_allow: [{path: /hook, match: exact, site: a.example.com}]")
    lines = files["openwaf-before.conf"].splitlines()
    i = [n for n, x in enumerate(lines) if "id:4102001" in x][0]
    assert "ctl:" not in lines[i] and "ctl:ruleEngine=Off" in lines[i + 1]


def test_custom_rules_go_last_in_before_file():
    files = gen('custom_rules: \'SecRule REQUEST_HEADERS:X-T "@streq a" "id:10001,phase:1,deny"\'')
    assert files["openwaf-before.conf"].rstrip().endswith('"id:10001,phase:1,deny"')


def test_hostile_values_are_escaped():
    d = config.to_dict(config.loads("access_rules: [{name: Admin, ips: [192.0.2.1]}]"))
    d["url_allow"] = [{"path": "/a\"b'c", "match": "prefix", "site": ""}]  # validation would reject; still escaped
    assert lint(generator.generate(d, CTX)) == []


def test_site_modes_map():
    from openwaf import sites

    m = sites.site_modes(full())
    assert m["global"] == "block" and m["hosts"]["second.example.com"] == "monitor"
    assert m["hosts"]["www.app.example.com"] == "block" and m["thresholds"]["*.wild.example.com"] == 10
