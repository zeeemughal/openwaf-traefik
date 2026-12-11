# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

import pytest

from openwaf import config
from openwaf.config import ConfigError


def test_defaults_are_safe():
    c = config.Config()
    assert c.mode == "block" and c.paranoia == 1 and c.inbound_threshold == 5 and c.block_direct_ip
    assert c.countries.mode == "off" and c.anon.tor == "off"


def test_yaml_off_and_detect_alias():
    c = config.loads(
        "mode: detect\nsites:\n  App.Example.com:\n    mode: off\nanon: {tor: off, vpn: block}\n"
        "countries: {mode: off}\n"
    )
    assert c.mode == "monitor"
    assert c.sites["app.example.com"].mode == "off"  # YAML 1.1 reads `off` as false; host lower-cased
    assert c.anon.tor == "off" and c.anon.vpn == "block"


def test_round_trip(tmp_path):
    c = config.loads(
        "ip_block: ['203.0.113.9/32', {ip: 2001:db8::/32}]\nexclusions: [{rules: '942100, 941100-941999'}]\n"
    )
    assert c.ip_block == ["203.0.113.9", "2001:db8::/32"]
    assert c.exclusions[0].rules == ["942100", "941100-941999"]
    p = str(tmp_path / "x.yml")
    config.save(c, p)
    assert config.load(p) == c
    assert "'off'" in Path(p).read_text()  # dumped so that YAML reads it back as a string


@pytest.mark.parametrize(
    "text,needle",
    [
        ("mode: blok", "mode"),
        ("paranoia: 7", "paranoia"),
        ("sites: {'bad host!': {}}", "invalid host"),
        ("ip_allow: [999.1.1.1]", "invalid IP"),
        ("unknown_key: 1", "unknown_key"),
        ("url_allow: [{path: 'no-slash'}]", "must start with /"),
        ("url_allow: [{path: '([', match: regex}]", "regular expression"),
        ("exclusions: [{rules: [abc]}]", "invalid rule"),
        ("exclusions: [{rules: [1], target: 'BAD:x'}]", "invalid target"),
        ("countries: {mode: block}", "country list is empty"),
        ("countries: {mode: block, list: [GBR]}", "country code"),
        ("access_rules: [{name: x, ips: []}]", "at least one IP"),
        ("sites: {a.example.com: {aliases: [b.example.com]}, b.example.com: {}}", "more than one site"),
        ("custom_rules: 'Include /etc/passwd'", "not allowed"),
        ("custom_rules: 'LoadModule x y'", "not allowed"),
        ('custom_rules: \'SecRule ARGS "@rx x" "id:942100,deny"\'', "reserved"),
        ('custom_rules: \'SecRule ARGS "@rx x" "id:5,pass,exec:/bin/sh"\'', "exec"),
        ('custom_rules: \'SecRule ARGS "@inspectFile /x.lua" "id:5,pass"\'', "inspectFile"),
        ("custom_rules: 'SecAuditLog /tmp/x'", "not allowed"),
        ('custom_rules: \'SecRule ARGS "@pmf /etc/x" "id:5,pass"\'', "@pmf"),
        ('custom_rules: \'SecRule REMOTE_ADDR "@ipMatchF /etc/x" "id:5,pass"\'', "@ipMatchF"),
        ('custom_rules: \'SecRule ARGS "@pmFromFile x.data" "id:5,pass"\'', "FromFile"),
        ("[1, 2]", "mapping"),
        ("mode: [", "YAML syntax"),
    ],
)
def test_invalid_configs_have_clear_errors(text, needle):
    with pytest.raises(ConfigError) as e:
        config.loads(text)
    assert needle in str(e.value)


def test_error_paths_name_the_field():
    with pytest.raises(ConfigError) as e:
        config.loads("sites:\n  app.example.com: {mode: nope}\n")
    assert str(e.value).startswith("sites.app.example.com.mode:")


def test_custom_rules_continuation_lines_refused():
    with pytest.raises(config.ConfigError, match="continuation line"):
        config.loads('custom_rules: |\n  SecRule ARGS "@rx x" \\\n      "id:10001,phase:2,deny"\n')


def test_missing_file_means_defaults(tmp_path):
    assert config.load(str(tmp_path / "nope.yml")) == config.Config()


# review PR #10, findings 7 and 8: `$` matched before a trailing newline and `\d` matched non-ASCII digits, so
# values that break or silently disable generated ModSecurity directives passed validation. (Rule refs and hosts are
# stripped / split on whitespace before they are checked, so a trailing newline never reached them.)
ARABIC_942100 = "\u0669\u0664\u0662\u0661\u0660\u0660"


@pytest.mark.parametrize(
    "data",
    [
        {"rate_limits": [{"name": "abc\n", "limit": 5}]},
        {"access_rules": [{"name": "abc\n", "ips": ["192.0.2.1"]}]},
        {"labels": {"exclude_rules": [ARABIC_942100]}},
        {"exclusions": [{"rules": [ARABIC_942100]}]},
        {"exclusions": [{"rules": ["942100"], "target": "ARGS:x\n"}]},
        {"url_allow": [{"path": "/ok\n"}]},
    ],
)
def test_validation_is_ascii_and_anchored_at_the_very_end(data):
    with pytest.raises(ConfigError):
        config.parse(data)


# review of #13 (2), nit: custom rules must not open the rate limits' collections
@pytest.mark.parametrize(
    "rule",
    [
        'SecAction "id:10010,phase:1,pass,nolog,initcol:resource=%{REMOTE_ADDR}"',
        'SecAction "id:10010,phase:1,pass,nolog,initcol: Session=x"',
        'SecAction "id:10010,phase:1,pass,nolog,setsid:%{REQUEST_COOKIES.s}"',
        'SecAction "id:10010,phase:1,pass,nolog,setuid:%{ARGS.u}"',
    ],
)
def test_custom_rules_cannot_open_the_rate_limit_collections(rule):
    with pytest.raises(ConfigError, match="not allowed"):
        config.parse({"custom_rules": rule})
    config.parse({"custom_rules": 'SecAction "id:10011,phase:1,pass,nolog,initcol:global=global"'})  # others fine


def test_an_invalid_key_file_is_logged_once(tmp_path, caplog):
    from openwaf import enginekey

    path = tmp_path / "engine-key"
    path.write_text("short\n")
    for _ in range(3):
        assert enginekey.read(str(path)) == ""
    assert caplog.text.count("engine key") == 1


# review of #15, L4: quoted forms, setrsc, writes to the collections, and OpenWAF's own rule ids
@pytest.mark.parametrize(
    "rule",
    [
        "SecAction \"id:10010,phase:1,pass,nolog,initcol:'resource=x'\"",
        'SecAction "id:10010,phase:1,pass,nolog,setrsc:x"',
        'SecAction "id:10010,phase:1,pass,nolog,setvar:resource.foo=0"',
        "SecAction \"id:10010,phase:1,pass,nolog,setvar:'session.x=1'\"",
        'SecAction "id:10010,phase:1,pass,nolog,setvar:!user.x"',
        'SecAction "id:10010,phase:1,pass,nolog,expirevar:resource.rl428821=1"',
        "SecRuleRemoveById 4104004",
        "SecRuleRemoveById 900000-4199999",
        'SecRuleUpdateActionById 4104013 "pass"',
        'SecRuleUpdateTargetById 4106005 "!REMOTE_ADDR"',
    ],
)
def test_custom_rules_cannot_touch_openwaf_rules_or_counters(rule):
    with pytest.raises(ConfigError, match=r"not allowed|OpenWAF.s own rules"):
        config.parse({"custom_rules": rule})


def test_custom_rules_may_still_tune_crs_and_their_own_variables():
    rules = (
        "SecRuleRemoveById 942100 920350-920359\n"
        'SecAction "id:10012,phase:1,pass,nolog,setvar:tx.my_flag=1,setvar:ip.mine=1"\n'
        'SecRuleUpdateTargetById 942100 "!ARGS:comment"\n'
    )
    config.parse({"custom_rules": rules})
