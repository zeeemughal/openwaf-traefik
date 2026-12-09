# SPDX-License-Identifier: Apache-2.0
from openwaf import config, countries


def cfg(text):
    return config.loads(text)


def test_default_follows_global():
    c = cfg("countries: {mode: block, list: [XA, XB]}")
    assert countries.effective(c, "a.example.com") == {
        "mode": "block",
        "list": ["XA", "XB"],
        "source": "global",
        "stale": False,
    }


def test_off_and_own():
    c = cfg(
        "countries: {mode: block, list: [XA], sites: {a.example.com: {setting: 'off'},"
        " b.example.com: {setting: own, own_mode: allow, own_list: [XC]}, c.example.com: {setting: own}}}"
    )
    assert countries.effective(c, "a.example.com")["mode"] == "off"
    assert countries.effective(c, "b.example.com") == {
        "mode": "allow",
        "list": ["XC"],
        "source": "site",
        "stale": False,
    }
    assert countries.effective(c, "c.example.com")["mode"] == "off"  # own rule without codes = no rule


def test_changes_add_and_remove():
    c = cfg(
        "countries: {mode: block, list: [XA, XB], sites: {a.example.com: {setting: changes, add: [XC], remove: [XA]}}}"
    )
    assert countries.effective(c, "a.example.com") == {
        "mode": "block",
        "list": ["XB", "XC"],
        "source": "site",
        "stale": False,
    }
    assert set(countries.site_overrides(c, ["a.example.com", "b.example.com"])) == {"a.example.com"}


def test_changes_go_stale_when_the_global_mode_flips():
    c = cfg(
        "countries: {mode: allow, list: [XA], sites: {a.example.com: {setting: changes, base_mode: block, add: [XC]}}}"
    )
    rule = countries.effective(c, "a.example.com")
    assert rule["stale"] is True and rule["mode"] == "allow" and rule["list"] == ["XA"]


def test_changes_with_global_off_use_block_and_empty_result_is_off():
    c = cfg("countries: {sites: {a.example.com: {setting: changes, add: [XC]}, b.example.com: {setting: changes}}}")
    assert countries.effective(c, "a.example.com") == {
        "mode": "block",
        "list": ["XC"],
        "source": "site",
        "stale": False,
    }
    assert countries.effective(c, "b.example.com")["mode"] == "off"
