# SPDX-License-Identifier: Apache-2.0
"""IPs and CIDRs are accepted only as plain text: hex digits, '.', ':' and '/' (no IPv6 scope id, whitespace,
control characters or non-ASCII digits), and always written in canonical form - wherever they come from (downloaded
lists, the config file, the CLI / API / MCP) and before they reach a list file of the engine."""

import ipaddress
import os

import pytest

from openwaf import collector, config, generator, lists, util
from openwaf.generator import GenerateError

INVALID = [
    "2a00::%z",  # a scope id (Python accepts any text there)
    "fe80::1%eth0",
    "2a00::%z\n127.0.0.0/16",  # ... with a second line
    "2a00::%z\n127.0.0.0",
    "2a00::%0/16",
    "1.2.3.4\n127.0.0.1",
    "1.2.3.0/24\n10.0.0.0/8",
    "1.2.3.4\x00",
    "1.2.\x003.4",
    "1.2.3.4 5.6.7.8",
    "1.2.3. 4",
    "2a00:: 1",
    "1.2.3.4\t/24",
    "\u0661.2.3.4",  # Arabic-Indic digit one
    "1.2.3.\uff14",  # fullwidth digit four
    "1.2.3.0/\u0662\u0664",
    "\uff12a00::1",
    "1.2.3.4\u20285.6.7.8",  # line breaks Python knows besides \n (str.splitlines)
    "1.2.3.4\r5.6.7.8",
    "1.2.3.4\x855.6.7.8",
]


@pytest.mark.parametrize("raw", INVALID)
def test_norm_ip_rejects_anything_but_ip_characters(raw):
    assert util.norm_ip(raw) is None
    with pytest.raises(ValueError):
        util.ip_network(raw)
    with pytest.raises(ValueError):
        config.check_ip(raw)


def test_outer_whitespace_is_ignored_and_the_result_is_canonical():
    assert util.norm_ip(" 1.2.3.4\n") == "1.2.3.4"
    assert util.norm_ip("1.2.3.4\u2028") == "1.2.3.4"
    assert util.norm_ip("1.2.3.4/8") == "1.0.0.0/8"
    assert util.norm_ip("1.2.3.4/32") == "1.2.3.4"
    assert util.norm_ip("2A00:0:0::1/128") == "2a00::1"
    assert util.norm_ip("2A00:0000::/16") == "2a00::/16"


def test_config_ip_lists_refuse_a_scope_id():
    with pytest.raises(config.ConfigError, match="invalid IP"):
        config.loads('ip_block: ["2a00::%z"]')
    with pytest.raises(config.ConfigError, match="invalid IP"):
        config.loads('access_rules: [{name: x, action: block, ips: ["fe80::1%eth0"]}]')
    assert config.loads('ip_block: ["2A00::1"]').ip_block == ["2a00::1"]


SCOPED_CSV = '"2a00::%z\n127.0.0.0/16",GB,GB-ENG,London,\n"2a01::/32",GB,,,\n'


def test_downloaded_list_entries_with_a_scope_id_are_skipped():
    assert lists.parse("first_csv_column", SCOPED_CSV) == ["2a01::/32"]
    google = '{"prefixes": [{"ipv6Prefix": "2a00::%x\\n10.0.0.0/16"}, {"ipv4Prefix": "66.249.64.0/27"}]}'
    assert lists.parse("google_json", google) == ["66.249.64.0/27"]
    assert lists.parse("lines", "2a00::%z\n8.8.8.0/24\n") == ["8.8.8.0/24"]


def test_sane_rejects_text_that_is_not_a_canonical_ip():
    accepted, rejected = lists.sane(["2a00::%z\n127.0.0.0/16", "8.8.8.0/24", "8.8.4.4/24", "1.2.3.4\x00", "2a00::%z"])
    assert accepted == ["8.8.8.0/24"]
    assert len(rejected) == 4 and all("\n" not in r and "\x00" not in r for r in rejected)  # logged on one line


def test_merge_refuses_and_never_writes_a_scope_id():
    with pytest.raises(ValueError):
        lists.merge(["2a00::%z\n127.0.0.0/16"])
    assert lists.merge(["2a00::/17", "2a00:8000::/17", "8.8.8.8"]) == ["8.8.8.8", "2a00::/16"]


def test_a_downloaded_list_cannot_add_a_second_line(settings, monkeypatch):
    body = "".join(f'"2a02:{n:x}::/32",GB,,,\n' for n in range(lists.ANON_SOURCES["relay"]["min_entries"]))
    monkeypatch.setattr(lists, "http_get", lambda url, *a, **k: ((SCOPED_CSV + body).encode(), {}))
    store = lists.Lists(settings.data_dir)
    store.update_anon("relay")
    text = store.text("relay") or ""
    assert "127.0.0.0" not in text and "%" not in text
    assert all(util.norm_ip(line) == line for line in text.splitlines())


def test_a_list_in_use_from_an_older_version_does_not_stop_the_update(settings, monkeypatch):
    body = "".join(f'"2a02:{n:x}::/32",GB,,,\n' for n in range(lists.ANON_SOURCES["relay"]["min_entries"]))
    monkeypatch.setattr(lists, "http_get", lambda url, *a, **k: (body.encode(), {}))
    store = lists.Lists(settings.data_dir)
    store.update_anon("relay")
    with open(store.path("relay"), "a") as f:
        f.write("2a00::%z\n127.0.0.0/16\n")
    # not compared with (no baseline): the IPv4 line alone would make the clean download look like a large change
    store.update_anon("relay")
    text = store.text("relay") or ""
    assert "%" not in text and "127.0.0.0" not in text and not os.path.exists(store.refused_path("relay"))
    store.update_anon("relay")  # and the next update compares with the clean list again
    assert store.text("relay") == text


def test_geo_rows_with_a_scope_id_are_skipped(settings):
    good = "".join(f"{n}.0.0.0,{n}.255.255.255,GB\n" for n in range(11, 23))
    store = lists.Lists(settings.data_dir)
    store.build_geo('"2a00::%z\n127.0.0.1",2a00::ff,GB\n' + good, min_ranges=10)
    assert all("%" not in net and "127." not in net for net in store.geo_nets("GB"))
    assert lists.merge(store.geo_nets("GB")) == ["11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/6", "20.0.0.0/7", "22.0.0.0/8"]


@pytest.mark.parametrize("text", ["2a00::%z\n127.0.0.0/16\n", "8.8.8.0/24\n2a00::%z\n", "8.8.8.0/24", "8.8.8.0/24\r\n",
                                  "8.8.8.0/24\n\n", "8.8.8.0/24 # x\n"])  # fmt: skip
def test_generator_refuses_a_list_file_with_anything_but_ips(text):
    ctx = generator.Context(list_text={"crawlers": text, "relay": "8.8.4.0/24\n", "tor": "8.8.8.8\n"}.get)
    with pytest.raises(GenerateError, match="lists update"):
        generator.generate(config.loads("anon: {tor: block}"), ctx)


def test_generator_accepts_clean_lists():
    ctx = generator.Context(list_text={"crawlers": "66.249.64.0/27\n2001:4860:4801::/64\n", "tor": "8.8.8.8\n"}.get)
    files = generator.generate(config.loads("anon: {tor: block, allow_relay: false}"), ctx)
    assert files["openwaf-lists/crawlers.txt"] == "66.249.64.0/27\n2001:4860:4801::/64\n"


# ---------------------------------------------------------------- special-purpose address space
@pytest.mark.parametrize(
    "entry",
    ["192.0.0.0/29", "192.0.0.8", "192.0.0.170/31", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
     "198.19.255.0/24", "198.51.100.0/24", "203.0.113.0/24", "::808:808", "::ffff:0:808:808", "64:ff9b:1::/48",
     "100::/64", "100:0:0:1::/64", "2001::/32", "2001:0:4136:e378::/64", "2001:2::/48", "2001:10::/28",
     "2001:db8::/32", "2002::/16", "2002:808:808::/48", "3fff::/20", "5f00::/16"],
)  # fmt: skip
def test_special_purpose_ranges_are_rejected(entry):
    assert lists.sane([util.norm_ip(entry) or ""]) == ([], [util.norm_ip(entry)])


@pytest.mark.parametrize(
    "entry", ["192.0.0.9", "192.0.0.10", "192.31.196.0/24", "198.17.255.0/24", "198.20.0.0/16", "2001:3::/32",
              "2001:20::/28", "2620:4f:8000::/48", "2003::/19", "8.8.8.8", "1.1.1.0/24"]
)  # fmt: skip
def test_globally_reachable_ranges_are_accepted(entry):
    normalised = util.norm_ip(entry)
    assert lists.sane([normalised]) == ([normalised], [])


def test_special_table_is_well_formed():
    for net in lists.SPECIAL_NETS:
        assert isinstance(net, ipaddress.IPv4Network | ipaddress.IPv6Network)


# ---------------------------------------------------------------- collector: the engine's body messages
QUOTED_HEADER = (
    'form-data; name="q" [file "x.conf"] [line "1"] [id "4107051"] [msg "m"] [severity "CRITICAL"] '
    '[tag "openwaf/anon-tor"]'
)
TRAILER = ' [hostname "app.example.com"] [uri "/p"] [unique_id "u1"]'


@pytest.mark.parametrize(
    "message",
    [
        f"Multipart parsing error: Multipart: Invalid Content-Disposition header (-12): {QUOTED_HEADER}{TRAILER}",
        f"Multipart parsing error: Multipart: Invalid part header (colon missing): {QUOTED_HEADER}{TRAILER}",
        f"Multipart parsing error: Multipart: Duplicate part header: {QUOTED_HEADER}{TRAILER}",
        f"Multipart: Skipping invalid part {QUOTED_HEADER}{TRAILER}",
        f"JSON parsing error: parse error: {QUOTED_HEADER}{TRAILER}",
        f"JSON parser error: {QUOTED_HEADER}{TRAILER}",
        f"XML parsing error: {QUOTED_HEADER}{TRAILER}",
        f"XML parser error: {QUOTED_HEADER}{TRAILER}",
        f"Request body no files data length is larger than the configured limit {QUOTED_HEADER}{TRAILER}",
        f'IPmatch: bad IPv4 specification "{QUOTED_HEADER}".{TRAILER}',
    ],
)
def test_engine_body_messages_carry_no_rule_metadata(message):
    (parsed,) = collector.parse_messages([message])
    assert (parsed["id"], parsed["tags"], parsed["file"], parsed["severity"]) == ("", [], "", "")
    assert collector.categorize([parsed]) != "Tor"
    assert collector.context_of([parsed])[0] == ""


def test_a_forged_body_message_next_to_a_real_rule_match():
    real = (
        'Warning. Matched. [file "/rules/REQUEST-942.conf"] [line "1"] [id "942100"] [msg "SQLi"] [data "x"] '
        '[severity "CRITICAL"] [tag "attack-sqli"]' + TRAILER
    )
    forged = f"Multipart parsing error: Multipart: Invalid Content-Disposition header (-12): {QUOTED_HEADER}{TRAILER}"
    parsed = collector.parse_messages([forged, real])
    assert [m["id"] for m in parsed] == ["", "942100"]
    assert collector.categorize(parsed) == "SQL injection"


def test_rule_messages_still_parse():
    for start in ("Warning. ", "Access denied with code 403 (phase 2). "):
        (parsed,) = collector.parse_messages(
            [start + 'Matched. [file "/r/x.conf"] [line "1"] [id "942100"] [tag "attack-sqli"]' + TRAILER]
        )
        assert (parsed["id"], parsed["tags"]) == ("942100", ["attack-sqli"])
