# SPDX-License-Identifier: Apache-2.0
"""Review finding A2: Traefik routes `Host: app.example.com.` (trailing dot) to the same router as
`app.example.com`; every per-site rule must still apply. The generator normalises the Host header once into
TX:openwaf_host (lower-case, no port, no trailing dot) and matches all site rules against it."""

import re

import pytest

from openwaf import config, generator


def modsec_rx(rule_line):
    """The @rx argument of a generated rule, unescaped like Apache's substring_conf (only \\\\ and \\" are escapes)."""
    arg = re.search(r'"@rx ((?:[^"\\]|\\.)*)"', rule_line).group(1)
    return re.sub(r'\\([\\"])', r"\1", arg)


def effective_host(before, raw_host):
    """Emulate the generated rules: the value the site rules are matched against for a raw Host header."""
    line = next(x for x in before.splitlines() if "id:4100004," in x)
    m = re.match(modsec_rx(line), raw_host.lower())
    return m.group(1) if m else None


def site_rule(before, rid):
    return next(x for x in before.splitlines() if f"id:{rid}," in x)


@pytest.mark.parametrize(
    "raw",
    ["app.example.com", "APP.example.com.", "app.example.com.:443", "app.example.com:8443", "www.app.example.com."],
)
def test_trailing_dot_and_port_still_match_the_site(raw):
    before = generator.generate(
        config.loads("mode: monitor\nsites: {app.example.com: {mode: block, aliases: [www.app.example.com]}}")
    )["openwaf-before.conf"]
    rule = site_rule(before, 4101501)
    assert "TX:openwaf_host" in rule and "REQUEST_HEADERS:Host" not in rule
    host = effective_host(before, raw)
    assert host and re.match(modsec_rx(rule), host), (raw, host)


def test_normaliser_runs_first_and_other_hosts_do_not_match():
    before = generator.generate(config.loads("ip_allow: [192.0.2.1]\nsites: {app.example.com: {mode: block}}"))[
        "openwaf-before.conf"
    ]
    rules = [x for x in before.splitlines() if x.startswith("SecRule") or x.startswith("SecAction")]
    masking = next(i for i, x in enumerate(rules) if "id:4108005," in x)  # generator.engine_auth_rules come first
    assert "id:4100004," in rules[masking + 1]  # (no key in this test: no key-flag rule)
    rule = site_rule(before, 4101501)
    for raw in ("evilapp.example.com.", "app.example.com.evil.test", "app.example.com..x"):
        host = effective_host(before, raw)
        assert not (host and re.match(modsec_rx(rule), host)), raw


def test_all_site_scoped_rules_use_the_normalised_host():
    text = (
        "sites: {a.example.com: {mode: 'off'}, b.example.com: {mode: monitor}}\n"
        "access_rules: [{name: x, site: a.example.com, ips: [192.0.2.1]}]\n"
        "url_allow: [{path: /h, site: a.example.com}]\n"
        "exclusions: [{rules: [942100], site: a.example.com}]\n"
        "anon: {tor: block, exempt_sites: [a.example.com]}\n"
        "countries: {mode: block, list: [XA], sites: {b.example.com: {setting: 'off'}}}\n"
    )
    files = generator.generate(
        config.loads(text),
        generator.Context(geo_nets=lambda cc: ["192.0.2.0/24"], list_text=lambda n: "192.0.2.1\n"),
    )
    before = files["openwaf-before.conf"]
    assert before.count("TX:openwaf_host") >= 7
    assert before.count("REQUEST_HEADERS:Host") == 3  # the normaliser + the 2 direct-IP rules
