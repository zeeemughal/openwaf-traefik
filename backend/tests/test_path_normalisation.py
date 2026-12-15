# SPDX-License-Identifier: Apache-2.0
"""Review finding A3: path-scoped rules must see the path the application sees. Traefik/Go decode and clean the
path (`/%61dmin/`, `//admin/`, `/admin/../admin/` all reach the app as `/admin/`), so REQUEST_FILENAME is URL-decoded
and normalised before matching. Deny rules (access rules, anonymous-network path scope) also match case-insensitively;
rules that only relax protection (URL allowlist, exclusions, country exemptions) do not."""

from openwaf import config, generator

DECODE = "t:urlDecodeUni,t:normalizePath"


def gen(text):
    return generator.generate(
        config.loads(text),
        generator.Context(geo_nets=lambda cc: ["192.0.2.0/24"], list_text=lambda n: "192.0.2.1\n"),
    )["openwaf-before.conf"]


def line_with(before, needle):
    return next(x for x in before.splitlines() if needle in x)


def test_access_rule_path_is_decoded_normalised_and_case_insensitive():
    before = gen(
        "access_rules: [{name: x, path: /Admin/, action: only, ips: [192.0.2.1]},"
        " {name: y, path: '^/API/v[0-9]+/', match: regex, action: block, ips: [192.0.2.2]}]"
    )
    prefix = line_with(before, "@beginsWith /admin/")  # configured value lower-cased too
    assert DECODE in prefix and "t:lowercase" in prefix
    rx = line_with(before, "@rx (?i)^/API/v[0-9]+/")  # regex: case-insensitive flag, value untouched
    assert DECODE in rx and "t:lowercase" in rx


def test_relaxing_rules_are_decoded_but_keep_case():
    before = gen(
        "url_allow: [{path: /Hook, match: exact}]\nexclusions: [{rules: [942100], path: /Search}]\n"
        "countries: {mode: block, list: [XA]}\nnetwork_exempt_paths: [/.Well-known/]"
    )
    for needle in ("@streq /Hook", "@beginsWith /Search", "Well-known"):
        line = line_with(before, needle)
        assert DECODE in line and "t:lowercase" not in line, needle


def test_anon_path_scope_is_case_insensitive():
    before = gen("anon: {tor: block, paths: [/Login]}")
    line = line_with(before, "id:4107002")  # 4107001: the exempt-path skip
    assert DECODE in line and "t:lowercase" in line and "\\\\/login" in line
