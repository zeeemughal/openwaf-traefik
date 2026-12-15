# SPDX-License-Identifier: Apache-2.0
"""Shared exempt paths (network_exempt_paths): one setting for the country, Tor / VPN / datacenter and direct-IP
rules, so Let's Encrypt HTTP-01 validators (Traefik's acme-http@internal router is behind the entrypoint WAF) get
through. The skip must jump only those rule blocks, only for plain validation fetches, and path tricks must not widen
it. Same design as OpenWAF for aaPanel 1.6.1, with this repo's raw-path gate for paths that relax protection."""

import re
from urllib.parse import unquote

import pytest

from openwaf import config, exempt, generator, ruleids
from openwaf.lint import lint

CTX = generator.Context(geo_nets=lambda cc: ["192.0.2.0/24"], list_text=lambda name: "198.51.100.0/24\n")
FAMILIES = {  # family -> (id of its exempt skip, END marker, id prefixes allowed between the two)
    "direct_ip": (ruleids.DIRECT_IP[1], "OPENWAF_DIRECTIP_END", ("41001",)),
    "country": (ruleids.BLOCKS["country_exempt_paths"].id(1), "OPENWAF_COUNTRY_END", ("4105",)),
    "anon": (ruleids.BLOCKS["anon_skips"].id(1), "OPENWAF_ANON_END", ("4107",)),
}
EVERYTHING = """
mode: block
ip_block: [203.0.113.9]
url_allow: [{path: /healthz}]
access_rules: [{name: Admin, path: /wp-admin/, action: only, ips: [192.0.2.1]}]
countries: {mode: allow, list: [GB], sites: {b.example.com: {setting: own, own_mode: block, own_list: [CN]}}}
anon: {tor: block, vpn: block, datacenter: block, exempt_sites: [c.example.com]}
rate_limits: [{name: Login, path: /login, limit: 5}]
sites: {b.example.com: {mode: block}, c.example.com: {mode: block}}
"""


def before(text: str) -> str:
    files = generator.generate(config.loads(text), CTX)
    assert lint(files) == []
    return files[generator.BEFORE]


def norm_path(path: str) -> str:
    """REQUEST_FILENAME after t:urlDecodeUni,t:normalizePath."""
    decoded = unquote(path)
    segments: list[str] = []
    for segment in decoded.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    out = "/" + "/".join(segments)
    return out + "/" if decoded.endswith("/") and out != "/" else out


def test_one_setting_drives_all_three_families():
    text = before(EVERYTHING + "network_exempt_paths: [/.well-known/, /hooks/stripe]\n")
    lines = text.splitlines()
    reset, match, body = ruleids.EXEMPT
    k = next(i for i, line in enumerate(lines) if f"id:{match}," in line)
    assert lines[k].startswith(
        'SecRule REQUEST_FILENAME "@rx ^(?:\\\\/\\\\.well-known\\\\/|\\\\/hooks\\\\/stripe(?:/|$))"'
    )
    assert "t:none,t:urlDecodeUni,t:normalizePath," in lines[k] and "t:lowercase" not in lines[k]  # case-sensitive
    chain = [line.strip() for line in lines[k + 1 : k + 6]]
    assert chain[0].startswith('SecRule REQUEST_URI_RAW "!@rx ') and chain[1].startswith(
        'SecRule REQUEST_HEADERS:X-OpenWAF-Raw-Path "@streq clean"'
    )  # the raw path is clean: the gate's verdict and the inner check
    assert chain[2] == 'SecRule REQUEST_METHOD "@rx ^(?:GET|HEAD)$" "t:none,chain"'
    assert chain[3] == 'SecRule REQUEST_LINE "!@contains ?" "t:none,chain"'
    assert chain[4] == 'SecRule &REQUEST_HEADERS:Transfer-Encoding "@eq 0" "t:none,setvar:tx.openwaf_exempt=1"'
    cl = next(line for line in lines if f"id:{body}," in line)
    assert cl.startswith('SecRule REQUEST_HEADERS:Content-Length "!@rx ^0*$"') and "tx.openwaf_exempt=0" in cl
    assert text.index(f"id:{reset},") < text.index(f"id:{match},") < text.index(f"id:{body},")
    assert text.index(f"id:{body},") < text.index("OPENWAF_DIRECTIP_BEGIN")  # decided before every family
    for family, (rule_id, end, _allowed) in FAMILIES.items():
        line = next(line for line in lines if f"id:{rule_id}," in line)
        assert line == f'SecRule TX:OPENWAF_EXEMPT "@eq 1" "id:{rule_id},phase:1,t:none,pass,nolog,skipAfter:{end}"', (
            family
        )
    assert "@beginsWith /.well-known/" not in text  # nothing hard-coded any more


def test_skip_jumps_only_its_own_block():
    """Between each skip and its END marker only rules of that family: the IP block list, access rules, URL
    allowlist, rate limits and the OWASP rules are never skipped."""
    lines = before(EVERYTHING).splitlines()
    for family, (rule_id, end, allowed) in FAMILIES.items():
        start = next(i for i, line in enumerate(lines) if f"id:{rule_id}," in line)
        stop = lines.index(f"SecMarker {end}")
        between = re.findall(r"\bid:(\d+)", "\n".join(lines[start:stop]))
        assert between and all(i.startswith(allowed) for i in between), (family, between)
        begin = max(i for i, line in enumerate(lines[:start]) if line.startswith("SecMarker "))
        assert lines[begin] == "SecMarker " + end.replace("_END", "_BEGIN"), family
    text = "\n".join(lines)
    order = [
        "OPENWAF_DIRECTIP_END",
        f"id:{ruleids.BLOCKS['url_allow'].id(1)},",
        f"id:{ruleids.IP_BLOCK},",
        "OPENWAF_COUNTRY_BEGIN",
        "OPENWAF_COUNTRY_END",
        "OPENWAF_ANON_BEGIN",
        "OPENWAF_ANON_END",
        f"id:{ruleids.BLOCKS['rate_limits'].id(1)},",
    ]
    positions = [text.index(x) for x in order]
    assert positions == sorted(positions)


def test_empty_list_means_no_skip():
    text = before(EVERYTHING + "network_exempt_paths: []\n")
    assert "TX:OPENWAF_EXEMPT" not in text and "tx.openwaf_exempt" not in text
    assert "OPENWAF_DIRECTIP_END" in text and f"id:{ruleids.DIRECT_IP[3]}," in text  # the rules are still there


# raw request path (as sent) -> exempt with ["/.well-known/"]? Path tricks never widen the exemption; with the clean
# raw-path rule, every encoded / dotted / doubled spelling is checked like any other request (fail closed)
CONFUSION = [
    ("/.well-known/acme-challenge/tok", True),
    ("/.well-known/pki-validation/x.txt", True),
    ("/.well-known/../wp-login.php", False),
    ("/.well-known/%2e%2e/wp-login.php", False),
    ("/.well-known/%2E%2E/wp-login.php", False),
    ("/.well-known/.%2e/wp-login.php", False),
    ("/.well-known/./../wp-login.php", False),
    ("/.well-known%2f..%2fwp-login.php", False),  # and the engine answers 404 to %2f in a path anyway
    ("/.well-known/acme-challenge/%2e%2e/%2e%2e/wp-login.php", False),
    ("/.well-known;/../wp-login.php", False),
    ("/wp-login.php;/.well-known/", False),
    ("/.WELL-KNOWN/acme-challenge/tok", False),  # case: an exemption is never widened
    ("/.Well-Known/acme-challenge/tok", False),
    ("/.well-known", False),  # the entry is "/.well-known/" (a directory)
    ("/.well-knownx/a", False),
    ("/.well-known-x/acme-challenge/tok", False),
    ("/x/.well-known/acme-challenge/tok", False),  # anchored at the start
    ("//.well-known/acme-challenge/tok", False),  # harmless spellings fail closed too (validators send plain paths)
    ("/%2ewell-known/acme-challenge/tok", False),
    ("/.well-known/a/../acme-challenge/tok", False),
    ("/.well-known/acme-challenge/tok;a=b", False),
    ("/.well-known/..\\wp-login.php", False),
    ("/.well-known/..%5cwp-login.php", False),
    ("/.well-known/acme-challenge/a\\b", False),
]


@pytest.mark.parametrize(("raw", "want"), CONFUSION)
def test_path_confusion(raw, want):
    """The generated conditions (decoded path regex AND a clean raw path), evaluated as the engine does, agree with
    exempt.covers."""
    expression = exempt.rx(["/.well-known/"])
    engine = bool(re.match(expression, norm_path(raw), re.DOTALL)) and not re.search(generator.PATH_CONFUSION_RX, raw)
    assert engine is want, raw
    assert exempt.covers(["/.well-known/"], raw) is want
    assert exempt.applies(["/.well-known/"], "GET", raw) is want


@pytest.mark.parametrize(
    ("method", "target", "headers", "want"),
    [
        ("GET", "/.well-known/acme-challenge/tok", {}, True),
        ("HEAD", "/.well-known/acme-challenge/tok", {}, True),
        ("GET", "/.well-known/acme-challenge/tok", {"Content-Length": "0"}, True),
        ("GET", "/.well-known/webfinger?resource=acct:a@example.com", {}, False),  # narrower than before 0.1.3
        ("GET", "/.well-known/x?rest_route=/wp/v2/users", {}, False),  # a front controller would route this
        ("GET", "/.well-known/acme-challenge/tok?", {}, False),  # even an empty query
        ("POST", "/.well-known/x", {"Content-Length": "5"}, False),
        ("POST", "/.well-known/x", {}, False),
        ("PUT", "/.well-known/x", {}, False),
        ("OPTIONS", "/.well-known/x", {}, False),
        ("get", "/.well-known/x", {}, False),
        ("GET", "/.well-known/x", {"Content-Length": "12"}, False),  # a GET with a body
        ("GET", "/.well-known/x", {"Transfer-Encoding": "chunked"}, False),
    ],
)
def test_only_plain_validation_fetches_are_exempt(method, target, headers, want):
    assert exempt.applies(["/.well-known/"], method, target, headers) is want


@pytest.mark.parametrize(
    ("entry", "raw", "want"),
    [
        ("/.well-known", "/.well-known", True),
        ("/.well-known", "/.well-known/acme-challenge/tok", True),
        ("/.well-known", "/.well-knownx", False),
        ("/.well-known", "/.well-known.php", False),
        ("/hooks/stripe", "/hooks/stripe", True),
        ("/hooks/stripe", "/hooks/stripe2", False),
        ("/.well-known/acme-challenge/", "/.well-known/acme-challenge/tok", True),
        ("/.well-known/acme-challenge/", "/.well-known/pki-validation/x", False),
    ],
)
def test_segment_boundary(entry, raw, want):
    assert exempt.covers([entry], raw) is want


def test_config_validates_entries():
    assert config.loads("network_exempt_paths: [/.well-known/, ' /hooks/x ', /.well-known/]").network_exempt_paths == [
        "/.well-known/",
        "/hooks/x",
    ]
    assert config.loads("network_exempt_paths: []").network_exempt_paths == []
    for bad in ["/", "well-known", "/a b", '/a"b', "/x/../y", "/x//y", "/%2e%2e/", "/a+b", "/./a", "/a\\\\b", "/a;b"]:
        with pytest.raises(config.ConfigError):
            config.loads(f"network_exempt_paths: ['{bad}']")


def test_migration_from_country_exempt_paths():
    """0.1.2: countries.exempt_paths (country rules only). Moved, never refused; /.well-known/ kept when direct-IP
    blocking is on (it was always exempt there); refused entries dropped."""
    cfg = config.loads("countries: {mode: block, list: [GB], exempt_paths: [/hooks/, /, /a;b]}")
    assert cfg.network_exempt_paths == ["/.well-known/", "/hooks/"]
    assert "exempt_paths" not in config.dumps(cfg).replace("network_exempt_paths", "")
    assert config.loads("countries: {exempt_paths: []}").network_exempt_paths == ["/.well-known/"]
    off = config.loads("block_direct_ip: false\ncountries: {exempt_paths: []}")
    assert off.network_exempt_paths == []  # nothing was exempt before: nothing is now
    both = config.loads("network_exempt_paths: [/x/]\ncountries: {exempt_paths: [/y/]}")
    assert both.network_exempt_paths == ["/x/"]  # the new key wins
    assert config.loads("").network_exempt_paths == ["/.well-known/"]


def test_acme_warning():
    def warn(text: str) -> str | None:
        return exempt.acme_warning(config.loads(text))

    assert warn("") is None  # new install: direct-IP blocking on, /.well-known/ exempt
    assert warn("block_direct_ip: false\nnetwork_exempt_paths: []") is None  # nothing blocks
    assert warn("block_direct_ip: false\nnetwork_exempt_paths: []\nanon: {datacenter: monitor}") is None
    w = warn("block_direct_ip: false\nnetwork_exempt_paths: []\nanon: {datacenter: block}")
    assert w and "Datacenter = block" in w and "/.well-known/acme-challenge/" in w
    assert warn("block_direct_ip: false\nnetwork_exempt_paths: []\nanon: {datacenter: block, paths: [/login]}") is None
    assert (
        warn("block_direct_ip: false\nnetwork_exempt_paths: [/.well-known/acme-challenge/]\nanon: {tor: block}") is None
    )
    assert warn("block_direct_ip: false\nnetwork_exempt_paths: [/.well-known/pki-validation/]\nanon: {tor: block}")
    allowed = "network_exempt_paths: []\nanon: {tor: block}\nurl_allow: [{path: /.well-known/}]\n"
    assert warn("block_direct_ip: false\n" + allowed) is None  # the URL allowlist runs before the network rules
    w = warn(allowed)  # ... but after direct-IP blocking: IP-address certificates still fail
    assert w and w.startswith("Let's Encrypt renewals of IP-address certificates") and "direct IP blocking" in w
    w = warn("network_exempt_paths: []")
    assert w.startswith("Let's Encrypt renewals of IP-address certificates") and "Domain certificates are not" in w
    w = warn("block_direct_ip: false\nnetwork_exempt_paths: []\ncountries: {mode: allow, list: [GB]}")
    assert "country rules" in w and w.startswith("Let's Encrypt renewals will fail:")
    w = warn(
        "block_direct_ip: false\nnetwork_exempt_paths: []\n"
        "countries: {sites: {b.example.com: {setting: own, own_mode: block, own_list: [CN]}}}"
    )
    assert w and "country rules" in w  # a per-site rule counts too


def test_status_shows_the_warning(basic_config):
    from openwaf.service import Service

    with open(basic_config.config_file, "a") as f:
        f.write("network_exempt_paths: []\nblock_direct_ip: false\nanon: {datacenter: block}\n")
    service = Service(basic_config)
    service.lists.text = lambda name: "198.51.100.0/24\n"  # type: ignore[method-assign]
    warnings = service.status()["warnings"]
    assert any("Let's Encrypt renewals will fail" in w for w in warnings), warnings


def test_a_plain_string_gets_a_clear_error():
    with pytest.raises(config.ConfigError, match=r"network_exempt_paths: a list of paths"):
        config.loads("network_exempt_paths: /.well-known/")
