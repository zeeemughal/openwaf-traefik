# SPDX-License-Identifier: Apache-2.0
"""Request body limits (openwaf.yml `limits:`, per site, per path): config validation, the engine ceilings in
openwaf-config.conf, the generated phase-1/2 rules, path matching that a raised limit never applies to a confusable
path, site isolation, monitor mode, the collector's categories, and every interface (service, CLI, REST, MCP)."""

import posixpath
import re
import urllib.parse
from pathlib import Path

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from openwaf import audit, cli, collector, config, generator, mcp_server, ruleids
from openwaf.api import create_app
from openwaf.config import ConfigError
from openwaf.lint import lint
from openwaf.service import OpError, Service

TOKEN = "test-token-0123456789abcdef"
H = {"Authorization": f"Bearer {TOKEN}"}


def gen(text: str = "") -> dict[str, str]:
    return generator.generate(config.loads(text))


def rules(text: str, rule_id: int) -> str:
    """The rule (with its chained links) that has this id."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if f"id:{rule_id}," in line)
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if not line.startswith("    SecRule"):
            break
        out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------- defaults = 0.1.0 behaviour
def test_defaults_keep_the_image_limits():
    cfg = config.Config()
    assert (cfg.limits.body_bytes, cfg.limits.args) == (131072, 1000)
    files = gen()
    conf = files["openwaf-config.conf"]
    assert "SecRequestBodyNoFilesLimit 131072\n" in conf and "SecArgumentsLimit 1000\n" in conf
    assert "SecRuleRemoveById 200007\n" in conf
    directives = [line.split()[0] for line in conf.splitlines() if line and not line.startswith("#")]
    assert directives == ["SecAction", "SecRequestBodyNoFilesLimit", "SecArgumentsLimit", "SecRuleRemoveById"]
    before = files["openwaf-before.conf"]
    assert "setvar:tx.openwaf_body_limit=131072,setvar:tx.openwaf_args_limit=1000" in before
    assert not lint(files)


def test_dumped_config_round_trips_with_limits():
    cfg = config.loads("limits: {body_bytes: 65536, args: 200}\nsites: {a.example.com: {limits: {args: 50}}}")
    again = config.loads(config.dumps(cfg))
    assert again == cfg and again.sites["a.example.com"].limits.args == 50


# ---------------------------------------------------------------- validation
@pytest.mark.parametrize(
    "text,error",
    [
        ("limits: {body_bytes: 1048577}", "limits.body_bytes"),
        ("limits: {body_bytes: 1000}", "limits.body_bytes"),
        ("limits: {args: 5001}", "limits.args"),
        ("limits: {args: 0}", "limits.args"),
        ("limits: {body_bytes: '128k'}", "limits.body_bytes"),
        ("limits: {files: 1}", "limits.files"),
        ("sites: {a.example.com: {limits: {body_bytes: 2097152}}}", "1 MiB is the most"),
        ("sites: {a.example.com: {limits: {body_bytes: 100}}}", "body_bytes must be 0"),
        ("sites: {a.example.com: {limits: {args: 9999}}}", "args must be 0"),
        ("sites: {a.example.com: {limits: {body_bytes: -1}}}", "greater than or equal to 0"),
        ("sites: {a.example.com: {limits: {paths: [{path: /x}]}}}", "needs body_bytes or args"),
        ("sites: {a.example.com: {limits: {paths: [{path: 'x', args: 5}]}}}", "must start with /"),
        ("sites: {a.example.com: {limits: {paths: [{path: '/a b', args: 5}]}}}", "invalid path"),
        ("sites: {a.example.com: {limits: {paths: [{path: '(', match: regex, args: 5}]}}}", "regular expression"),
        ('sites: {a.example.com: {limits: {paths: [{path: /x, args: 5, comment: "a\\nb"}]}}}', "one line"),
    ],
)
def test_invalid_limits_are_refused(text, error):
    with pytest.raises(ConfigError, match=re.escape(error)):
        config.loads(text)


def test_path_limits_are_counted_against_the_id_block():
    limit = ruleids.LIMITS["limit_paths"]
    paths = [{"path": f"/p{i}", "args": 10} for i in range(limit)]
    config.parse({"sites": {"a.example.com": {"limits": {"paths": paths}}}})
    over = {"a.example.com": {"limits": {"paths": paths}}, "b.example.com": {"limits": {"paths": paths[:1]}}}
    with pytest.raises(ConfigError, match=f"at most {limit}"):
        config.parse({"sites": over})


# ---------------------------------------------------------------- ceilings
def test_ceilings_follow_the_highest_limit_and_never_go_below_the_image():
    assert generator.ceilings(config.loads("limits: {body_bytes: 4096, args: 10}")) == (131072, 1000)
    cfg = config.loads(
        "sites:\n"
        "  a.example.com: {limits: {args: 1500, paths: [{path: /up, body_bytes: 524288}]}}\n"
        "  b.example.com: {limits: {body_bytes: 262144}}\n"
    )
    assert generator.ceilings(cfg) == (524288, 1500)
    conf = generator.generate(cfg)["openwaf-config.conf"]
    assert "SecRequestBodyNoFilesLimit 524288\n" in conf and "SecArgumentsLimit 1500\n" in conf
    top = config.loads("limits: {body_bytes: 1048576, args: 5000}")
    assert generator.ceilings(top) == (1048576, 5000)  # the hard caps of this version


# ---------------------------------------------------------------- generated rules
TWO_SITES = """
mode: block
sites:
  a.example.com:
    limits:
      args: 500
      paths:
        - {path: /upload, body_bytes: 262144}
        - {path: /small, body_bytes: 4096, args: 10}
  b.example.com: {mode: monitor}
"""


def test_site_and_path_rules_are_scoped_to_the_site():
    before = gen(TWO_SITES)["openwaf-before.conf"]
    site = rules(before, ruleids.BLOCKS["limit_sites"].id(1))
    assert r"@rx ^(?:a\\.example\\.com)$" in site and "setvar:tx.openwaf_args_limit=500" in site
    for n in (1, 2):
        for offset in (0, 1):
            rule_id = ruleids.BLOCKS["limit_paths"].id(n) + offset
            if f"id:{rule_id}," in before:
                assert r'TX:openwaf_host "@rx ^(?:a\\.example\\.com)$"' in rules(before, rule_id)
    assert "b\\\\.example\\\\.com" not in before.split(CUT)[1].split("SecRule TX:OPENWAF_MONITOR")[0]


CUT = f"id:{ruleids.LIMIT_DEFAULTS},"


@pytest.mark.parametrize(
    "path,lowered",
    [("/contact", True), ("/Contact", True), ("/contact/", True), ("/contact;x", True), ("/contact/;x", True),
     ("/contacts", False), ("/contact/x", False), ("/x/contact", False)],
)  # fmt: skip
def test_an_exact_lowering_covers_slash_and_path_parameters(path, lowered):
    var, op, transforms = generator.loose_path_cond(config.PathLimit(path="/Contact", match="exact", body_bytes=2048))
    assert var == "REQUEST_FILENAME" and transforms.endswith("t:lowercase")
    rx = op.split(" ", 1)[1].replace("\\\\", "\\")
    assert bool(re.search(rx, path.lower())) is lowered


def test_a_raise_matches_strictly_a_lowering_loosely():
    before = gen(TWO_SITES)["openwaf-before.conf"]
    up = rules(before, ruleids.BLOCKS["limit_paths"].id(1))
    assert "setvar:tx.openwaf_body_limit=262144" in up
    assert r'"@rx ^\\/upload(?:/|$)" "t:none,t:urlDecodeUni,t:normalizePath,chain"' in up  # case-sensitive
    assert f'SecRule REQUEST_URI_RAW "!@rx {generator.esc(generator.PATH_CONFUSION_RX)}" "t:none,' in up
    assert 'SecRule REQUEST_HEADERS:X-OpenWAF-Raw-Path "@streq clean" "t:none,setvar:' in up
    small = rules(before, ruleids.BLOCKS["limit_paths"].id(2))
    assert '"@beginsWith /small" "t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,' in small
    assert "PATH_CONFUSION" not in small and "!@rx" not in small
    # an args-only raise on the same rule as a body lowering: each limit decides for itself
    mixed = gen("sites: {a.example.com: {limits: {paths: [{path: /m, body_bytes: 2048, args: 3000}]}}}")
    text = mixed["openwaf-before.conf"]
    base = ruleids.BLOCKS["limit_paths"].id(1)
    assert "t:lowercase" in rules(text, base) and "!@rx" not in rules(text, base)
    assert "!@rx" in rules(text, base + 1) and "t:lowercase" not in rules(text, base + 1)


def test_raises_come_first_so_a_lowering_wins():
    text = gen(
        "sites:\n  a.example.com:\n    limits:\n      paths:\n"
        "        - {path: /x/small, body_bytes: 2048}\n"
        "        - {path: /x/, body_bytes: 600000}\n"
        "        - {path: /x/big, body_bytes: 900000}\n"
        "        - {path: /x/tiny, body_bytes: 1024}\n"
    )["openwaf-before.conf"]
    order = [int(m) for m in re.findall(r"tx\.openwaf_body_limit=(\d+)", text.split(CUT)[1])][1:]  # [0]: global
    assert order == [600000, 900000, 2048, 1024]


def test_regex_and_exact_paths_are_anchored_when_raising():
    text = gen(
        "sites: {a.example.com: {limits: {paths: ["
        "{path: '/wp-json/wp/v2/posts/[0-9]+', match: regex, body_bytes: 300000},"
        "{path: /api/save, match: exact, args: 2000},"
        "{path: /dir/, body_bytes: 200000}]}}}"
    )["openwaf-before.conf"]
    base = ruleids.BLOCKS["limit_paths"]
    assert r'"@rx ^(?:/wp-json/wp/v2/posts/[0-9]+)$"' in rules(text, base.id(1))
    assert r'"@rx ^\\/api\\/save$"' in rules(text, base.id(2) + 1)
    assert r'"@rx ^\\/dir\\/"' in rules(text, base.id(3))


def raised_for(rule: config.PathLimit, raw: str) -> bool:
    """What the strict conditions decide for a raw request target (REQUEST_URI_RAW), with Python's re and an
    approximation of the engine's REQUEST_FILENAME + t:urlDecodeUni,t:normalizePath (the e2e suite checks the engine
    itself)."""
    (_, path_op, _), (_, guard_op, _), (_, header_op, _) = generator.strict_path_conds(rule)
    assert header_op == "@streq clean"

    def unesc(op: str) -> str:
        return op.split(" ", 1)[1].replace("\\\\", "\x00").replace("\\", "").replace("\x00", "\\")

    decoded = urllib.parse.unquote(urllib.parse.urlsplit(raw).path if "://" in raw else raw.split("?")[0])
    normalised = posixpath.normpath(decoded) + ("/" if decoded.endswith("/") and decoded != "/" else "")
    normalised = "/" + normalised.lstrip("/") if normalised.startswith("//") else normalised
    header = "unclean" if re.search(generator.GATE_RAW_PATH_RX, f"POST {raw} HTTP/1.1") else "clean"  # the gate
    return bool(re.search(unesc(path_op), normalised)) and not re.search(unesc(guard_op), raw) and header == "clean"


@pytest.mark.parametrize(
    "raw,raised",
    [
        ("/upload", True),
        ("/upload/", True),
        ("/upload/file.php", True),
        ("/upload2", False),  # a prefix ends at a segment boundary
        ("/uploads/x", False),
        ("/UPLOAD/x", False),  # case
        ("/Upload", False),
        ("/%75pload/x", False),  # encoded letter
        ("/upload%2fx", False),  # encoded slash
        ("/upload%2Fx", False),
        ("/x%2f..%2fupload", False),
        ("/admin/../upload/x", False),  # dot segments
        ("/./upload/x", False),
        ("/upload/./x", False),
        ("/upload/..", False),
        ("/upload/.", False),
        ("//upload/x", False),  # empty segments
        ("/upload//x", False),
        ("/upload;jsessionid=1", False),  # path parameters
        ("/upload/x;.php", False),
        ("/upload\\x", False),  # backslash
        ("/upload/%2e%2e/admin", False),
        ("/upload/x%00", False),
        ("/upload?q=%2e%2e/x", True),  # the query does not count
        ("/upload?next=//x;y", True),
        ("http://a.example.com/upload", False),  # absolute-form request line
    ],
)
def test_path_confusion_never_gets_the_raised_limit(raw, raised):
    rule = config.PathLimit(path="/upload", body_bytes=262144)
    assert raised_for(rule, raw) is raised


def test_the_gate_judges_the_raw_path():
    """ProxyPass matches `//` like `/`: the gate judges the request line it received and tells the inner layer with a
    word (never the line itself: the CRS inspects request headers) - `unclean` first, so a client's value never
    survives."""
    from pathlib import Path

    vhosts = (Path(__file__).resolve().parents[2] / "engine" / "waf-vhosts.conf").read_text()
    outer = [body for address, body in re.findall(r"<VirtualHost ([^>]+)>(.*?)</VirtualHost>", vhosts, re.S)
             if address != "127.0.0.1:8081"]  # fmt: skip
    assert len(outer) == 2
    for body in outer:
        unclean = "RequestHeader set X-OpenWAF-Raw-Path unclean\n"
        clean = (
            f'RequestHeader set X-OpenWAF-Raw-Path clean "expr=! %{{THE_REQUEST}} =~ m#{generator.GATE_RAW_PATH_RX}#"'
        )
        assert unclean in body and clean in body
        assert body.index(unclean) < body.index(clean) < body.index("ProxyPass / ")
    assert generator.RAW_PATH_HEADER == "REQUEST_HEADERS:X-OpenWAF-Raw-Path"
    for raw in ("/a", "/a/b.json", "/a?x=%2e%2e//;\\"):
        assert not re.search(generator.GATE_RAW_PATH_RX, f"GET {raw} HTTP/1.1"), raw
    for raw in ("//a", "/a//b", "/./a", "/a/..", "/a;b", "/a\\b", "/%61", "http://h/a"):
        assert re.search(generator.GATE_RAW_PATH_RX, f"GET {raw} HTTP/1.1"), raw


def test_wildcard_site_limits_skip_separately_configured_hosts():
    text = gen(
        "sites:\n"
        "  '*.example.com': {limits: {body_bytes: 65536, paths: [{path: /api/, body_bytes: 200000}]}}\n"
        "  app.example.com: {mode: block}\n"
    )["openwaf-before.conf"]
    site = rules(text, ruleids.BLOCKS["limit_sites"].id(1))
    path = rules(text, ruleids.BLOCKS["limit_paths"].id(1))
    for rule in (site, path):
        assert r"@rx ^(?:[^.]+\\.example\\.com)$" in rule and r"!@rx ^(?:app\\.example\\.com)$" in rule
    # a host configured as its own site gets its own limits or the global ones, never the wildcard's
    text = gen(
        "sites:\n  '*.example.com': {limits: {args: 50}}\n"
        "  app.example.com: {limits: {paths: [{path: /x, args: 100}]}}\n"
    )["openwaf-before.conf"]
    # 100 is below app.example.com's limit (the global 1000): a lowering (loose), not a raise
    assert "t:lowercase" in rules(text, ruleids.BLOCKS["limit_paths"].id(1) + 1)


def test_the_reported_limits_are_the_generated_ones():
    """limits show / status and the rules agree, also for an exact host under a wildcard site."""
    from openwaf.service import limits_summary

    cfg = config.loads(
        "limits: {body_bytes: 65536}\n"
        "sites:\n"
        "  '*.example.com': {limits: {body_bytes: 8192, args: 50}}\n"
        "  app.example.com: {limits: {args: 20}}\n"
        "  other.example.com: {}\n"
    )
    text = generator.generate(cfg)["openwaf-before.conf"]
    summary = limits_summary(cfg, every_site=True)["sites"]
    assert summary["app.example.com"] == {
        "body_bytes": 65536,  # the global one: the wildcard's 8192 does not apply to it
        "args": 20,
        "from": {"body_bytes": "global", "args": "site"},
        "paths": [],
    }
    assert summary["other.example.com"]["body_bytes"] == 65536
    assert summary["*.example.com"]["body_bytes"] == 8192
    wildcard = next(
        rules(text, rule_id)
        for rule_id in range(ruleids.BLOCKS["limit_sites"].first, ruleids.BLOCKS["limit_sites"].last)
        if f"id:{rule_id}," in text and "setvar:tx.openwaf_body_limit=8192" in rules(text, rule_id)
    )
    for host in ("app", "other"):  # both are sites of their own: excluded from the wildcard's rule
        assert f"{host}\\\\.example\\\\.com" in wildcard.splitlines()[1]


def test_checks_monitor_and_block_variants():
    before = gen(TWO_SITES)["openwaf-before.conf"]
    deny_monitor = [
        (ruleids.LIMIT_TE, ruleids.LIMIT_TE_MONITOR, "status:400"),
        (ruleids.LIMIT_BODY, ruleids.LIMIT_BODY_MONITOR, "status:413"),
        (ruleids.LIMIT_ARGS, ruleids.LIMIT_ARGS_MONITOR, "status:400"),
        (ruleids.LIMIT_NO_CL, ruleids.LIMIT_NO_CL_MONITOR, "status:400"),
    ]
    for deny, monitor, status in deny_monitor:
        block_rule, monitor_rule = rules(before, deny), rules(before, monitor)
        assert 'TX:OPENWAF_MONITOR "!@eq 1"' in block_rule and f"deny,{status}" in block_rule
        assert 'TX:OPENWAF_MONITOR "@eq 1"' in monitor_rule and "pass,log" in monitor_rule
        assert "deny" not in monitor_rule and "would be blocked" in monitor_rule
        assert block_rule.splitlines()[1:] == monitor_rule.splitlines()[1:]  # the same check
    for rule_id in (ruleids.LIMIT_BODY, ruleids.LIMIT_ARGS, ruleids.LIMIT_SIZE, ruleids.LIMIT_SIZE_MULTIPART):
        assert "phase:2" in rules(before, rule_id)
    body = rules(before, ruleids.LIMIT_BODY)
    assert "logdata:'%{MATCHED_VAR} bytes of non-file data, limit %{tx.openwaf_body_limit} bytes'" in body
    assert "tag:'openwaf/body-limit'" in body
    assert "logdata:'%{MATCHED_VAR} fields, limit %{tx.openwaf_args_limit}'" in rules(before, ruleids.LIMIT_ARGS)
    assert "tag:'openwaf/too-many-fields'" in rules(before, ruleids.LIMIT_ARGS)


def test_the_engine_decides_multipart_not_a_content_type_regex():
    before = gen()["openwaf-before.conf"]
    section = before.split(CUT)[1]
    assert "Content-Type" not in section and "multipart/" not in section.lower().replace("MULTIPART", "")
    assert 'SecRule REQBODY_PROCESSOR "@streq MULTIPART"' in rules(before, ruleids.LIMIT_SIZE_MULTIPART)
    assert "setvar:tx.openwaf_body_size=-%{FILES_COMBINED_SIZE}" in rules(before, ruleids.LIMIT_SIZE_MULTIPART)
    assert "setvar:tx.openwaf_body_size=%{REQUEST_HEADERS.Content-Length}" in rules(before, ruleids.LIMIT_SIZE)
    early = rules(before, ruleids.LIMIT_EARLY)
    assert 'REQBODY_PROCESSOR "!@streq MULTIPART"' in early and "deny,status:413" in early


def test_monitor_mode_never_blocks_for_size_or_fields():
    before = gen("sites: {a.example.com: {limits: {body_bytes: 200000}}}")["openwaf-before.conf"]
    skip = rules(before, ruleids.LIMIT_UNINSPECTED)
    assert 'TX:OPENWAF_MONITOR "@eq 1"' in skip and '"@gt 200000"' in skip  # the engine ceiling
    assert "ctl:requestBodyAccess=Off" in skip.splitlines()[-1] and "MULTIPART" in skip
    remove = rules(before, ruleids.LIMIT_MONITOR_NO_200002)
    assert 'TX:OPENWAF_MONITOR "@eq 1"' in remove and "ctl:ruleRemoveById=200002" in remove
    for rule_id in (ruleids.LIMIT_PARSE_ARGS_MONITOR, ruleids.LIMIT_PARSE_MONITOR):
        rule = rules(before, rule_id)
        assert 'TX:OPENWAF_MONITOR "@eq 1"' in rule and "pass,log" in rule and "%{REQBODY_ERROR_MSG}" in rule
    # every rule that denies in the limits section is the block-mode variant
    section = before.split(CUT)[1].split("SecMarker")[0]
    for block in re.split(r"\n(?=SecRule|SecAction)", section):
        if "deny" in block:
            assert 'TX:OPENWAF_MONITOR "!@eq 1"' in block, block


def test_limits_run_after_the_site_settings_and_before_custom_rules():
    text = gen(TWO_SITES + 'custom_rules: |\n  SecRule ARGS "@rx x" "id:10001,phase:2,deny"\n')["openwaf-before.conf"]
    assert text.index(f"id:{ruleids.MONITOR_THRESHOLD},") < text.index(CUT)
    assert text.index(f"id:{ruleids.LIMIT_PARSE_MONITOR},") < text.index(generator.CUSTOM_MARKER)


def test_custom_rules_cannot_touch_the_limit_rules():
    with pytest.raises(ConfigError, match="OpenWAF's own"):
        config.loads(f"custom_rules: 'SecRuleRemoveById {ruleids.LIMIT_BODY}'")
    files = gen("custom_rules: 'SecRuleRemoveByTag openwaf/body'")
    problems = generator.custom_rule_conflicts(files, "SecRuleRemoveByTag openwaf/body")
    assert problems and "openwaf/body-limit" in problems[0]


def test_lint_clean_with_every_kind_of_limit():
    files = gen(
        TWO_SITES
        + "  '*.example.org': {limits: {body_bytes: 65536, paths: [{path: '^/a', match: regex, args: 2000}]}}\n"
        + "  x.example.org: {limits: {args: 30}}\n"
    )
    assert not lint(files)


# ---------------------------------------------------------------- collector categories
def message(rule_id: str, tags: list[str], data: str = "") -> str:
    tag_text = "".join(f' [tag "{tag}"]' for tag in tags)
    meta = f'[file "/x.conf"] [line "1"] [id "{rule_id}"] [msg "m"] [data "{data}"]'
    return f"Access denied with code 413 (phase 2). {meta}{tag_text}"


def test_collector_categories():
    parsed = collector.parse_messages
    assert collector.categorize(parsed([message("4109012", ["openwaf", "openwaf/body-limit"])])) == "Body limit"
    assert collector.categorize(parsed([message("4109014", ["openwaf", "openwaf/too-many-fields"])])) == (
        "Too many fields"
    )
    native = "Request body no files data length is larger than the configured limit (131072).. Deny with code (413)"
    assert collector.categorize([], native) == "Body limit"
    total = "Request body (Content-Length) is larger than the configured limit (13107200)."
    assert collector.categorize([], total) == "Body limit"
    assert collector.categorize(parsed([message("200002", [], "SecArgumentsLimit exceeded")])) == "Too many fields"
    assert collector.categorize(parsed([message("200002", [], "JSON parsing error: More than 1000 JSON keys")])) == (
        "Too many fields"
    )
    assert collector.categorize(parsed([message("200002", [], "JSON parsing error: lexical error")])) == (
        "Not fully inspected"
    )


def test_classify_names_the_engine_refusals():
    modes = {"global_mode": "block", "hosts": {}, "thresholds": {}, "inbound_threshold": 5}
    over_args = {
        "request": {"headers": {"Host": "a.example.com"}},
        "audit_data": {
            "messages": [message("200002", [], "SecArgumentsLimit exceeded")],
            "action": {"intercepted": True, "message": "Failed to parse request body."},
        },
    }
    assert collector.classify(over_args, modes)[:2] == ("blocked", "Too many fields")
    native = {
        "request": {"headers": {"Host": "a.example.com"}},
        "audit_data": {
            "action": {
                "intercepted": True,
                "message": "Request body no files data length is larger than the configured limit (131072).",
            }
        },
    }
    assert collector.classify(native, modes)[:2] == ("blocked", "Body limit")
    # what the engine really writes above its ceiling: a message without a rule, no action, the response status
    engine_413 = {
        "request": {"headers": {"Host": "a.example.com"}},
        "response": {"status": 413},
        "audit_data": {"messages": ["Request body no files data length is larger than the configured limit (204800)."]},
    }
    assert collector.classify(engine_413, modes)[:2] == ("blocked", "Body limit")
    assert collector.classify({**engine_413, "response": {"status": 200}}, modes)[0] == "logged"


# ---------------------------------------------------------------- service, CLI, REST, MCP
def svc(settings, **kwargs):
    return Service(settings, interface="cli", actor="tester", **kwargs)


def before_file(settings) -> str:
    with open(f"{settings.rules_dir}/openwaf-before.conf") as f:
        return f.read()


def config_file(settings) -> str:
    with open(f"{settings.rules_dir}/openwaf-config.conf") as f:
        return f.read()


def test_service_limits_and_status(basic_config, watcher):
    s = svc(basic_config)
    r = s.limits_set(body_bytes=65536, args=500)
    assert r["ok"] and r["apply"]["result"] == "reloaded" and r["change"] == {"site": "", "body_bytes": 65536,
                                                                              "args": 500}  # fmt: skip
    r = s.limits_set("App.Example.com", args=50)
    assert r["change"] == {"site": "app.example.com", "body_bytes": 0, "args": 50}
    r = s.limit_path_add("app.example.com", "/upload", body_bytes=262144, comment="uploads")
    assert r["change"]["replaced"] is False and "SecRequestBodyNoFilesLimit 262144" in config_file(basic_config)
    with pytest.raises(OpError, match="already has a path limit"):
        s.limit_path_add("app.example.com", "/upload", body_bytes=4096)
    assert s.limit_path_add("app.example.com", "/upload", body_bytes=200000, replace=True)["change"]["replaced"]
    s.limits_set("new.example.com", body_bytes=4096)  # creates the site entry
    limits = s.limits()
    assert limits["ceilings"] == {"body_bytes": 200000, "args": 1000}
    app = limits["sites"]["app.example.com"]
    assert (app["body_bytes"], app["args"], app["from"]) == (65536, 50, {"body_bytes": "global", "args": "site"})
    assert app["paths"][0]["path"] == "/upload" and app["paths"][0]["body_bytes"] == 200000
    assert limits["sites"]["monitor.example.com"]["from"] == {"body_bytes": "global", "args": "global"}
    status = s.status()["limits"]
    assert set(status["sites"]) == {"app.example.com", "new.example.com"}  # only sites with their own limits
    assert status["body_bytes"] == 65536 and status["ceilings"]["body_bytes"] == 200000
    with pytest.raises(OpError, match="has no path limit"):
        s.limit_path_remove("app.example.com", "/nope")
    assert s.limit_path_remove("app.example.com", "/upload")["change"]["removed"]["body_bytes"] == 200000
    assert "SecRequestBodyNoFilesLimit 131072" in config_file(basic_config)  # back to the image's ceiling
    with pytest.raises(OpError, match="body_bytes"):
        s.limits_set(body_bytes=2 * 1048576)
    with pytest.raises(OpError, match="nothing to change"):
        s.limits_set()
    commands = [t["command"] for t in audit.tail(basic_config.audit_trail)]
    assert commands.count("limits set") == 5 and commands.count("limits path add") == 3
    assert commands[-4:] == ["limits path remove", "limits path remove", "limits set", "limits set"]


def test_limit_path_remove_needs_the_match_when_ambiguous(basic_config, watcher):
    s = svc(basic_config)
    s.limit_path_add("app.example.com", "/x", "prefix", args=10)
    s.limit_path_add("app.example.com", "/x", "exact", args=20)
    with pytest.raises(OpError, match="give the match type"):
        s.limit_path_remove("app.example.com", "/x")
    assert s.limit_path_remove("app.example.com", "/x", "exact")["change"]["removed"]["args"] == 20


def test_dry_run_and_preview_binding(basic_config, watcher):
    preview = svc(basic_config, dry_run=True).limits_set(body_bytes=65536)
    assert preview["dry_run"] and "+  body_bytes: 65536" in preview["diff"]
    assert "limits" not in config.loads(Path(basic_config.config_file).read_text()).model_fields_set
    done = svc(basic_config, expect=preview["config_hash"]).limits_set(body_bytes=65536)
    assert done["ok"]
    with pytest.raises(OpError, match="changed since the preview"):
        svc(basic_config, expect=preview["config_hash"]).limits_set(body_bytes=32768)


def test_cli_limits(basic_config, watcher, capsys):
    assert cli.main(["limits", "set", "--body-bytes", "64k", "--args", "300"]) == 0
    assert "limits (global): body_bytes=65536 args=300" in capsys.readouterr().out
    assert cli.main(["limits", "set", "--site", "app.example.com", "--args", "40"]) == 0
    assert cli.main(["limits", "path-add", "app.example.com", "/up", "--body-bytes", "256k"]) == 0
    assert "path limit app.example.com /up (prefix) added" in capsys.readouterr().out
    assert cli.main(["limits", "show"]) == 0
    out = capsys.readouterr().out
    assert "body 64 KiB, 300 fields (engine ceilings: 256 KiB, 1000 fields)" in out
    assert "app.example.com: body 64 KiB, 40 fields (body_bytes from global)" in out
    assert "/up (prefix): body 256 KiB" in out
    assert cli.main(["status"]) == 0 and "limits:     body 64 KiB, 300 fields" in capsys.readouterr().out
    assert cli.main(["limits", "path-add", "app.example.com", "/up"]) == 2
    assert cli.main(["limits", "set"]) == 2
    assert cli.main(["limits", "path-del", "app.example.com", "/up"]) == 0
    assert cli.main(["limits", "set", "--body-bytes", "2m"]) == 1
    assert "limits.body_bytes" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["limits", "set", "--body-bytes", "lots"])
    assert cli.parse_size("1m") == 1048576 and cli.parse_size("128KiB") == 131072 and cli.parse_size("100") == 100


def test_rest_limits(basic_config, watcher):
    client = TestClient(create_app(TOKEN, basic_config))
    r = client.put("/api/limits?dry_run=true", headers=H, json={"body_bytes": 65536})
    assert r.status_code == 200 and r.json()["dry_run"]
    r = client.put(f"/api/limits?expect={r.json()['config_hash']}", headers=H, json={"body_bytes": 65536})
    assert r.status_code == 200 and r.json()["apply"]["result"] == "reloaded"
    assert client.put("/api/limits", headers=H, json={"body_bytes": 9999999}).status_code == 409
    assert client.put("/api/limits", headers=H, json={"files": 1}).status_code == 422
    r = client.put("/api/sites/app.example.com/limits", headers=H, json={"args": 25})
    assert r.status_code == 200 and r.json()["change"]["args"] == 25
    body = {"path": "/up", "body_bytes": 300000, "comment": "uploads"}
    assert client.post("/api/sites/app.example.com/limits/paths", headers=H, json=body).status_code == 200
    assert client.post("/api/sites/app.example.com/limits/paths", headers=H, json=body).status_code == 409
    assert client.post("/api/sites/app.example.com/limits/paths", headers=H, json={**body, "replace": True}).json()[
        "change"
    ]["replaced"]
    limits = client.get("/api/limits", headers=H).json()
    assert limits["ceilings"]["body_bytes"] == 300000 and limits["sites"]["app.example.com"]["args"] == 25
    r = client.request("DELETE", "/api/sites/app.example.com/limits/paths", headers=H, json={"path": "/up"})
    assert r.status_code == 200 and r.json()["change"]["removed"]["path"] == "/up"
    assert client.get("/api/limits").status_code == 401


def test_mcp_limits_tools(basic_config, watcher):
    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            set_global = await c.call_tool("limits_set", {"body_bytes": 65536, "args": 400})
            add = await c.call_tool("limit_path_add", {"site": "app.example.com", "path": "/up", "args": 2000})
            bad = await c.call_tool("limits_set", {"args": 99999})
            shown = await c.call_tool("limits", {})
            removed = await c.call_tool("limit_path_remove", {"site": "app.example.com", "path": "/up"})
            return set_global, add, bad, shown, removed

    set_global, add, bad, shown, removed = anyio.run(main)
    assert not set_global.is_error and set_global.structured_content["apply"]["result"] == "reloaded"
    assert not add.is_error and bad.is_error and "args" in bad.content[0].text
    assert shown.structured_content["ceilings"] == {"body_bytes": 131072, "args": 2000}
    assert removed.structured_content["change"]["removed"]["args"] == 2000
    trail = audit.tail(basic_config.audit_trail)
    assert {t["interface"] for t in trail} == {"mcp"} and trail[-1]["command"] == "limits path remove"
