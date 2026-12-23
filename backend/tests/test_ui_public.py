# SPDX-License-Identifier: Apache-2.0
"""The web UI on a public domain behind the WAF (deploy/docker-compose.ui-public.yml): the engine rules let the
dashboard's own signed-in API requests through, narrowly; credentials never reach the logs."""

import dataclasses
import hashlib
import os

from openwaf import collector, config, generator, ruleids, sites
from openwaf.lint import lint
from openwaf.settings import Settings

TOKEN = "ui-token-0123456789abcdef0123456789"
SHA1 = hashlib.sha1(f"Bearer {TOKEN}".encode()).hexdigest()
CTX = generator.Context(ui_domain="waf.example.com", ui_token_sha1=SHA1)


def before(text="", ctx=CTX):
    return generator.generate(config.loads(text), ctx)[generator.BEFORE]


def ui_rule(text: str) -> list[str]:
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if f"id:{ruleids.UI_API}," in line)
    return lines[start : start + 3]


def test_no_domain_or_no_token_no_rule():
    assert f"id:{ruleids.UI_API}," not in before(ctx=generator.Context())
    assert f"id:{ruleids.UI_API}," not in before(ctx=generator.Context(ui_domain="waf.example.com"))
    assert f"id:{ruleids.UI_API}," not in before(ctx=generator.Context(ui_domain="waf.example.com", ui_token_sha1="x"))


def test_signed_in_api_requests_of_the_ui_domain_only():
    files = generator.generate(config.loads(""), CTX)
    assert lint(files) == []
    rule = ui_rule(files[generator.BEFORE])
    assert rule[0].startswith('SecRule TX:openwaf_host "@streq waf.example.com" ')  # the normalised Host (no port)
    assert rule[1].strip().startswith('SecRule REQUEST_FILENAME "@beginsWith /api/" "t:none,t:urlDecodeUni')
    # only the real token: its SHA-1 (never the token itself) - a made-up bearer gets no exemption
    assert f'SecRule REQUEST_HEADERS:Authorization "@streq {SHA1}" "t:none,t:sha1,t:hexEncode,' in rule[2]
    assert TOKEN not in files[generator.BEFORE]
    # the body is not inspected (only the backend reads it, after the token), PUT / DELETE, the UI's body limit
    assert "ctl:requestBodyAccess=Off" in rule[2]
    assert f"setvar:'tx.plugin_allowed_methods_{ruleids.UI_API}=|PUT| |DELETE|'" in rule[2]
    assert "setvar:tx.openwaf_body_limit=1048576" in rule[2]
    assert "ruleEngine" not in "".join(rule) and "ruleRemove" not in "".join(rule)  # nothing else is switched off


def test_rule_order_after_site_limits_before_the_limit_checks():
    text = before("sites: {waf.example.com: {limits: {body_bytes: 1024}}}\n")
    ids = [int(x) for x in __import__("re").findall(r"\bid:(\d+),", text)]
    assert ids.index(ruleids.LIMIT_DEFAULTS) < ids.index(ruleids.UI_API) < ids.index(ruleids.LIMIT_EARLY)
    assert ids.index(ruleids.BLOCKS["limit_sites"].id(1)) < ids.index(ruleids.UI_API)  # a site limit cannot undo it


def test_settings_and_service_context(basic_config, monkeypatch):
    from openwaf.service import Service

    monkeypatch.setenv("OPENWAF_UI_DOMAIN", "WAF.Example.com.")
    assert Settings.from_env().ui_domain == "waf.example.com"
    monkeypatch.setenv("OPENWAF_API_TOKEN", TOKEN)
    basic_config = dataclasses.replace(basic_config, ui_domain="waf.example.com")
    ctx = Service(basic_config).context()
    assert ctx.ui_domain == "waf.example.com" and ctx.ui_token_sha1 == SHA1
    bad = dataclasses.replace(basic_config, ui_domain='bad domain"')
    assert Service(bad).context().ui_domain == ""  # never into a rule
    monkeypatch.setenv("OPENWAF_API_TOKEN", "x" * 31)  # enough for the API, too short to be in a rule
    assert Service(basic_config).context().ui_token_sha1 == ""
    monkeypatch.delenv("OPENWAF_API_TOKEN")
    monkeypatch.setenv("OPENWAF_API_TOKEN_FILE", "/nonexistent/api-token")
    assert Service(basic_config).context().ui_token_sha1 == ""  # unreadable: no exemption, no crash
    no_domain = dataclasses.replace(basic_config, ui_domain="")
    assert Service(no_domain).context().ui_token_sha1 == ""


def test_credentials_are_masked_by_the_engine_and_never_stored(settings):
    rule = generator.engine_auth_rules([])[0]
    for header in ("X-OpenWAF-Key", "Authorization", "Proxy-Authorization"):
        assert f"sanitiseRequestHeader:{header}" in rule
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "engine", "rules", "openwaf-before.conf")) as f:
        assert rule in f.read()  # the engine's rules before the first apply mask the same headers
    entry = {
        "transaction": {"transaction_id": "a1", "time": "10/Dec/2026:10:00:00.000000 +0000",
                        "remote_address": "192.0.2.1"},
        "request": {"request_line": "PUT /api/custom-rules HTTP/1.1",
                    "headers": {"Host": "waf.example.com", "Authorization": "Bearer leaked-token-0123456789",
                                "proxy-authorization": "Basic dXNlcjpwYXNz"}},
        "response": {"status": 403},
        "audit_data": {"messages": [], "action": {"intercepted": True}},
    }  # fmt: skip
    with collector.db(settings.db_file) as conn:
        assert collector.store(conn, entry, sites.site_modes(config.Config()), lambda ip: "")
        conn.commit()
    detail = collector.detail(settings.db_file, unique_id="a1")
    assert detail["request"]["headers"]["Authorization"] == "(removed)"
    assert detail["request"]["headers"]["proxy-authorization"] == "(removed)"
