# SPDX-License-Identifier: Apache-2.0
import json

from openwaf import cli


def run(capsys, *args):
    code = cli.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_validate_and_status(basic_config, capsys):
    code, out, _ = run(capsys, "validate")
    assert code == 0 and "OK" in out
    code, out, _ = run(capsys, "--json", "status")
    assert code == 0 and json.loads(out)["mode"] == "block"


def test_validate_file_errors(basic_config, capsys, tmp_path):
    p = tmp_path / "bad.yml"
    p.write_text("sites: {x.example.com: {mode: sometimes}}")
    code, _, err = run(capsys, "validate", str(p))
    assert code == 1 and "sites.x.example.com.mode" in err


def test_site_ip_exclusion_flow(basic_config, watcher, capsys):
    code, out, _ = run(capsys, "site", "set", "app.example.com", "--mode", "monitor")
    assert code == 0 and "rules reloaded" in out
    code, out, _ = run(capsys, "ip", "block", "add", "203.0.113.5")
    assert code == 0 and "added to the block list" in out
    code, _, err = run(capsys, "ip", "block", "add", "203.0.113.5")
    assert code == 1 and "already" in err
    code, out, _ = run(capsys, "exclusion", "add", "--rule", "913100", "--site", "app.example.com")
    assert code == 0
    code, out, _ = run(capsys, "--json", "exclusion", "list")
    assert json.loads(out)[0]["rules"] == ["913100"]
    code, out, _ = run(capsys, "audit")
    assert len(out.strip().splitlines()) == 4


def test_custom_rules_rollback_exit_code(basic_config, watcher, capsys, tmp_path):
    p = tmp_path / "bad.conf"
    p.write_text('SecRule REQUEST_HEADERS:X-T "@streq x" "id:10002,phase:1,deny,nonsense_action"\n')
    code, _, err = run(capsys, "custom-rules", "set", str(p))
    assert code == 1 and "nonsense_action" in err and "restored" in err


def test_logs_empty(basic_config, capsys):
    code, _out, err = run(capsys, "logs")
    assert code == 0 and "no events" in err


def test_no_apply_flag(basic_config, capsys):
    code, out, _ = run(capsys, "mode", "set", "monitor", "--no-apply")
    assert code == 0 and "not applied" in out


def test_test_without_target(basic_config, capsys):
    code, _, err = run(capsys, "test")
    assert code == 1 and "no target" in err


def test_renderers():
    from openwaf import cli

    status = {
        "engine": {"result": "reloaded", "message": "config test ok"},
        "config_file": "/data/openwaf.yml",
        "mode": "block",
        "paranoia": 1,
        "inbound_threshold": 5,
        "rules_in_sync": False,
        "sites": {"app.example.com": "monitor"},
        "counts": {
            "ip_allow": 1,
            "ip_block": 2,
            "exclusions": 0,
            "access_rules": 0,
            "url_allow": 0,
            "custom_rules": True,
        },
        "collector": {"events": 3, "blocked_24h": 1},
    }
    text = cli.render_status(status)
    assert "NOT in sync" in text and "app.example.com: monitor" in text and "custom_rules=yes" in text
    assert "INVALID" in cli.render_status({"engine": {}, "config_error": "mode: bad"})
    sites = {
        "global_mode": "block",
        "discovery": "ok",
        "configured": {"a.example.com": {"mode": "off", "paranoia": 2}},
        "discovered": [
            {
                "host": "a.example.com",
                "auto_domain": False,
                "config_mode": "off",
                "inspected": "partial",
                "uninspected_routers": ["a-bare@docker"],
                "mode": "mixed",
                "modes": {"off": 1, "monitor": 1},
                "routers": [
                    {"name": "a-bare@docker", "entrypoints": ["bare"], "inspected": False, "mode": "none"},
                    {"name": "a-web@docker", "entrypoints": ["web"], "inspected": True, "inspected_by": "waf@file",
                     "mode": "off", "status": "enabled"},
                    {"name": "b-web@docker", "entrypoints": ["web"], "inspected": True, "inspected_by": "waf@file",
                     "mode": "monitor", "labels": {"inspected_by": "waf@file", "settings_from": ["s@docker"],
                                                   "requested": {"mode": "monitor"}, "applied": {"mode": "monitor"},
                                                   "ignored": []}},
                ],
            },
            {"host": "x-203-0-113-9.sslip.io", "auto_domain": True, "config_mode": "block", "inspected": "yes",
             "uninspected_routers": [], "mode": "block", "modes": {"block": 1},
             "routers": [{"name": "x@docker", "entrypoints": ["web"], "inspected": True, "inspected_by": "waf@file",
                          "mode": "block"}]},
            {"host": "u.example.com", "inspected": "unknown", "uninspected_routers": [], "mode": "unknown",
             "modes": {}, "routers": [{"name": "u@docker", "entrypoints": ["web"], "inspected": None,
                                       "mode": "unknown", "status": "enabled"}]},
            {"host": "c.example.com", "inspected": "partial", "uninspected_routers": [],
             "uninspected_catch_all": [{"router": "all@docker", "entrypoint": "web",
                                        "reason": "higher priority than c@docker"}],
             "mode": "block", "modes": {"block": 1},
             "routers": [{"name": "c@docker", "entrypoints": ["web"], "inspected": True, "mode": "block"}]},
        ],
        "unhosted_routers": [
            {"name": "all@docker", "entrypoints": ["web"], "status": "enabled", "inspected": False, "mode": "none",
             "rule": "PathPrefix(`/`)", "kind": "catch-all", "internal": False},
            {"name": "acme@internal", "entrypoints": ["web"], "status": "enabled", "inspected": False, "mode": "none",
             "rule": "PathPrefix(`/.well-known/acme-challenge/`)", "kind": "path", "internal": True},
        ],
        "tcp_routers": [{"name": "db@docker", "entrypoints": ["pg"], "status": "enabled", "rule": "HostSNI(`*`)"}],
        "middlewares": {
            "waf@file": {"settings_only": False, "fail_open": True, "error_status": 502, "engine_key_file": "/k",
                         "settings": {"fail_open": True}, "routers": 3},
            "s@docker": {"settings_only": True, "settings": {"mode": "monitor"}, "routers": 1},
            "w@file": {"settings_only": False, "engine_key_file": "/k", "settings": {"paranoia": 1}, "routers": 0,
                       "ignored": [{"setting": "paranoia", "value": 1, "reason": "labels.stricter_only: higher only",
                                    "kind": "policy"}]},
        },
    }  # fmt: skip
    text = cli.render_sites(sites)
    assert "paranoia=2" in text
    assert (
        "a.example.com                    mixed (monitor 1, off 1) 3 routers, PARTIAL: not inspected: a-bare@docker"
        in (text)
    )
    assert "    router a-bare@docker entrypoints=bare status=?: NOT INSPECTED" in text
    assert "    router a-web@docker entrypoints=web status=enabled: off by waf@file" in text
    assert "routers without a fixed host" in text
    assert "  router all@docker entrypoints=web status=enabled: NOT INSPECTED [catch-all] rule=PathPrefix(`/`)" in text
    assert "  router acme@internal entrypoints=web status=enabled: NOT INSPECTED [Traefik internal]" in text
    assert "TCP routers (not inspected by OpenWAF" in text
    assert "  db@docker entrypoints=pg status=enabled rule=HostSNI(`*`)" in text
    assert "u.example.com                    unknown  1 router, inspection UNKNOWN" in text
    assert "    router u@docker entrypoints=web status=enabled: inspection unknown" in text
    assert (
        "c.example.com                    block    1 router, PARTIAL: not inspected: "
        "all@docker (web: higher priority than c@docker)" in text
    )
    assert "      labels from s@docker: applied mode=monitor" in text
    assert "x-203-0-113-9.sslip.io           block    1 router, all inspected (auto domain)" in text
    assert "  waf@file: inspects failOpen=true errorStatus=502 (3 routers)" in text
    assert "  s@docker: settingsOnly mode=monitor (1 router)" in text
    assert "  w@file: inspects failOpen=false paranoia=1 (0 routers)\n    ignored paranoia=1: labels.stricter" in text
    event = {
        "time": "t",
        "action": "blocked",
        "status": 403,
        "site": "a.example.com",
        "ip": "203.0.113.7",
        "method": "GET",
        "uri": "/x",
        "rule_id": "942100",
        "category": "SQL injection",
        "unique_id": "u1",
        "request": {"request_line": "GET /x HTTP/1.1"},
        "messages": [{"id": "942100", "severity": "CRITICAL", "msg": "SQLi", "data": "Matched ARGS:id"}],
        "suggested_exclusions": [{"command": "openwaf exclusion add --rule 942100 --target ARGS:id"}],
    }
    text = cli.render_explain(event)
    assert "  openwaf exclusion add --rule 942100 --target ARGS:id" in text and "Matched ARGS:id" in text


def test_lists_status_and_json_paths(basic_config, capsys):
    code, out, _ = run(capsys, "lists", "status")
    assert code == 0 and "ip-location-db" in out and "not downloaded" in out
    code, out, _ = run(capsys, "--json", "sites")
    assert code == 0 and json.loads(out)["global_mode"] == "block"
    code, out, _ = run(capsys, "--json", "config")
    assert json.loads(out)["mode"] == "block"
    code, out, _ = run(capsys, "config")
    assert out.startswith("# OpenWAF")
