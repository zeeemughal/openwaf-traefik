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
