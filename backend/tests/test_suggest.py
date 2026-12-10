# SPDX-License-Identifier: Apache-2.0
"""`openwaf explain` exclusion suggestions and the `exclusion add --target` check, on audit log entries recorded
from the real engine (tests/e2e/record-fixtures.sh): query string, form body, JSON body, nested JSON body."""

import json
import shlex

import pytest
from conftest import fixture_entry, write_audit_log
from fastapi.testclient import TestClient

from openwaf import cli, collector, config, suggest
from openwaf.api import create_app
from openwaf.service import Service


def explained(settings, events, marker):
    write_audit_log(settings.audit_log, [fixture_entry(events, marker)])
    s = Service(settings, actor="tester")
    uid = fixture_entry(events, marker)["transaction"]["transaction_id"]
    return s.explain(uid)


def only(suggestions):
    assert len(suggestions) == 1, suggestions
    return suggestions[0]


@pytest.mark.parametrize(
    ("marker", "path", "target"),
    [
        ("fx-sqli-block", "/fx-sqli-block/", "ARGS:id"),  # query string
        ("fx-sqliform-block", "/fx-sqliform-block/", "ARGS:sql"),  # form body
        ("fx-sqlijson-block", "/fx-sqlijson-block/", "ARGS:sql"),  # JSON body: ARGS:<key>, no json. prefix
        ("fx-sqlinested-block", "/fx-sqlinested-block/", "ARGS:query.sql"),  # nested JSON
    ],
)
def test_sqli_suggestion_is_narrow(basic_config, events, marker, path, target):
    ex = explained(basic_config, events, marker)
    s = only(ex["suggested_exclusions"])
    # four SQLi rules matched -> their CRS family tag, the exact path, the variable exactly as ModSecurity names it
    assert s["rules"] == ["tag:attack-sqli"]
    assert (s["site"], s["path"], s["match"], s["target"]) == ("app.localhost", path, "exact", target)
    assert s["command"] == (
        f"openwaf exclusion add --rule tag:attack-sqli --site app.localhost --path {path} --match exact "
        f"--target {target}"
    )
    assert "json." not in s["command"]


def test_variable_name_comes_from_the_event_text(events):
    """The name is read from `found within ...`, never built from the request: the JSON body has `sql`, the
    engine reports ARGS:sql."""
    entry = fixture_entry(events, "fx-sqlijson-block")
    assert '"sql"' in entry["request"]["body"][0]
    messages = suggest.crs_messages(collector.parse_messages(entry["audit_data"]["messages"]))
    assert {suggest.matched_variable(m) for m in messages} == {"ARGS:sql"}
    # renaming the variable in the event text renames it in the suggestion
    forged = json.loads(json.dumps(entry).replace("found within ARGS:sql", "found within ARGS:renamed"))
    messages = suggest.crs_messages(collector.parse_messages(forged["audit_data"]["messages"]))
    assert {suggest.matched_variable(m) for m in messages} == {"ARGS:renamed"}


def test_several_variables_and_families(basic_config, events):
    """LFI: REQUEST_URI_RAW and ARGS:f matched, rules of two families -> one suggestion per variable; a family
    with a single rule keeps the rule id."""
    ex = explained(basic_config, events, "fx-lfi-block")
    by_target = {s["target"]: s for s in ex["suggested_exclusions"]}
    assert set(by_target) == {"REQUEST_URI_RAW", "ARGS:f"}
    assert by_target["ARGS:f"]["rules"] == ["tag:attack-lfi", "932160"]
    assert by_target["REQUEST_URI_RAW"]["rules"] == ["tag:attack-lfi"]


def test_single_rule_keeps_its_id(basic_config, events):
    ex = explained(basic_config, events, "fx-scanner-block")
    s = only(ex["suggested_exclusions"])
    assert s["rules"] == ["913100"] and s["target"] == "REQUEST_HEADERS:User-Agent"
    assert s["command"].endswith("--target REQUEST_HEADERS:User-Agent")


def test_every_suggestion_is_accepted_by_exclusion_add(events):
    for recorded in events:
        entry = recorded["entry"]
        line = entry["request"]["request_line"].split(" ")
        event = {
            "action": recorded["expect_action"],
            "site": "app.localhost",
            "uri": line[1],
            "messages": collector.parse_messages(entry["audit_data"]["messages"]),
        }
        for s in suggest.suggestions(event):
            config.Exclusion(rules=s["rules"], site=s["site"], path=s["path"], match=s["match"], target=s["target"])
            args = shlex.split(s["command"])
            assert args[:3] == ["openwaf", "exclusion", "add"]
            parsed = cli.build_parser().parse_args(args[1:])
            assert (parsed.rule, parsed.site, parsed.path, parsed.match, parsed.target) == (
                ",".join(s["rules"]),
                s["site"],
                s["path"],
                s["match"],
                s["target"],
            )


def test_no_suggestion_for_own_rules_or_unblocked_events(basic_config, events):
    assert explained(basic_config, events, "fx=access-block")["suggested_exclusions"] == []
    message = collector.parse_messages(fixture_entry(events, "fx-sqli-block")["audit_data"]["messages"])
    assert suggest.suggestions({"action": "logged", "messages": message, "uri": "/", "site": ""}) == []


def sqli_event(uri, site="app.example.com", data="Matched Data: x found within ARGS:q: x"):
    message = {"id": "942100", "msg": "", "data": data, "severity": "CRITICAL", "tags": ["attack-sqli"]}
    message.update({"file": "", "match": "", "pl": "1"})
    return {"action": "blocked", "site": site, "uri": uri, "messages": [message]}


def test_command_is_shell_quoted():
    """Host, path and variable come from the request: the printed command must be safe to paste."""
    s = only(suggest.suggestions(sqli_event("/a;id/(x)?q=1")))
    assert s["path"] == "/a;id/(x)" and "'/a;id/(x)'" in s["command"]
    args = shlex.split(s["command"])
    assert args[args.index("--path") + 1] == "/a;id/(x)" and len(args) == 13


def test_path_is_decoded_and_normalised_like_the_rules_compare_it():
    assert only(suggest.suggestions(sqli_event("/a/%62/../c/?q=1")))["path"] == "/a/c/"
    s = only(suggest.suggestions(sqli_event("/x%20y?q=1")))
    assert (s["match"], s["path"]) == ("regex", "^/x\\ y$")  # a space cannot be an exact path: anchored regex
    assert "'^/x\\ y$'" in s["command"]


def test_variable_parsing_edge_cases():
    def var(data="", match=""):
        return suggest.matched_variable({"data": data, "match": match})

    assert var("Matched Data: a found within ARGS:a:b: value") == "ARGS:a:b"
    assert var("Matched Data: /../ found within REQUEST_URI_RAW: /x/../") == "REQUEST_URI_RAW"
    assert var("Matched Data: x found within ARGS:sql:") == "ARGS:sql"
    assert var("Matched Data: x found within ARGS:my key: v") == ""  # a key with a space is not guessed
    assert var("", 'Pattern match "(?i)union" at ARGS:id. [file "x"]') == "ARGS:id"
    assert var("", "detected SQLi using libinjection") == ""


def test_untargetable_variable_gives_a_path_wide_suggestion():
    s = only(suggest.suggestions(sqli_event("/p", data="Matched Data: x found within TX:something: x")))
    assert s["target"] == "" and "TX:something cannot be used" in s["note"]
    s = only(suggest.suggestions(sqli_event("/p", data="no variable here")))
    assert s["target"] == "" and "no matched variable" in s["note"]


def test_explain_cli_prints_the_ready_to_run_command(basic_config, events, capsys):
    entry = fixture_entry(events, "fx-sqlijson-block")
    write_audit_log(basic_config.audit_log, [entry])
    assert cli.main(["explain", entry["transaction"]["transaction_id"]]) == 0
    out = capsys.readouterr().out
    assert "narrowest exclusions" in out
    assert (
        "openwaf exclusion add --rule tag:attack-sqli --site app.localhost --path /fx-sqlijson-block/ "
        "--match exact --target ARGS:sql" in out
    )


def test_explain_rest(basic_config, events):
    entry = fixture_entry(events, "fx-sqliform-block")
    write_audit_log(basic_config.audit_log, [entry])
    token = "test-token-0123456789abcdef"
    client = TestClient(create_app(token, basic_config))
    r = client.get(
        f"/api/explain/{entry['transaction']['transaction_id']}", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 200 and r.json()["suggested_exclusions"][0]["target"] == "ARGS:sql"


def test_explain_mcp(basic_config, events):
    import anyio
    from mcp import Client

    from openwaf import mcp_server

    entry = fixture_entry(events, "fx-sqlinested-block")
    write_audit_log(basic_config.audit_log, [entry])

    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            return await c.call_tool("explain", {"key": entry["transaction"]["transaction_id"]})

    result = anyio.run(main)
    assert not result.is_error
    s = result.structured_content["suggested_exclusions"][0]
    assert s["target"] == "ARGS:query.sql" and s["rules"] == ["tag:attack-sqli"]
    assert s["command"].endswith("--path /fx-sqlinested-block/ --match exact --target ARGS:query.sql")


# ------------------------------------------------------------------ exclusion add --target check
def test_target_warning(basic_config, events, watcher):
    write_audit_log(basic_config.audit_log, [fixture_entry(events, "fx-sqlijson-block")])
    s = Service(basic_config, actor="tester")
    path = "/fx-sqlijson-block/"
    wrong = s.exclusion_add("tag:attack-sqli", "app.localhost", path, "exact", "ARGS:json.sql")
    assert wrong["ok"] and len(wrong["warnings"]) == 1
    assert "ARGS:json.sql never seen" in wrong["warnings"][0] and "seen: ARGS:sql" in wrong["warnings"][0]
    right = s.exclusion_add("tag:attack-sqli", "app.localhost", path, "exact", "ARGS:sql")
    assert right["ok"] and "warnings" not in right
    assert "warnings" not in s.exclusion_add("942100", "app.localhost", "/fx-", "prefix", "ARGS:SQL")  # any case
    assert "warnings" not in s.exclusion_add("942100", "app.localhost", "", "prefix", "ARGS")  # whole collection
    assert "warnings" not in s.exclusion_add("942100", "*.localhost", "^/fx-sqli", "regex", "ARGS:sql")
    assert "warnings" not in s.exclusion_add("942100", site="app.localhost")  # no target: nothing to check
    other_path = s.exclusion_add("942100", "app.localhost", "/other", "prefix", "ARGS:sql")
    assert "no events for site app.localhost path /other" in other_path["warnings"][0]
    assert len(s.show_config()["exclusions"]) == 7  # warnings never stop the change


def test_target_warning_cli_and_mcp(basic_config, events, watcher, capsys):
    import anyio
    from mcp import Client

    from openwaf import mcp_server

    write_audit_log(basic_config.audit_log, [fixture_entry(events, "fx-sqlijson-block")])
    args = ["exclusion", "add", "--rule", "942100", "--site", "app.localhost", "--target", "ARGS:json.sql"]
    assert cli.main(args) == 0
    out, err = capsys.readouterr()
    assert "added" in out and "WARNING: target ARGS:json.sql never seen" in err
    assert cli.main(["--json", *args]) == 0
    assert "never seen" in json.loads(capsys.readouterr().out)["warnings"][0]

    async def main():
        server = mcp_server.build(lambda: Service(basic_config, interface="mcp"))
        async with Client(server) as c:
            return await c.call_tool(
                "exclusion_add", {"rules": "942100", "site": "app.localhost", "target": "ARGS:json.sql"}
            )

    result = anyio.run(main)
    assert not result.is_error and "never seen" in result.structured_content["warnings"][0]


def test_target_warning_rest(basic_config, events, watcher):
    write_audit_log(basic_config.audit_log, [fixture_entry(events, "fx-sqlijson-block")])
    token = "test-token-0123456789abcdef"
    client = TestClient(create_app(token, basic_config))
    body = {"rules": "942100", "site": "app.localhost", "target": "ARGS:json.sql"}
    r = client.post("/api/exclusions", headers={"Authorization": f"Bearer {token}"}, json=body)
    assert r.status_code == 200 and "never seen" in r.json()["warnings"][0]
