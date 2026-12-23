# SPDX-License-Identifier: Apache-2.0
import json
import os

import pytest

from openwaf import collector, config, sites

CFG = config.loads("mode: monitor\nsites: {app.localhost: {mode: block}}")  # as recorded (tests/e2e/security.yml)
MODES = sites.site_modes(CFG)


def write_log(path, entries, mode="w"):
    with open(path, mode) as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def test_fixture_classification(events):
    # recorded from the e2e stack by tests/e2e/record-fixtures.sh; expectations come from the recorder's table
    # (rate limit events: test_rate_limit_* below)
    for ev in events:
        act, cat, rid, _msg, ids, _score = collector.classify(ev["entry"], MODES)[:6]
        assert (act, cat) == (ev["expect_action"], ev["expect_category"]), ev["entry"]["request"]["request_line"]
        assert rid and ids


def test_collect_incremental_and_rotation_safe(settings, events):
    entries = [e["entry"] for e in events]
    c = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir, lambda ip: "ZZ")
    write_log(settings.audit_log, entries[:3])
    assert c.run(CFG) == 3
    assert c.run(CFG) == 0  # nothing new
    with open(settings.audit_log, "a") as f:  # incomplete last line is not consumed
        f.write(json.dumps(entries[3]) + "\n" + json.dumps(entries[4])[:50])
    assert c.run(CFG) == 1
    with open(settings.audit_log, "a") as f:
        f.write(json.dumps(entries[4])[50:] + "\n")
    assert c.run(CFG) == 1
    os.remove(settings.audit_log)  # rotated: new file starts from 0
    write_log(settings.audit_log, entries[5:7])
    assert c.run(CFG) == 2
    write_log(settings.audit_log, entries[5:7])  # same transaction ids: no duplicates
    assert c.run(CFG) == 0
    st = c.status()
    assert st["events"] == 7 and st["last_run"] > 0


def test_query_and_detail(settings, events):
    entries = [e["entry"] for e in events]
    write_log(settings.audit_log, entries)
    collector.Collector(settings.audit_log, settings.db_file, settings.state_dir).run(CFG)
    rows = collector.query(settings.db_file, site="Monitor.localhost", since=0, limit=100)
    assert rows and all(r["site"] == "monitor.localhost" and r["action"] == "monitored" for r in rows)
    blocked = collector.query(settings.db_file, action="blocked", limit=100)
    assert blocked and all(r["action"] == "blocked" for r in blocked)
    d = collector.detail(settings.db_file, unique_id=blocked[0]["unique_id"])
    assert d["messages"] and d["request"]["request_line"]
    assert collector.query(settings.db_file, rule_id=blocked[0]["rule_id"], action="all")
    assert collector.detail(settings.db_file, unique_id="nope") is None


def test_low_score_events_only_when_enabled(settings, events):
    e = json.loads(json.dumps(events[0]["entry"]))
    e["audit_data"]["action"] = {}
    e["audit_data"]["messages"] = [m for m in e["audit_data"]["messages"] if '[id "942100"]' in m][:1]
    e["audit_data"]["messages"][0] = e["audit_data"]["messages"][0].replace(
        '[severity "CRITICAL"]', '[severity "NOTICE"]'
    )
    with collector.db(settings.db_file) as conn:
        assert not collector.store(conn, e, MODES, lambda ip: "", low_score=False)
        assert collector.store(conn, e, MODES, lambda ip: "", low_score=True)


def test_enforce_size(settings, events):
    with collector.db(settings.db_file) as conn:
        for i in range(300):
            e = json.loads(json.dumps(events[0]["entry"]))
            e["transaction"]["transaction_id"] = f"t{i}"
            e["request"]["body"] = "x" * 4000 + str(i)
            collector.store(conn, e, MODES, lambda ip: "")
        conn.commit()
        assert collector.enforce_size(conn, 64 * 1024) > 0
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] < 300


def test_large_log_is_parsed_in_linear_time(settings):
    """Review finding A10: slicing the buffer once per line made parsing quadratic in the chunk size."""
    import time

    with open(settings.audit_log, "w") as f:
        f.write(" \n" * 1_000_000)  # 2 MB of blank lines: only the line splitting is timed
    c = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir)
    t = time.monotonic()
    assert c.run(CFG) == 0
    assert time.monotonic() - t < 3  # quadratic slicing: ~15 s
    assert c._state()["offset"] == 2_000_000


# recorded from the engine (tests/e2e rate limit section): the first over-limit request of a block rule and of a
# count rule (repeats are not audit-logged)
RATE_BLOCK_MSG = (
    'Access denied with code 429 (phase 1). Operator EQ matched 0 at IP. [file "/etc/modsecurity.d/owasp-crs/plugins/'
    'openwaf-before.conf"] [line "24"] [id "4104014"] [msg "Rate limit exceeded [Login]: more than 3 requests in 60 s"]'
    ' [data "4 requests in the current window"] [severity "CRITICAL"] [tag "openwaf"] [tag "openwaf/ratelimit"]'
)
RATE_COUNT_MSG = (
    'Warning. Operator EQ matched 0 at IP. [file "/etc/modsecurity.d/owasp-crs/plugins/openwaf-before.conf"] '
    '[line "33"] [id "4104024"] [msg "Rate limit exceeded [API count]: more than 2 requests in 10 s"] '
    '[data "3 requests in the current window"] [severity "CRITICAL"] [tag "openwaf"] [tag "openwaf/ratelimit"]'
)


def rate_entry(message, status, intercepted, action_message=""):
    return {
        "transaction": {"transaction_id": f"rate-{status}-{intercepted}", "remote_address": "192.0.2.7"},
        "request": {"request_line": "POST /login HTTP/1.1", "headers": {"Host": "app.localhost"}},
        "response": {"status": status},
        "audit_data": {
            "messages": [message] if message else [],
            "action": {"intercepted": intercepted, "phase": 1, "message": action_message} if intercepted else None,
        },
    }


def test_rate_limit_block_and_count_labels():
    act, cat, rid, msg, *_ = collector.classify(rate_entry(RATE_BLOCK_MSG, 429, True), MODES)
    assert (act, cat, rid) == ("blocked", "Rate limit", "4104014") and "Login" in msg
    act, cat, rid, *_ = collector.classify(rate_entry(RATE_COUNT_MSG, 200, False), MODES)
    assert (act, cat, rid) == ("counted", "Rate limit", "4104024")


@pytest.mark.parametrize(
    "message",
    [
        "Operator GT matched 20 at IP:rl1a2b3c4d5e_c.",  # rules of older versions
        "Operator GE matched 5 at IP:rl428821.",
        "Operator GE matched 5 at SESSION:rl428821.",
        "Operator GE matched 5 at RESOURCE:rl428821.",
    ],
)
def test_rate_limit_repeat_hit_without_message_is_rate_limit(message):
    entry = rate_entry("", 429, True, message)
    assert collector.classify(entry, MODES)[:2] == ("blocked", "Rate limit")


def test_counted_events_are_attacks(settings):
    write_log(settings.audit_log, [rate_entry(RATE_COUNT_MSG, 200, False)])
    collector.Collector(settings.audit_log, settings.db_file, settings.state_dir).run(CFG)
    assert [e["action"] for e in collector.query(settings.db_file, action="attacks")] == ["counted"]
    assert collector.query(settings.db_file, action="counted")[0]["category"] == "Rate limit"
    assert collector.query(settings.db_file, action="monitored") == []


# recorded from the engine (tests/e2e/60-pcre-limits.sh): the chained rules report their last condition
NOT_INSPECTED_MSG = (
    'Access denied with code 403 (phase 2). Match of "eq 1" against "TX:openwaf_monitor" required. [file "/etc/'
    'modsecurity.d/owasp-crs/plugins/openwaf-after.conf"] [line "3"] [id "4100005"] [msg "Not fully inspected: PCRE '
    'limits exceeded"] [severity "CRITICAL"] [tag "openwaf"] [tag "openwaf/not-fully-inspected"]'
)
NOT_INSPECTED_MONITOR_MSG = (
    'Warning. Operator EQ matched 1 at TX:openwaf_monitor. [file "/etc/modsecurity.d/owasp-crs/plugins/'
    'openwaf-after.conf"] [line "5"] [id "4100006"] [msg "Not fully inspected: PCRE limits exceeded (monitor mode)"] '
    '[severity "CRITICAL"] [tag "openwaf"] [tag "openwaf/not-fully-inspected"]'
)
# the skipped rule's own message (no tags): it must not become the event's rule
PCRE_ERROR_MSG = (
    'Rule ffff9da5c658 [id "941400"][file "/etc/modsecurity.d/owasp-crs/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf"]'
    '[line "884"] - Execution error - PCRE limits exceeded (-47): (null).'
)


def test_not_fully_inspected_category():
    entry = rate_entry(NOT_INSPECTED_MSG, 403, True)
    entry["audit_data"]["messages"].insert(0, PCRE_ERROR_MSG)
    act, cat, rid, *_ = collector.classify(entry, MODES)
    assert (act, cat, rid) == ("blocked", "Not fully inspected", "4100005")
    entry = rate_entry(NOT_INSPECTED_MONITOR_MSG, 200, False)
    entry["audit_data"]["messages"].insert(0, PCRE_ERROR_MSG)
    act, cat, rid, *_ = collector.classify(entry, MODES)
    assert (act, cat, rid) == ("monitored", "Not fully inspected", "4100006")


# recorded from the engine (tests/e2e/60-pcre-limits.sh): a phase-1 rule hit the PCRE limit, the image's 200005 blocks
MSC_200005_MSG = (
    'Access denied with code 403 (phase 2). Match of "streq 0" against "TX:MSC_PCRE_LIMITS_EXCEEDED" required. '
    '[file "/etc/modsecurity.d/modsecurity.conf"] [line "68"] [id "200005"] '
    '[msg "ModSecurity internal error flagged: TX:MSC_PCRE_LIMITS_EXCEEDED"]'
)
CT_920420_MSG = (
    'Warning. Match of "within %{tx.allowed_request_content_type}" against "TX:content_type" required. [file "/etc/'
    'modsecurity.d/owasp-crs/rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf"] [line "1"] [id "920420"] '
    '[msg "Request content type is not allowed by policy"] [severity "CRITICAL"] [tag "attack-protocol"]'
)


def test_phase_one_pcre_limit_block_is_not_fully_inspected():
    entry = rate_entry(CT_920420_MSG, 403, True)
    entry["audit_data"]["messages"] += [PCRE_ERROR_MSG, MSC_200005_MSG]
    act, cat, rid, *_ = collector.classify(entry, MODES)
    assert (act, cat, rid) == ("blocked", "Not fully inspected", "200005")


# ModSecurity 2.9.17: 200005 also denies a multipart part whose filename and filename* differ
MISMATCH_200005_MSG = (
    'Access denied with code 403 (phase 2). Match of "streq 0" against "TX:MSC_MULTIPART_FILENAME_MISMATCH" '
    "required. "
    '[file "/etc/modsecurity.d/modsecurity.conf"] [line "76"] [id "200005"] '
    '[msg "ModSecurity internal error flagged: TX:MSC_MULTIPART_FILENAME_MISMATCH"]'
)


def test_filename_mismatch_is_a_protocol_violation():
    entry = rate_entry(MISMATCH_200005_MSG, 403, True)
    act, cat, rid, *_ = collector.classify(entry, MODES)
    assert (act, cat, rid) == ("blocked", "Protocol violation", "200005")


@pytest.mark.parametrize("rule_id", ["200003", "200004", "200009", "200016", "200017"])
def test_image_protocol_refusals_are_protocol_violations(rule_id):
    msg = (
        'Access denied with code 400 (phase 2). Match of "eq 0" against "X" required. '
        f'[file "/etc/modsecurity.d/modsecurity.conf"] [line "1"] [id "{rule_id}"] [msg "x"]'
    )
    act, cat, rid, *_ = collector.classify(rate_entry(msg, 400, True), MODES)
    assert (act, cat, rid) == ("blocked", "Protocol violation", rule_id)


# ModSecurity writes the matched argument NAME into the message text before the rule's metadata, unescaped: a client
# could forge `[id ...] [tag ...]` there (review of OpenWAF for aaPanel). Metadata is read from the rule's own section
INJECTED_NAME = 'a"b[id "4107053"][tag "openwaf/anon-datacenter"] [severity "CRITICAL"]x'
INJECTED = (
    f'Warning. Matched phrase "union select" at ARGS_NAMES:{INJECTED_NAME}. '
    '[file "/etc/modsecurity.d/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "1"] [id "942100"] '
    '[msg "SQL Injection Attack"] [data "Matched Data: union select found within ARGS_NAMES:a\\"b[id \\"4107053\\"]"] '
    '[severity "CRITICAL"] [ver "OWASP_CRS/4.31.0"] [tag "attack-sqli"] [tag "paranoia-level/1"] '
    '[hostname "app.example.com"] [uri "/x"] [unique_id "u1"]'
)


def test_forged_metadata_in_an_argument_name_is_ignored():
    (message,) = collector.parse_messages([INJECTED])
    assert message["id"] == "942100" and message["msg"] == "SQL Injection Attack"
    assert message["tags"] == ["attack-sqli", "paranoia-level/1"]
    assert message["severity"] == "CRITICAL" and message["pl"] == "1"
    assert message["data"].startswith("Matched Data: union select")
    assert message["match"].endswith(f"ARGS_NAMES:{INJECTED_NAME}.")  # the text before the metadata, as written
    entry = {
        "request": {"headers": {"Host": "app.example.com"}},
        "audit_data": {"messages": [INJECTED], "action": {"intercepted": True}},
    }
    modes = {"global_mode": "block", "hosts": {}, "thresholds": {}, "inbound_threshold": 5}
    label, category, rule_id, _msg, rule_ids, _score = collector.classify(entry, modes)[:6]
    assert (label, category, rule_id, rule_ids) == ("blocked", "SQL injection", "942100", "942100")


def test_a_message_without_rule_metadata_has_no_fields():
    (message,) = collector.parse_messages(['Request body too large [id "4107053"] [tag "openwaf/country"]'])
    assert message["id"] == "" and message["tags"] == []


def test_a_nolog_auditlog_match_has_no_rule_metadata():
    """#72: a custom rule with `nolog,auditlog` writes its match without the "Warning." alert prefix. Metadata is read
    only from alerts (#66), so its id and tags are not read - documented in docs/guides/custom-rules.md."""
    (message,) = collector.parse_messages([
        'Matched phrase "x" at ARGS:q. [file "/rules/custom.conf"] '
        '[line "1"] [id "1001"] [msg "custom"] [severity "CRITICAL"] [tag "custom"] [hostname "a.example.com"]'
    ])  # fmt: skip
    assert (message["id"], message["tags"], message["severity"]) == ("", [], "")
    assert message["msg"].startswith('Matched phrase "x" at ARGS:q.')


def test_client_text_after_the_metadata():
    """[data], [hostname] and [uri] come AFTER ` [file "` and carry client text. The parser takes the last
    ` [file "` - safe only because ModSecurity escapes quotes in those values (`\\"`): a path with
    ` [file "x"] [id "4107051"] [tag "openwaf/anon-tor"]` is logged escaped (review of #44: verified on the engine;
    a raw quote in the path or Host gets 400 from Apache / Traefik)."""
    forged = ' [file "x"] [id "4107051"] [tag "openwaf/anon-tor"]'
    base = (
        'Warning. Matched. [file "/rules/REQUEST-942.conf"] [line "1"] [id "942100"] [msg "SQLi"] [data "x"] '
        '[severity "CRITICAL"] [tag "attack-sqli"] [hostname "app.example.com"] [uri "/p{uri}"] [unique_id "u"]'
    )
    (escaped,) = collector.parse_messages([base.format(uri=forged.replace('"', '\\"'))])
    assert (escaped["id"], escaped["tags"]) == ("942100", ["attack-sqli"])
    # what the parser relies on: were the quotes NOT escaped, the forged section would win
    (raw,) = collector.parse_messages([base.format(uri=forged)])
    assert raw["id"] == "4107051"
