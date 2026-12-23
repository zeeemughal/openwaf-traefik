# SPDX-License-Identifier: Apache-2.0
"""Events: the attack is the main category; network / country / list rules are tags (brief 0.1.3 E). A datacenter
request for /backup.sql.gz (930130) was listed as "Datacenter / 4107053" - the attack only visible in explain."""

import json
import sqlite3
import time
import zlib
from contextlib import closing

import pytest

from openwaf import collector

MODES = {"global_mode": "block", "hosts": {}, "thresholds": {}, "inbound_threshold": 5}


def msg(rule_id: str, text: str, tags: list[str], severity: str = "CRITICAL", prefix: str = "Warning.") -> str:
    tag_text = "".join(f' [tag "{t}"]' for t in tags)
    return (
        f'{prefix} Matched. [file "/rules/x.conf"] [line "1"] [id "{rule_id}"] [msg "{text}"] [data ""] '
        f'[severity "{severity}"]{tag_text} [hostname "a.example.com"] [uri "/x"] [unique_id "u"]'
    )


ANON = {
    name: msg(f"410705{n}", f"Anonymous network: {name}", ["openwaf", f"openwaf/anon-{name}"])
    for n, name in ((1, "tor"), (2, "vpn"), (3, "datacenter"))
}
SQLI = msg("942100", "SQL Injection Attack Detected via libinjection", ["attack-sqli", "paranoia-level/1"])
LFI = msg("930130", "Restricted File Access Attempt", ["attack-lfi", "paranoia-level/1"])
COUNTRY = msg("4105901", "Country blocked (global rule)", ["openwaf", "openwaf/country"])
ANOMALY = msg("949110", "Inbound Anomaly Score Exceeded (Total Score: 5)", ["anomaly-evaluation"])


def entry(messages: list[str], intercepted: bool, blocker: str = "", status: int = 403) -> dict:
    if blocker:
        messages = [m.replace("Warning.", "Access denied with code 403 (phase 2).") if f'"{blocker}"' in m else m
                    for m in messages]  # fmt: skip
    return {
        "transaction": {"transaction_id": f"t{time.monotonic_ns()}", "remote_address": "198.51.100.7"},
        "request": {"request_line": "GET /backup.sql.gz HTTP/1.1", "headers": {"Host": "a.example.com"}},
        "response": {"status": status if intercepted else 200},
        "audit_data": {"messages": messages, "action": {"intercepted": intercepted}},
    }


def classified(e: dict) -> tuple:
    label, category, rule_id, _msg, rule_ids, _score, network, tags = collector.classify(e, MODES)
    return label, category, rule_id, network, tags, rule_ids


def test_tor_plus_sqli_in_monitor_mode():
    """Tor = monitor (logged, let through) and an SQL injection: the event is the SQL injection, from Tor."""
    assert classified(entry([ANON["tor"], SQLI], intercepted=False)) == (
        "monitored", "SQL injection", "942100", "tor", "tor", "4107051,942100")  # fmt: skip


def test_datacenter_plus_930130_blocked_by_the_anomaly_score():
    """The honeypot case: a datacenter client asks for /backup.sql.gz (930130, score 5) - the CRS blocks."""
    e = entry([ANON["datacenter"], LFI, ANOMALY], intercepted=True, blocker="949110")
    assert classified(e) == ("blocked", "Local file inclusion", "930130", "datacenter", "datacenter", "4107053,930130")
    # also when the datacenter rule only monitors and nothing blocks
    e = entry([ANON["datacenter"], LFI], intercepted=False)
    assert classified(e)[1:5] == ("Local file inclusion", "930130", "datacenter", "datacenter")


def test_network_only_stays_a_network_event():
    e = entry([ANON["datacenter"]], intercepted=True, blocker="4107053")
    assert classified(e) == ("blocked", "Datacenter", "4107053", "datacenter", "datacenter", "4107053")
    e = entry([ANON["vpn"]], intercepted=False)
    assert classified(e)[1:5] == ("VPN", "4107052", "vpn", "vpn")


def test_country_and_several_networks_are_tags():
    e = entry([COUNTRY, ANON["vpn"], ANON["tor"], SQLI], intercepted=False)
    _label, category, rule_id, network, tags, _ids = classified(e)
    assert (category, rule_id, network, tags) == ("SQL injection", "942100", "tor,vpn", "tor,vpn,country")


def test_a_rule_that_decided_alone_keeps_the_event():
    """A body-limit block is not a context rule: it stays the event's category even with a CRS hit before it."""
    body = msg("4109012", "Body limit: request body larger than the limit", ["openwaf", "openwaf/body-limit"])
    scanner = msg("913100", "Found User-Agent associated with security scanner", ["attack-reputation-scanner"])
    e = entry([scanner, body], intercepted=True, blocker="4109012", status=413)
    assert classified(e)[1:3] == ("Body limit", "4109012")


def store_all(settings, entries) -> None:
    with collector.db(settings.db_file) as conn:
        for e in entries:
            assert collector.store(conn, e, MODES, lambda ip: "")
        conn.commit()


def test_filters_and_stats(settings):
    store_all(settings, [
        entry([ANON["tor"], SQLI], intercepted=False),
        entry([ANON["datacenter"], LFI, ANOMALY], intercepted=True, blocker="949110"),
        entry([ANON["datacenter"]], intercepted=True, blocker="4107053"),
        entry([SQLI, ANOMALY], intercepted=True, blocker="949110"),
    ])  # fmt: skip
    q = collector.query
    assert len(q(settings.db_file, network="datacenter")) == 2
    assert [e["category"] for e in q(settings.db_file, network="tor")] == ["SQL injection"]
    assert len(q(settings.db_file, category="SQL injection")) == 2
    assert len(q(settings.db_file, category="SQL injection", network="tor")) == 1
    event = q(settings.db_file, category="Local file inclusion")[0]
    assert event["network"] == "datacenter" and event["tags"] == ["datacenter"]
    assert q(settings.db_file, category="SQL injection", network="")[0]["tags"] in ([], ["tor"])
    stats = collector.stats(settings.db_file, 0, int(time.time()) + 60, 3600)
    assert stats["top_networks"] == [{"network": "datacenter", "count": 2}, {"network": "tor", "count": 1}]
    assert {c["category"]: c["count"] for c in stats["top_categories"]} == {
        "SQL injection": 2, "Local file inclusion": 1, "Datacenter": 1}  # fmt: skip


def test_service_validates_the_filters(basic_config):
    from openwaf.service import OpError, Service

    service = Service(basic_config)
    with pytest.raises(OpError, match="category must be one of"):
        service.logs(category="Nope", collect=False)
    with pytest.raises(OpError, match="network must be one of"):
        service.logs(network="relay", collect=False)
    assert service.logs(category="SQL injection", network="tor", collect=False) == []


def old_database(path: str, rows: list[dict]) -> None:
    """An events database written by 0.1.2: no network / tags columns, the network rule as the category."""
    with closing(sqlite3.connect(path)) as conn:
        _old_rows(conn, rows)


def _old_rows(conn: sqlite3.Connection, rows: list[dict]) -> None:
    conn.executescript(
        "CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT UNIQUE, ts INTEGER, site TEXT, ip TEXT, "
        "country TEXT, method TEXT, uri TEXT, status INTEGER, action TEXT, category TEXT, rule_id TEXT, "
        "rule_msg TEXT, rule_ids TEXT, score INTEGER, ua TEXT, detail BLOB);"
    )
    for n, e in enumerate(rows):
        detail = {"request": e["request"], "response": e["response"], "audit_data": e["audit_data"]}
        conn.execute(
            "INSERT INTO events(uid, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, "
            "rule_ids, score, ua, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"old{n}", int(time.time()), "a.example.com", "198.51.100.7", "", "GET", "/backup.sql.gz", 403,
             "monitored", "Datacenter", "4107053", "Anonymous network", "4107053,930130", 5, "",
             zlib.compress(json.dumps(detail).encode())),
        )  # fmt: skip
    conn.commit()


def test_backfill_of_older_events(settings):
    rows = [entry([ANON["datacenter"], LFI], intercepted=False) for _ in range(7)]
    rows.append(entry([ANON["datacenter"]], intercepted=True, blocker="4107053"))
    old_database(settings.db_file, rows)
    with collector.db(settings.db_file) as conn:  # adds the columns
        assert collector.backfill(conn, MODES, limit=3) == 3  # resumable, in batches
        first = collector.query(settings.db_file, action="all", limit=100)
        assert sum(1 for e in first if e["category"] == "Local file inclusion") == 3
        assert collector.backfill(conn, MODES, limit=100) == 5
        assert collector.backfill(conn, MODES) == 0  # done
    events = collector.query(settings.db_file, action="all", limit=100)
    assert sum(1 for e in events if e["category"] == "Local file inclusion") == 7
    assert all(e["network"] == "datacenter" and e["tags"] == ["datacenter"] for e in events)
    assert [e["category"] for e in events if e["rule_id"] == "4107053"] == ["Datacenter"]
    assert {e["action"] for e in events} == {"monitored"}  # action / score are not re-derived


def test_backfill_runs_in_the_collector(settings):
    rows = [entry([ANON["tor"], SQLI], intercepted=False)]
    old_database(settings.db_file, rows)
    from openwaf import config

    coll = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir)
    coll.run(config.Config())
    (event,) = collector.query(settings.db_file, action="all")
    assert (event["category"], event["network"]) == ("SQL injection", "tor")


def test_rest_cli_and_mcp_take_the_filters(basic_config, capsys):
    from fastapi.testclient import TestClient

    from openwaf import cli, mcp_server
    from openwaf.api import create_app
    from openwaf.service import Service

    store_all(basic_config, [entry([ANON["tor"], SQLI], intercepted=False), entry([SQLI], intercepted=False)])
    client = TestClient(create_app("test-token-0123456789abcdef", basic_config))
    h = {"Authorization": "Bearer test-token-0123456789abcdef"}
    events = client.get("/api/logs", params={"network": "tor", "category": "SQL injection"}, headers=h).json()
    assert [(e["category"], e["network"], e["tags"]) for e in events["events"]] == [("SQL injection", "tor", ["tor"])]
    assert client.get("/api/logs", params={"network": "relay"}, headers=h).status_code == 422
    assert client.get("/api/logs", params={"category": "Nope"}, headers=h).status_code == 400
    assert cli.main(["--json", "logs", "--network", "tor", "--category", "SQL injection"]) == 0
    assert [e["network"] for e in json.loads(capsys.readouterr().out)] == ["tor"]

    import anyio
    from mcp import Client

    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            return (await c.call_tool("logs", {"network": "tor", "category": "SQL injection"})).structured_content

    assert [e["network"] for e in anyio.run(main)["events"]] == ["tor"]


def test_cli_line_shows_the_tags():
    from openwaf import cli

    line = cli.format_event({"time": "t", "action": "monitored", "status": 200, "site": "a.example.com",
                             "ip": "198.51.100.7", "method": "GET", "uri": "/x", "rule_id": "942100",
                             "category": "SQL injection", "unique_id": "u", "tags": ["tor", "country"]})  # fmt: skip
    assert "[942100] SQL injection (tor, country) u" in line


def test_the_ui_knows_every_category_and_network():
    import re
    from pathlib import Path

    types = (Path(__file__).resolve().parents[2] / "ui" / "src" / "lib" / "api" / "types.ts").read_text()
    block = types[types.index("export const EVENT_CATEGORIES") :]
    block = block[: block.index("] as const;")]
    assert tuple(re.findall(r"'([^']+)'", block)) == collector.CATEGORIES
    networks = re.search(r"export const LOG_NETWORKS = \[([^\]]*)\]", types)
    assert networks and tuple(re.findall(r"'([^']+)'", networks.group(1))) == collector.NETWORKS


def test_old_database_opened_twice_at_once(settings):
    """Right after an upgrade the collector thread and a request can both add the new columns."""
    old_database(settings.db_file, [entry([SQLI], intercepted=False)])
    with closing(sqlite3.connect(settings.db_file)) as first, collector.db(settings.db_file):  # 2nd adds the columns
        first.close()
        orig = sqlite3.Connection.execute

        class Stale(sqlite3.Connection):  # sees the table before the other connection's ALTER: tries again
            def execute(self, sql, *args):  # type: ignore[override]
                if sql.startswith("PRAGMA table_info"):
                    return orig(self, "SELECT 1, 'id' WHERE 0")
                return orig(self, sql, *args)

        real_connect = sqlite3.connect
        sqlite3.connect = lambda *a, **k: real_connect(*a, factory=Stale, **k)  # type: ignore[assignment]
        try:
            collector.open_db(settings.db_file).close()  # "duplicate column name": ignored
        finally:
            sqlite3.connect = real_connect  # type: ignore[assignment]


def test_backfill_is_time_boxed(settings):
    old_database(settings.db_file, [entry([ANON["tor"], SQLI], intercepted=False) for _ in range(5)])
    with collector.db(settings.db_file) as conn:
        assert collector.backfill(conn, MODES, seconds=0) == 0  # nothing done, resumes next run
        assert collector.backfill(conn, MODES) == 5


def test_targets_are_the_variables_the_engine_names():
    from test_collector import INJECTED

    forged = INJECTED.replace('a"b', "x REQUEST_COOKIES ARGS:password", 1)
    plain = SQLI.replace('[data ""]', '[data "Matched Data: union found within ARGS:q: 1 union select"]')
    stored = {"audit_data": {"messages": [INJECTED, forged, plain]}}
    assert collector.suggest_targets(stored) == ["ARGS:q"]  # nothing from the forged names


def test_a_network_event_with_crs_noise_below_the_threshold_stays_the_network_event():
    """Review of #44, L1 (as in OpenWAF for aaPanel): a monitored datacenter request with one WARNING (score 3, under
    the threshold 5) is not an attack - the event stays Datacenter; the CRS rule is kept in rule_ids."""
    warning = msg("920350", "Host header is a numeric IP address", ["attack-protocol"], severity="WARNING")
    label, category, rule_id, _msg, rule_ids, score, network, tags = collector.classify(
        entry([ANON["datacenter"], warning], intercepted=False), MODES
    )
    assert (label, category, rule_id, score, network, tags) == (
        "monitored", "Datacenter", "4107053", 3, "datacenter", "datacenter")  # fmt: skip
    assert rule_ids == "4107053,920350"
    # at the threshold it is the attack
    two = [warning, msg("920280", "Request Missing a Host Header", ["attack-protocol"], severity="WARNING")]
    assert collector.classify(entry([ANON["datacenter"], *two], intercepted=False), MODES)[1] == "Protocol attack"
    # a site with a higher threshold: not yet
    high = {**MODES, "thresholds": {"a.example.com": 10}}
    assert collector.classify(entry([ANON["datacenter"], SQLI], intercepted=False), high)[1] == "Datacenter"


# Review of #45, M-2: the threshold gate applies to CRS rules only. OpenWAF's own rules and 200005 seen with a network
# rule still describe the event (as before #45).
RATE_COUNT = msg("4104024", "Rate limit exceeded [API count]: more than 2 requests in 10 s",
                 ["openwaf", "openwaf/ratelimit"])  # fmt: skip
NOT_INSPECTED = (
    'Warning. Match of "streq 0" against "TX:MSC_PCRE_LIMITS_EXCEEDED" required. [file "/etc/modsecurity.d/'
    'modsecurity.conf"] [line "68"] [id "200005"] '
    '[msg "ModSecurity internal error flagged: TX:MSC_PCRE_LIMITS_EXCEEDED"]'
)


def test_own_rules_with_a_network_rule_are_not_gated_by_the_threshold():
    # a datacenter client counted by a rate limit (count mode, not intercepted): the rate limit is the event
    label, category, rule_id, *_rest, network, _tags = collector.classify(
        entry([ANON["datacenter"], RATE_COUNT], intercepted=False), MODES
    )
    assert (label, category, rule_id, network) == ("counted", "Rate limit", "4104024", "datacenter")
    # a monitored request from a datacenter not fully inspected (PCRE limit): a security signal, not "Datacenter"
    label, category, rule_id, *_rest, network, _tags = collector.classify(
        entry([ANON["datacenter"], NOT_INSPECTED], intercepted=False), MODES
    )
    assert (label, category, rule_id, network) == ("monitored", "Not fully inspected", "200005", "datacenter")
    # ... and the CRS cases of L1 still hold: below the threshold the network rule, at it the attack
    warning = msg("920350", "Host header is a numeric IP address", ["attack-protocol"], severity="WARNING")
    assert collector.classify(entry([ANON["datacenter"], warning], intercepted=False), MODES)[1] == "Datacenter"
    assert collector.classify(entry([ANON["datacenter"], SQLI], intercepted=False), MODES)[1] == "SQL injection"
    # a rate limit and CRS noise together: the rate limit (the CRS noise does not decide)
    e = entry([ANON["tor"], warning, RATE_COUNT], intercepted=False)
    assert collector.classify(e, MODES)[1:3] == ("Rate limit", "4104024")


# Review of #45, M-1: the backfill uses the configured thresholds, like live events
@pytest.mark.parametrize(
    "yaml",
    ["inbound_threshold: 10\n", "sites:\n  a.example.com:\n    inbound_threshold: 10\n"],
    ids=["global", "per-site"],
)
def test_backfill_and_live_agree_with_a_higher_threshold(settings, yaml):
    from openwaf import config, sites

    cfg = config.loads(yaml)
    modes = sites.site_modes(cfg)
    e = entry([ANON["datacenter"], SQLI], intercepted=False)  # score 5: under 10, so not an attack
    live = collector.classify(e, modes)[1]
    assert live == "Datacenter"
    old_database(settings.db_file, [e])
    with collector.db(settings.db_file) as conn:
        conn.execute("UPDATE events SET category='SQL injection', rule_id='942100'")  # as v2 (threshold 5) left it
        conn.commit()
        assert collector.backfill(conn, modes) == 1
    (event,) = collector.query(settings.db_file, action="all")
    assert (event["category"], event["rule_id"]) == (live, "4107053")


def test_the_collector_backfills_with_the_configured_threshold(settings):
    from openwaf import config

    old_database(settings.db_file, [entry([ANON["datacenter"], SQLI], intercepted=False)])
    coll = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir)
    coll.run(config.loads("inbound_threshold: 10\n"))
    (event,) = collector.query(settings.db_file, action="all")
    assert event["category"] == "Datacenter"  # score 5 < 10: as a live event


def test_backfill_v3_redoes_rows_v2_already_converted(settings):
    """A database converted by the unreleased v2 (threshold 5 hard-coded): v3 re-derives those rows once,
    resumable and idempotent; rows stored after it started are not touched again."""
    modes = {**MODES, "inbound_threshold": 10}
    old_database(settings.db_file, [entry([ANON["datacenter"], SQLI], intercepted=False) for _ in range(4)])
    with collector.db(settings.db_file) as conn:
        conn.execute("UPDATE events SET category='SQL injection', rule_id='942100'")
        conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('backfill_v2', 'done')")
        conn.commit()
        assert collector.backfill(conn, modes, limit=3) == 3  # resumable
        assert collector.store(conn, entry([ANON["tor"], SQLI], intercepted=False), MODES, lambda ip: "")
        conn.commit()  # a live row after v3 started (stored with threshold 5): outside the backfill range
        assert collector.backfill(conn, modes) == 1
        assert collector.backfill(conn, modes) == 0  # done: idempotent
    events = collector.query(settings.db_file, action="all", limit=10)
    assert sorted(e["category"] for e in events) == ["Datacenter"] * 4 + ["SQL injection"]


# Re-review of #45, L-3: CRS response rules (95xxxx) never add to the inbound score, so the inbound threshold does not
# gate them - data leakage seen with a network rule is the event (as before #45)
LEAK = msg("951220", "SQL Information Leakage", ["attack-disclosure", "paranoia-level/1"], severity="ERROR")


def test_outbound_rules_with_a_network_rule_are_the_event():
    _label, category, rule_id, _msg, rule_ids, score, network, _tags = collector.classify(
        entry([ANON["datacenter"], LEAK], intercepted=False), MODES
    )
    assert (category, rule_id, score, network) == ("Data leakage", "951220", 0, "datacenter")
    assert rule_ids == "4107053,951220"
    # country + Tor, monitored: the same
    e = entry([COUNTRY, ANON["tor"], LEAK], intercepted=False)
    assert collector.classify(e, MODES)[1:3] == ("Data leakage", "951220")
    # with request noise under the threshold too: the leak (the noise does not decide)
    warning = msg("920350", "Host header is a numeric IP address", ["attack-protocol"], severity="WARNING")
    e = entry([ANON["vpn"], warning, LEAK], intercepted=False)
    assert collector.classify(e, MODES)[1:3] == ("Data leakage", "951220")
    # request noise alone stays the network event (L1), and the backfill gives the same answers
    e = entry([ANON["vpn"], warning], intercepted=False)
    assert collector.classify(e, MODES)[1] == "VPN"


def test_backfill_gives_data_leakage_too(settings):
    old_database(settings.db_file, [entry([ANON["datacenter"], LEAK], intercepted=False)])
    with collector.db(settings.db_file) as conn:
        assert collector.backfill(conn, MODES) == 1
    (event,) = collector.query(settings.db_file, action="all")
    assert (event["category"], event["rule_id"], event["network"]) == ("Data leakage", "951220", "datacenter")


def test_odd_rule_ids_are_not_crs_rules_and_never_raise():
    """Review of #46, I-2: "²".isdigit() is True but int("²") raises; "٣" (Arabic-Indic 3) is a digit int() accepts."""
    for odd in ("²", "٣٤٢١٠٠", "942100 ", "-942100", ""):
        m = {"id": odd, "severity": "CRITICAL"}
        assert not collector._inbound_crs_rule(m), odd
    forged = msg("²", "odd", ["attack-sqli"])
    _label, category, *_rest, score, _network, _tags = collector.classify(
        entry([ANON["datacenter"], forged], intercepted=False), MODES
    )
    # does not raise; not a CRS request rule: adds no score and is not gated (like any other non-CRS rule)
    assert (category, score) == ("SQL injection", 0)
    assert collector._inbound_crs_rule({"id": "942100"}) and collector._inbound_crs_rule({"id": "949999"})
    assert not collector._inbound_crs_rule({"id": "951220"}) and not collector._inbound_crs_rule({"id": "910000"})
