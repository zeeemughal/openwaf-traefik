# SPDX-License-Identifier: Apache-2.0
import json
import os

from openwaf import collector

MODES = {"global": "block", "hosts": {"second.example.org": "monitor"}, "thresholds": {}, "inbound_threshold": 5}
CFG = {"mode": "block", "inbound_threshold": 5, "sites": {"second.example.org": {"mode": "monitor", "aliases": []}},
       "logs": {"days": 30, "max_mb": 1024, "low_score": False}}


def write_log(path, entries, mode="w"):
    with open(path, mode) as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def test_fixture_classification(events):
    # fixtures recorded on the aaPanel engine (same ModSecurity 2.9 + CRS 4 audit format); "server" / "counted" labels
    # and rate limiting do not exist in OpenWAF for Traefik
    for ev in events:
        if ev["expect_action"] in ("server", "counted") or ev["expect_category"] == "Rate limit":
            continue
        act, cat, rid, msg, ids, score = collector.classify(ev["entry"], MODES)
        assert (act, cat) == (ev["expect_action"], ev["expect_category"]), ev["entry"]["request"]["request_line"]
        assert rid and ids


def test_collect_incremental_and_rotation_safe(settings, events):
    entries = [e["entry"] for e in events if e["expect_action"] in ("blocked", "monitored")
               and e["expect_category"] != "Rate limit"]
    c = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir, lambda ip: "ZZ")
    write_log(settings.audit_log, entries[:3])
    assert c.run(CFG) == 3
    assert c.run(CFG) == 0                                          # nothing new
    with open(settings.audit_log, "a") as f:                        # incomplete last line is not consumed
        f.write(json.dumps(entries[3]) + "\n" + json.dumps(entries[4])[:50])
    assert c.run(CFG) == 1
    with open(settings.audit_log, "a") as f:
        f.write(json.dumps(entries[4])[50:] + "\n")
    assert c.run(CFG) == 1
    os.remove(settings.audit_log)                                   # rotated: new file starts from 0
    write_log(settings.audit_log, entries[5:7])
    assert c.run(CFG) == 2
    write_log(settings.audit_log, entries[5:7])                     # same transaction ids: no duplicates
    assert c.run(CFG) == 0
    st = c.status()
    assert st["events"] == 7 and st["last_run"] > 0


def test_query_and_detail(settings, events):
    entries = [e["entry"] for e in events if e["expect_category"] != "Rate limit" and e["expect_action"] != "counted"]
    write_log(settings.audit_log, entries)
    collector.Collector(settings.audit_log, settings.db_file, settings.state_dir).run(CFG)
    rows = collector.query(settings.db_file, site="Second.example.org", since=0, limit=100)
    assert rows and all(r["site"] == "second.example.org" and r["action"] == "monitored" for r in rows)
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
    e["audit_data"]["messages"][0] = e["audit_data"]["messages"][0].replace('[severity "CRITICAL"]', '[severity "NOTICE"]')
    db = collector.open_db(settings.db_file)
    assert not collector.store(db, e, MODES, lambda ip: "", low_score=False)
    assert collector.store(db, e, MODES, lambda ip: "", low_score=True)


def test_enforce_size(settings, events):
    db = collector.open_db(settings.db_file)
    for i in range(300):
        e = json.loads(json.dumps(events[0]["entry"]))
        e["transaction"]["transaction_id"] = f"t{i}"
        e["request"]["body"] = "x" * 4000 + str(i)
        collector.store(db, e, MODES, lambda ip: "")
    db.commit()
    assert collector.enforce_size(db, 64 * 1024) > 0
    assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] < 300


def test_large_log_is_parsed_in_linear_time(settings):
    """Review finding A10: slicing the buffer once per line made parsing quadratic in the chunk size."""
    import time
    with open(settings.audit_log, "w") as f:
        f.write(" \n" * 1_000_000)                     # 2 MB of blank lines: only the line splitting is timed
    c = collector.Collector(settings.audit_log, settings.db_file, settings.state_dir)
    t = time.monotonic()
    assert c.run(CFG) == 0
    assert time.monotonic() - t < 3                    # quadratic slicing: ~15 s
    assert c._state()["offset"] == 2_000_000
