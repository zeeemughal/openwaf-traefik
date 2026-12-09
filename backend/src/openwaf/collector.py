# SPDX-License-Identifier: Apache-2.0
"""Audit log collector and log queries (ported from OpenWAF for aaPanel `collector.py` / `stats.py`).

Reads the engine's ModSecurity JSON audit log (one JSON object per line) incrementally and stores one row per
transaction in SQLite. Rotation-safe (inode / size change -> start from 0), truncates the log in place once it is
fully read and big, keeps the database under a size cap and deletes events older than `logs.days`.

Labels (events.action):
  blocked    stopped by the engine (intercepted)
  monitored  over the anomaly threshold or an OpenWAF rule matched, but let through (monitor mode)
  logged     rules matched below the threshold (stored only with logs.low_score)
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import sqlite3
import time
import zlib
from datetime import datetime

from . import sites
from .util import norm_host

ROTATE_BYTES = 20 * 1024 * 1024
READ_CHUNK = 1024 * 1024
COMMIT_EVERY = 500
MAX_BODY = 64 * 1024
SEVERITY_POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
SEVERITY_NUM = {
    "0": "EMERGENCY",
    "1": "ALERT",
    "2": "CRITICAL",
    "3": "ERROR",
    "4": "WARNING",
    "5": "NOTICE",
    "6": "INFO",
    "7": "DEBUG",
}
SUMMARY_IDS = {"949110", "959100", "980170", "980099", "949111", "959101", "200002"}
LOG_ACTIONS = ("blocked", "monitored", "logged")

CATEGORY_TAGS = [
    ("openwaf/ip-block", "IP block list"),
    ("openwaf/country", "Country block"),
    ("openwaf/direct-ip", "Direct IP access"),
    ("openwaf/anon-tor", "Tor"),
    ("openwaf/anon-vpn", "VPN"),
    ("openwaf/anon-datacenter", "Datacenter"),
    ("openwaf/access", "Access rule"),
    ("attack-sqli", "SQL injection"),
    ("attack-xss", "XSS"),
    ("attack-rce", "Remote code execution"),
    ("attack-lfi", "Local file inclusion"),
    ("attack-rfi", "Remote file inclusion"),
    ("attack-injection-php", "PHP injection"),
    ("language-php", "PHP injection"),
    ("attack-injection-java", "Java attack"),
    ("language-java", "Java attack"),
    ("attack-fixation", "Session fixation"),
    ("attack-ssrf", "SSRF"),
    ("attack-injection-generic", "Generic injection"),
    ("attack-generic", "Generic injection"),
    ("attack-multipart-header", "Protocol attack"),
    ("attack-protocol", "Protocol attack"),
    ("attack-reputation-scanner", "Scanner"),
    ("attack-disclosure", "Data leakage"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  uid TEXT UNIQUE,
  ts INTEGER,
  site TEXT, ip TEXT, country TEXT, method TEXT, uri TEXT, status INTEGER,
  action TEXT, category TEXT, rule_id TEXT, rule_msg TEXT, rule_ids TEXT,
  score INTEGER, ua TEXT, detail BLOB);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip, ts);
CREATE INDEX IF NOT EXISTS ev_site ON events(site, ts);
CREATE INDEX IF NOT EXISTS ev_action ON events(action, ts);
"""

MSG_FIELD_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
TARGET_RE = re.compile(
    r"\b((?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|"
    r"REQUEST_HEADERS_NAMES|FILES|FILES_NAMES|XML|REQUEST_BODY|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING)"
    r"(?::[A-Za-z0-9_\-\.\[\]/@]+)?)"
)


def open_db(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fresh = not os.path.exists(path)
    db = sqlite3.connect(path, timeout=30)
    if fresh:
        db.execute("PRAGMA auto_vacuum=INCREMENTAL")  # must be set before the first table exists
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def enforce_size(db, max_bytes):
    """Delete the oldest events until the database fits in max_bytes (90% target). Returns rows deleted."""
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    free = db.execute("PRAGMA freelist_count").fetchone()[0]
    used = (pages - free) * page_size
    if max_bytes <= 0 or used <= max_bytes:
        return 0
    rows = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    if not rows:
        return 0
    keep = int(rows * (max_bytes * 0.9) / used)
    drop = max(rows - keep, 1)
    db.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY ts, id LIMIT ?)", (drop,))
    db.commit()
    db.execute("PRAGMA incremental_vacuum").fetchall()
    return drop


def parse_messages(messages):
    out = []
    for m in messages or []:
        if not isinstance(m, str):
            continue
        fields, tags = {}, []
        for k, v in MSG_FIELD_RE.findall(m):
            v = v.replace('\\"', '"')
            if k == "tag":
                tags.append(v)
            elif k not in fields:
                fields[k] = v
        first = m.find(" [")
        prefix = m[:first] if first > 0 else m
        sev = fields.get("severity", "")
        sev = SEVERITY_NUM.get(sev, sev)
        out.append(
            {
                "id": fields.get("id", ""),
                "msg": fields.get("msg", prefix[:200]),
                "data": fields.get("data", ""),
                "severity": sev,
                "tags": tags,
                "file": os.path.basename(fields.get("file", "")),
                "match": prefix[:500],
                "pl": next((t.split("/")[-1] for t in tags if t.startswith("paranoia-level/")), ""),
            }
        )
    return out


def suggest_targets(entry):
    """Candidate exclusion targets (e.g. ARGS:comment) found in the matched rule messages."""
    found = []
    for m in (entry.get("audit_data", {}) or {}).get("messages", []) or []:
        if not isinstance(m, str):
            continue
        for t in TARGET_RE.findall(m):
            if t not in found:
                found.append(t)
    return found[:10]


def categorize(msgs):
    tags = [t for m in msgs for t in m["tags"]]
    for tag, name in CATEGORY_TAGS:
        if tag in tags:
            return name
    for m in msgs:
        if m["id"].startswith("92"):
            return "Protocol violation"
        if m["id"].startswith("913"):
            return "Scanner"
    return "Other"


def header(headers, name):
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v if isinstance(v, str) else str(v)
    return ""


def classify(entry, modes):
    """-> (action, category, top rule id, top rule msg, all rule ids, anomaly score)."""
    ad = entry.get("audit_data", {}) or {}
    msgs = parse_messages(ad.get("messages", []))
    action = ad.get("action", {}) or {}
    intercepted = bool(action.get("intercepted"))
    real = [m for m in msgs if m["id"] and m["id"] not in SUMMARY_IDS]
    own_hit = any(m["id"].startswith("41") for m in real)
    score = 0
    for m in real:
        try:
            i = int(m["id"])
        except ValueError:
            continue
        if 911000 <= i < 949000:
            score += SEVERITY_POINTS.get(m["severity"].upper(), 0)
    host = norm_host(header((entry.get("request") or {}).get("headers"), "host"))
    thr = sites.host_threshold(modes, host)
    if intercepted:
        act = "blocked"
    elif score >= thr or own_hit:
        act = "monitored"
    else:
        act = "logged"
    pool = real
    if intercepted and not real:
        top = {"id": "", "msg": (action.get("message") or "")[:200], "tags": []}
        for m in msgs:
            if m["id"] in ("949110", "959100"):
                top = m
    else:
        # describe a blocked request by the rule that blocked it: an OpenWAF rule (41xxxxx) or, for the CRS anomaly
        # block, the strongest CRS rule
        blocker = next((m["id"] for m in msgs if m["match"].startswith("Access denied")), "")
        if intercepted and blocker.startswith("41"):
            pool = [m for m in real if m["id"] == blocker] or real
        elif intercepted and blocker in ("949110", "959100"):
            pool = [m for m in real if not m["id"].startswith("41")] or real

        def rank(m):
            return (SEVERITY_POINTS.get(m["severity"].upper(), 0), 1 if m["id"].startswith("41") else 0)

        top = max(pool, key=rank) if pool else (msgs[0] if msgs else {"id": "", "msg": "", "tags": []})
    cat = categorize([top]) if top.get("tags") else ""
    if not cat or cat == "Other":
        cat = categorize(pool or msgs)
    ids = []
    for m in real:
        if m["id"] not in ids:
            ids.append(m["id"])
    return act, cat, top.get("id", ""), top.get("msg", ""), ",".join(ids), score


def parse_time(s):
    for fmt in ("%d/%b/%Y:%H:%M:%S.%f %z", "%d/%b/%Y:%H:%M:%S %z"):
        try:
            return int(datetime.strptime(s, fmt).timestamp())
        except (TypeError, ValueError):
            pass
    return int(time.time())


def store(db, entry, modes, geo_lookup, low_score=False):
    tr = entry.get("transaction", {}) or {}
    req = entry.get("request", {}) or {}
    resp = entry.get("response", {}) or {}
    uid = tr.get("transaction_id") or tr.get("id") or ""
    act, cat, rid, rmsg, rids, score = classify(entry, modes)
    if act == "logged" and not low_score:
        return False
    line = req.get("request_line", "") or ""
    parts = line.split(" ")
    method = parts[0] if parts else ""
    uri = parts[1] if len(parts) > 1 else ""
    host = norm_host(header(req.get("headers"), "host"))
    ip = tr.get("remote_address", "")
    body = req.get("body")
    if isinstance(body, list):
        body = "\n".join(x if isinstance(x, str) else json.dumps(x) for x in body)
    if isinstance(body, str) and len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n... [truncated]"
    detail = {
        "transaction": tr,
        "request": {"request_line": line, "headers": req.get("headers", {}), "body": body or ""},
        "response": {"status": resp.get("status"), "headers": resp.get("headers", {})},
        "audit_data": {k: v for k, v in (entry.get("audit_data", {}) or {}).items() if k != "stopwatch"},
    }
    try:
        cur = db.execute(
            "INSERT OR IGNORE INTO events(uid, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, "
            "rule_ids, score, ua, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                uid or None,
                parse_time(tr.get("time", "")),
                host,
                ip,
                geo_lookup(ip),
                method,
                uri[:2000],
                int(resp.get("status") or 0),
                act,
                cat,
                rid,
                rmsg[:300],
                rids,
                score,
                header(req.get("headers"), "user-agent")[:500],
                zlib.compress(json.dumps(detail, ensure_ascii=False).encode("utf-8"), 6),
            ),
        )
    except sqlite3.Error:
        return False
    return cur.rowcount > 0


class Collector:
    def __init__(self, audit_log, db_path, state_dir, geo_lookup=None):
        self.audit_log = audit_log
        self.db_path = db_path
        self.state_file = os.path.join(state_dir, "collector.json")
        self.lock_file = os.path.join(state_dir, "collector.lock")
        self.geo_lookup = geo_lookup or (lambda ip: "")

    def _state(self):
        try:
            with open(self.state_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save(self, st):
        os.makedirs(os.path.dirname(self.state_file), exist_ok=True)
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, self.state_file)

    def run(self, cfg, block=True):
        """Collect new audit log entries. Returns the number of stored events."""
        os.makedirs(os.path.dirname(self.lock_file), exist_ok=True)
        with open(self.lock_file, "w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | (0 if block else fcntl.LOCK_NB))
            except OSError:
                return 0
            try:
                return self._run(cfg)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _run(self, cfg):
        st = self._state()
        logs = cfg.get("logs") or {}
        n = 0
        if os.path.exists(self.audit_log):
            s = os.stat(self.audit_log)
            offset = st.get("offset", 0)
            if st.get("inode") != s.st_ino or s.st_size < offset:
                offset = 0
            if s.st_size > offset:
                n, offset = self._read(offset, sites.site_modes(cfg), bool(logs.get("low_score")))
            st.update({"inode": s.st_ino, "offset": offset})
            try:  # rotate: once everything is read and the file is big, truncate it in place
                s2 = os.stat(self.audit_log)
                if s2.st_size >= ROTATE_BYTES and s2.st_size == offset:
                    os.truncate(self.audit_log, 0)
                    st["offset"] = 0
            except OSError:
                pass
        st["last_run"] = int(time.time())
        self._maintenance(st, logs)
        self._save(st)
        return n

    def _read(self, offset, modes, low_score):
        db = open_db(self.db_path)
        n = 0
        dec = json.JSONDecoder()
        try:
            with open(self.audit_log, "rb") as f:
                f.seek(offset)
                buf = b""
                while chunk := f.read(READ_CHUNK):
                    lines = (buf + chunk).split(b"\n")
                    buf = lines.pop()  # incomplete last line: read again with the next chunk
                    for raw in lines:
                        line = raw.strip()
                        if not line:
                            continue
                        try:
                            entry, _ = dec.raw_decode(line.decode("utf-8", "replace"))
                        except ValueError:
                            continue
                        if isinstance(entry, dict) and store(db, entry, modes, self.geo_lookup, low_score):
                            n += 1
                            if n % COMMIT_EVERY == 0:
                                db.commit()
                offset = f.tell() - len(buf)  # an incomplete last line is read again next time
            db.commit()
        finally:
            db.close()
        return n, offset

    def _maintenance(self, st, logs):
        now = int(time.time())
        if now - st.get("last_size_check", 0) >= 600:
            db = open_db(self.db_path)
            enforce_size(db, int(logs.get("max_mb", 1024) or 1024) * 1024 * 1024)
            db.close()
            st["last_size_check"] = now
        if now - st.get("last_cleanup", 0) >= 3600:
            db = open_db(self.db_path)
            db.execute("DELETE FROM events WHERE ts < ?", (now - int(logs.get("days", 30) or 30) * 86400,))
            db.commit()
            db.execute("PRAGMA incremental_vacuum").fetchall()
            db.close()
            st["last_cleanup"] = now

    def status(self):
        st = self._state()
        out = {"last_run": st.get("last_run", 0), "events": 0}
        if os.path.exists(self.db_path):
            db = open_db(self.db_path)
            out["events"] = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            out["blocked_24h"] = db.execute(
                "SELECT COUNT(*) FROM events WHERE action='blocked' AND ts>=?", (int(time.time()) - 86400,)
            ).fetchone()[0]
            db.close()
        return out


# ---- queries ----
COLS = "id, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, score, ua, uid"


def _row(r):
    return {
        "id": r[0],
        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[1])),
        "ts": r[1],
        "site": r[2],
        "ip": r[3],
        "country": r[4] or "",
        "method": r[5],
        "uri": r[6],
        "status": r[7],
        "action": r[8],
        "category": r[9],
        "rule_id": r[10],
        "rule_msg": r[11],
        "score": r[12],
        "ua": r[13],
        "unique_id": r[14],
    }


def query(db_path, site="", ip="", action="attacks", rule_id="", since=0, limit=50):
    """Recent events, newest first. action: attacks (blocked+monitored) | blocked | monitored | logged | all."""
    where, params = ["ts>=?"], [int(since)]
    if action == "attacks":
        where.append("action IN ('blocked','monitored')")
    elif action in LOG_ACTIONS:
        where.append("action=?")
        params.append(action)
    if site:
        where.append("site=?")
        params.append(norm_host(site))
    if ip:
        where.append("ip=?")
        params.append(ip.strip())
    if rule_id:
        where.append("(',' || rule_ids || ',') LIKE ?")
        params.append("%," + rule_id.strip() + ",%")
    db = open_db(db_path)
    try:
        rows = db.execute(
            f"SELECT {COLS} FROM events WHERE {' AND '.join(where)} ORDER BY ts DESC, id DESC LIMIT ?",
            params + [max(1, min(int(limit), 1000))],
        ).fetchall()
    finally:
        db.close()
    return [_row(r) for r in rows]


def detail(db_path, unique_id="", event_id=None):
    db = open_db(db_path)
    try:
        if event_id is not None:
            r = db.execute(f"SELECT {COLS}, rule_ids, detail FROM events WHERE id=?", (int(event_id),)).fetchone()
        else:
            r = db.execute(f"SELECT {COLS}, rule_ids, detail FROM events WHERE uid=?", (unique_id,)).fetchone()
    finally:
        db.close()
    if not r:
        return None
    out = _row(r)
    try:
        d = json.loads(zlib.decompress(r[16]).decode("utf-8", "replace"))
    except (zlib.error, ValueError, TypeError):
        d = {}
    ad = d.get("audit_data", {}) or {}
    out.update(
        {
            "rule_ids": r[15],
            "request": d.get("request", {}),
            "messages": parse_messages(ad.get("messages", []) or []),
            "targets": suggest_targets(d),
        }
    )
    return out
