# SPDX-License-Identifier: Apache-2.0
"""Audit log collector and log queries.

Reads the engine's ModSecurity JSON audit log (one JSON object per line) incrementally and stores one row per
transaction in SQLite. Rotation-safe (inode / size change -> start from 0), truncates the log in place once it is
fully read and big, keeps the database under a size cap and deletes events older than `logs.days`.

Labels (events.action):
  blocked    stopped by the engine (intercepted)
  monitored  over the anomaly threshold or an OpenWAF rule matched, but let through (monitor mode)
  counted    a rate limit in `count` mode was exceeded (log only, by design)
  logged     rules matched below the threshold (stored only with logs.low_score)
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import sqlite3
import time
import zlib
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import datetime
from typing import Any, TypedDict

from . import ruleids, scoping, sites
from .choices import ATTACK_ACTIONS, ENGINE_AUTH_STATUS, LOG_NETWORKS, MAX_LOG_LIMIT, STORED_ACTIONS
from .config import Config
from .util import norm_host

log = logging.getLogger(__name__)

ROTATE_BYTES = 20 * 1024 * 1024  # truncate the audit log in place once fully read and this big
READ_CHUNK = 1024 * 1024
COMMIT_EVERY = 500  # rows per transaction while collecting
MAX_BODY = 64 * 1024  # request body kept per event
MAX_URI, MAX_MSG, MAX_UA = 2000, 300, 500
SIZE_CHECK_EVERY = 600  # seconds between database size checks
CLEANUP_EVERY = 3600  # seconds between deleting events older than logs.days
SIZE_TARGET = 0.9  # shrink to 90% of logs.max_mb
SQLITE_TIMEOUT = 30
ZLIB_LEVEL = 6
SEVERITY_POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
SEVERITY_NUM = {
    "0": "EMERGENCY", "1": "ALERT", "2": "CRITICAL", "3": "ERROR",
    "4": "WARNING", "5": "NOTICE", "6": "INFO", "7": "DEBUG",
}  # fmt: skip
# engine/waf-vhosts.conf answered 400 for these (a body the engine could not finish parsing, an engine error before
# phase 2), in block and monitor mode; phase-5 rules logged it (generator.body_unparsed_rules)
REFUSED_BEFORE_PHASE2 = {str(ruleids.BODY_UNPARSED), str(ruleids.BODY_UNPARSED_MONITOR), str(ruleids.BODY_ENGINE_ERROR)}
SUMMARY_IDS = {"949110", "959100", "980170", "980099", "949111", "959101", "200002"}

CATEGORY_TAGS = [
    ("openwaf/ratelimit", "Rate limit"),
    ("openwaf/ip-block", "IP block list"),
    ("openwaf/country", "Country block"),
    ("openwaf/direct-ip", "Direct IP access"),
    ("openwaf/anon-tor", "Tor"),
    ("openwaf/anon-vpn", "VPN"),
    ("openwaf/anon-datacenter", "Datacenter"),
    ("openwaf/access", "Access rule"),
    ("openwaf/body-limit", "Body limit"),
    ("openwaf/too-many-fields", "Too many fields"),
    ("openwaf/not-fully-inspected", "Not fully inspected"),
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
    ("openwaf/multipart", "Protocol violation"),
]

# OpenWAF rules that say WHO sent a request (its network, country, a list), not WHAT it is: when a request also hit
# attack rules (the CRS), the attack is the event's category and rule, and these become tags (events.network for the
# Tor / VPN / datacenter lists, events.tags for all of them). Only these fixed values are stored - never tag text.
CONTEXT_TAGS = {
    "openwaf/anon-tor": "tor",
    "openwaf/anon-vpn": "vpn",
    "openwaf/anon-datacenter": "datacenter",
    "openwaf/country": "country",
    "openwaf/ip-block": "ip-block",
    "openwaf/direct-ip": "direct-ip",
}
NETWORKS = LOG_NETWORKS
# every category an event can have (log filters)
CATEGORIES = tuple(
    dict.fromkeys(
        [name for _tag, name in CATEGORY_TAGS]
        + [
            "Body limit",
            "Too many fields",
            "Protocol violation",
            "Scanner",
            "Not fully inspected",
            "Rate limit",
            "Other",
        ]
    )
)
CONTEXT_VALUES = tuple(dict.fromkeys(CONTEXT_TAGS.values()))
SCHEMA_VERSION = 2  # 2: events.network / events.tags, attack-first categories (backfilled: backfill())

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  uid TEXT UNIQUE,
  ts INTEGER,
  site TEXT, ip TEXT, country TEXT, method TEXT, uri TEXT, status INTEGER,
  action TEXT, category TEXT, rule_id TEXT, rule_msg TEXT, rule_ids TEXT,
  score INTEGER, ua TEXT, detail BLOB, network TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip, ts);
CREATE INDEX IF NOT EXISTS ev_site ON events(site, ts);
CREATE INDEX IF NOT EXISTS ev_action ON events(action, ts);
"""

# a repeat hit of a rate limit (no rule message): its counter variable (older versions: IP:rl<hash>_c / _ban)
RATE_REPEAT_RE = re.compile(r"\b(?:IP|RESOURCE|SESSION|USER):rl[0-9a-f]+(?:_(?:c|ban))?\b", re.I)
SECRET_HEADER = "x-openwaf-key"  # the plugin's engine key (enginekey.py)
# never stored, whatever the engine logged: the engine key and credentials (the web UI's API token, Basic auth)
SECRET_HEADERS = frozenset({SECRET_HEADER, "authorization", "proxy-authorization"})
# the engine's answer to a request without a valid engine key (ruleids.ENGINE_AUTH_STATUS, reserved for that rule):
# its sender is not the plugin, so its address (X-Real-Ip) and content are made up - never stored. The rule writes no
# audit log entry at all; this is the defence in depth (hand-written rules, SecAuditEngine forced on). The response
# status is the engine's, never the client's, unlike anything in the messages or the request.
REFUSED_STATUS = ENGINE_AUTH_STATUS
METADATA_START = ' [file "'  # where ModSecurity's rule metadata starts in a message (parse_messages)
# Rule metadata is read only from the engine's alerts (msc_alert: a rule match "Warning." or an interception
# "Access ..." / "Paused Access"). Every other message the engine writes into the audit log - about a request body it
# could not parse or accept, an @ipMatch value that is not an IP, libxml2 schema / DTD errors ... - has no rule section,
# and some quote request data as it is (quotes not escaped), so their text is never searched for metadata.
ALERT_PREFIX_RE = re.compile(
    r"Warning\.|Access denied |Access allowed|Access to (?:phase|request) allowed|Paused Access"
)
MSG_FIELD_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
TARGET_RE = re.compile(
    r"\b((?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|"
    r"REQUEST_HEADERS_NAMES|FILES|FILES_NAMES|XML|REQUEST_BODY|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING)"
    r"(?::[A-Za-z0-9_\-\.\[\]/@]+)?)"
)


class Message(TypedDict):
    id: str
    msg: str
    data: str
    severity: str
    tags: list[str]
    file: str
    match: str
    pl: str


class Event(TypedDict):
    id: int
    time: str
    ts: int
    site: str
    ip: str
    country: str
    method: str
    uri: str
    status: int
    action: str
    category: str
    rule_id: str
    rule_msg: str
    score: int
    ua: str
    unique_id: str
    network: str  # tor | vpn | datacenter (comma-separated if several), "" = none
    tags: list[str]  # context rules the request also hit (CONTEXT_VALUES): network, country, IP list, direct IP


class EventDetail(Event, total=False):
    rule_ids: str
    request: dict[str, Any]
    messages: list[Message]
    targets: list[str]


def open_db(path: str) -> sqlite3.Connection:
    """Open (and create) the events database. Close it (contextlib.closing / db())."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fresh = not os.path.exists(path)
    conn = sqlite3.connect(path, timeout=SQLITE_TIMEOUT)
    try:
        _prepare(conn, fresh)
    except BaseException:
        conn.close()
        raise
    return conn


def _prepare(conn: sqlite3.Connection, fresh: bool) -> None:
    """open_db: the schema, and the columns of newer versions for an old database."""
    if fresh:
        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")  # must be set before the first table exists
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    for column in ("network", "tags"):  # a database of 0.1.2 or older: CREATE IF NOT EXISTS adds no columns
        if column not in columns:
            try:
                conn.execute(f"ALTER TABLE events ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError as error:  # another connection added it a moment ago
                if "duplicate column" not in str(error):
                    raise
    conn.execute("CREATE INDEX IF NOT EXISTS ev_category ON events(category, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS ev_network ON events(network, ts)")
    conn.commit()


@contextmanager
def db(path: str) -> Iterator[sqlite3.Connection]:
    with closing(open_db(path)) as conn:
        yield conn


def enforce_size(conn: sqlite3.Connection, max_bytes: int) -> int:
    """Delete the oldest events until the database fits in max_bytes (SIZE_TARGET). Returns rows deleted."""
    page_size = conn.execute("PRAGMA page_size").fetchone()[0]
    pages = conn.execute("PRAGMA page_count").fetchone()[0]
    free = conn.execute("PRAGMA freelist_count").fetchone()[0]
    used = (pages - free) * page_size
    if max_bytes <= 0 or used <= max_bytes:
        return 0
    rows = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    if not rows:
        return 0
    keep = int(rows * (max_bytes * SIZE_TARGET) / used)
    drop = max(rows - keep, 1)
    conn.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY ts, id LIMIT ?)", (drop,))
    conn.commit()
    conn.execute("PRAGMA incremental_vacuum").fetchall()
    log.info("log database over %d bytes: deleted the %d oldest events", max_bytes, drop)
    return int(drop)


def parse_messages(messages: Any) -> list[Message]:
    """ModSecurity message strings -> fields (id, msg, data, severity, tags, ...)."""
    out: list[Message] = []
    for message in messages or []:
        if not isinstance(message, str):
            continue
        fields: dict[str, str] = {}
        tags = []
        # ModSecurity writes the matched argument NAME into the text before the metadata unescaped, so a client can
        # put `[id "..."] [tag "..."]` there: the metadata is read only from the rule's own section, which starts at
        # the last ` [file "`. That section also carries client text after the rule's fields - [data "..."],
        # [hostname "..."], [uri "..."] - and taking the LAST ` [file "` is safe only because ModSecurity escapes the
        # quotes in those values (`\"`), so no client text there can contain ` [file "` itself (verified on the
        # engine: tests/test_collector.py, test_client_text_after_the_metadata; Apache / Traefik also refuse a raw
        # quote in the path or Host with 400). Messages that are not alerts have no rule section and may quote request
        # data unescaped: no metadata is read from them at all (ALERT_PREFIX_RE). A message always starts with the
        # engine's own text, never with client text.
        start = message.rfind(METADATA_START) if ALERT_PREFIX_RE.match(message) else -1
        metadata = message[start:] if start >= 0 else ""
        for key, value in MSG_FIELD_RE.findall(metadata):
            value = value.replace('\\"', '"')
            if key == "tag":
                tags.append(value)
            elif key not in fields:
                fields[key] = value
        prefix = message[:start] if start >= 0 else message
        severity = fields.get("severity", "")
        out.append(
            {
                "id": fields.get("id", ""),
                "msg": fields.get("msg", prefix[:200]),
                "data": fields.get("data", ""),
                "severity": SEVERITY_NUM.get(severity, severity),
                "tags": tags,
                "file": os.path.basename(fields.get("file", "")),
                "match": prefix[:500],
                "pl": next((t.split("/")[-1] for t in tags if t.startswith("paranoia-level/")), ""),
            }
        )
    return out


def suggest_targets(entry: dict[str, Any]) -> list[str]:
    """Candidate exclusion targets (e.g. ARGS:comment): the variable each matched rule names (suggest.matched_variable)
    - never any variable-like text elsewhere in a message, which a client controls (argument names, values)."""
    from .suggest import matched_variable  # suggest.py imports this module

    found: list[str] = []
    for message in parse_messages((entry.get("audit_data", {}) or {}).get("messages", []) or []):
        target = matched_variable(message)
        if target and TARGET_RE.fullmatch(target) and target not in found:
            found.append(target)
    return found[:10]


# the engine's own answers above its ceilings (no OpenWAF rule ran): a body over SecRequestBodyNoFilesLimit /
# SecRequestBodyLimit (413, no rule message), more fields than SecArgumentsLimit (the image's 200002, 400)
# both matched at the START of the engine's text only (re.match): the rest of such a message, or of 200002's [data]
# (REQBODY_ERROR_MSG), can quote request data
NATIVE_BODY_LIMIT_RE = re.compile(r"Request body .{0,40}larger than the configured limit")
ARGS_ERROR_RE = re.compile(r"SecArgumentsLimit exceeded|(?:JSON pars(?:er|ing) error: )?More than [0-9]+ JSON keys")


# the image's modsecurity.conf deny rules for malformed requests: multipart strict validation (200003), unmatched
# boundary (200004), filename parameter inside a quoted part name (200016), raw "#" in the request target (200009),
# request target without a path (200017)
ENGINE_PROTOCOL_IDS = {"200003", "200004", "200009", "200016", "200017"}
# 200005's flag for a multipart part whose filename and filename* differ (ModSecurity 2.9.17)
FILENAME_MISMATCH = "TX:MSC_MULTIPART_FILENAME_MISMATCH"
ENGINE_DENY_IDS = ENGINE_PROTOCOL_IDS | {"200005"}


def categorize(messages: list[Message], action_message: str = "") -> str:
    tags = [t for m in messages for t in m["tags"]]
    for tag, name in CATEGORY_TAGS:
        if tag in tags:
            return name
    if NATIVE_BODY_LIMIT_RE.match(action_message) or any(NATIVE_BODY_LIMIT_RE.match(m["msg"]) for m in messages):
        return "Body limit"
    for message in messages:
        if message["id"] == "200002" and ARGS_ERROR_RE.match(message["data"]):
            return "Too many fields"
    for message in messages:
        if message["id"].startswith("92"):
            return "Protocol violation"
        if message["id"].startswith("913"):
            return "Scanner"
        if message["id"] == "200005":  # the image's TX:/^MSC_/ rule: its message names the engine's flag
            return "Protocol violation" if FILENAME_MISMATCH in message["msg"].upper() else "Not fully inspected"
        if message["id"] in ENGINE_PROTOCOL_IDS:
            return "Protocol violation"
    for message in messages:
        if message["id"] == "200002":  # any other body parse error (as its monitor-mode twin 4109019)
            return "Not fully inspected"
    return "Other"


def header(headers: Any, name: str) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == name:
            return value if isinstance(value, str) else str(value)
    return ""


def context_of(messages: list[Message]) -> tuple[str, str]:
    """(network, tags) of the context rules among the messages: "datacenter", "country,datacenter"."""
    found = {CONTEXT_TAGS[t] for m in messages for t in m["tags"] if t in CONTEXT_TAGS}
    network = ",".join(n for n in NETWORKS if n in found)
    return network, ",".join(v for v in CONTEXT_VALUES if v in found)


def _context_rule(message: Message | dict[str, Any]) -> bool:
    return any(t in CONTEXT_TAGS for t in message.get("tags") or [])


# The CRS request rules (REQUEST-911 ... REQUEST-949): the inbound anomaly score adds up their severities, and only
# they are gated by the inbound threshold. 949xxx are the score evaluation: 949110 / 949111 are summary ids (never in
# `real`), the others nolog - so the range can end at 950000 for both uses.
INBOUND_CRS_IDS = range(911000, 950000)


def _rule_number(message: Message | dict[str, Any]) -> int | None:
    """The rule id as a number; None for no id or anything but ASCII digits (int() also takes "٣", "²" raises)."""
    rule_id = str(message.get("id") or "")
    return int(rule_id) if rule_id.isascii() and rule_id.isdigit() else None


def _inbound_crs_rule(message: Message | dict[str, Any]) -> bool:
    """A CRS request rule: the ones the inbound anomaly score adds up (`score` in classify)."""
    number = _rule_number(message)
    return number is not None and number in INBOUND_CRS_IDS  # `None in range` would scan the whole range


def classify(entry: dict[str, Any], modes: sites.SiteModes) -> tuple[str, str, str, str, str, int, str, str]:
    """-> (action, category, top rule id, top rule msg, all rule ids, anomaly score, network, tags). When the request
    hit attack rules as well as context rules (network, country, IP list: CONTEXT_TAGS) and its anomaly score reaches
    the inbound threshold (or the CRS blocked it), the attack is the category and the rule - unless a context rule
    alone decided (a phase-1 block, no attack rule ran). Below the threshold the context rule stays the category."""
    audit_data = entry.get("audit_data", {}) or {}
    messages = parse_messages(audit_data.get("messages", []))
    action = audit_data.get("action", {}) or {}
    status = (entry.get("response") or {}).get("status")
    # the engine's own 413 above its ceilings: no rule, no action - only its message and the status
    native = status == 413 and any(NATIVE_BODY_LIMIT_RE.match(m["msg"]) for m in messages)
    # a body the engine could not finish parsing: refused by engine/waf-vhosts.conf (400), logged by a phase-5 rule
    unparsed = any(m["id"] in REFUSED_BEFORE_PHASE2 for m in messages)
    intercepted = bool(action.get("intercepted")) or native or unparsed
    real = [m for m in messages if m["id"] and m["id"] not in SUMMARY_IDS]
    own_hit = any(m["id"].startswith("41") for m in real)
    rate_hit = any("openwaf/ratelimit" in m["tags"] for m in real)
    score = 0
    for message in real:
        if _inbound_crs_rule(message):
            score += SEVERITY_POINTS.get(message["severity"].upper(), 0)
    raw_host = header((entry.get("request") or {}).get("headers"), "host") or ""
    host = norm_host(raw_host)
    # the request target as the engine saw it (an app route's threshold depends on the path)
    line = str((entry.get("request") or {}).get("request_line") or "")
    raw_uri = line.split(" ")[1] if line.count(" ") >= 1 else ""
    raw_clean = (header((entry.get("request") or {}).get("headers"), "x-openwaf-raw-path") or "") == "clean"
    if intercepted:
        label = "blocked"
    elif rate_hit:
        label = "counted"
    elif score >= sites.host_threshold(modes, host, raw_host, raw_uri, raw_clean) or own_hit:
        label = "monitored"
    else:
        label = "logged"
    pool = real
    top: Message | dict[str, Any]
    if intercepted and not real:
        top = {"id": "", "msg": (action.get("message") or "")[:200], "tags": []}
        for message in messages:
            if message["id"] in ("949110", "959100"):
                top = message
    else:
        # describe a blocked request by the rule that blocked it: an OpenWAF rule (41xxxxx) or, for the CRS anomaly
        # block, the strongest CRS rule
        blocker = next((m["id"] for m in messages if m["match"].startswith("Access denied")), "")
        if intercepted and (blocker.startswith("41") or blocker in ENGINE_DENY_IDS):
            pool = [m for m in real if m["id"] == blocker] or real
        elif intercepted and blocker in ("949110", "959100"):
            pool = [m for m in real if not m["id"].startswith("41")] or real

        # another rule seen together with a network / country / list rule describes the event. OpenWAF's own rules
        # (rate limit, body limit, ...), 200005 (not fully inspected), custom rules and the CRS response rules
        # (95xxxx, e.g. data leakage: the response itself leaked something) always do. CRS request rules
        # (911000-949999) only when they are an attack: their anomaly score reaches the site's inbound threshold, or
        # the CRS blocked (as in OpenWAF for aaPanel). Below it, they are noise the network rule happened to let
        # through: the event stays the network rule's (the CRS rule ids remain in rule_ids / Explain)
        attacks = [m for m in pool if not _context_rule(m)]
        attack_level = (
            any(not _inbound_crs_rule(m) for m in attacks)
            or score >= sites.host_threshold(modes, host, raw_host, raw_uri, raw_clean)
            or (intercepted and blocker in ("949110", "959100"))
        )
        if attacks and len(attacks) < len(pool) and attack_level:
            pool = attacks

        def rank(message: Message) -> tuple[int, int]:
            return (SEVERITY_POINTS.get(message["severity"].upper(), 0), 1 if message["id"].startswith("41") else 0)

        top = max(pool, key=rank) if pool else (messages[0] if messages else {"id": "", "msg": "", "tags": []})
    category = categorize([top]) if top.get("tags") else ""  # type: ignore[list-item]
    if not category or category == "Other":
        category = categorize(pool or messages, action.get("message") or "")
    if category == "Other":  # the engine's own refusals: 200002 is a summary id (not in pool), a native 413 has none
        category = categorize(messages, action.get("message") or "")
    if category == "Other" and RATE_REPEAT_RE.search(action.get("message") or ""):
        category = "Rate limit"
    ids: list[str] = []
    for message in real:
        if message["id"] not in ids:
            ids.append(message["id"])
    network, tags = context_of(real)
    return label, category, str(top.get("id", "")), str(top.get("msg", "")), ",".join(ids), score, network, tags


def parse_time(value: str) -> int:
    for fmt in ("%d/%b/%Y:%H:%M:%S.%f %z", "%d/%b/%Y:%H:%M:%S %z"):
        try:
            return int(datetime.strptime(value, fmt).timestamp())
        except (TypeError, ValueError):
            pass
    return int(time.time())


def refused(entry: dict[str, Any]) -> bool:
    """An entry of a request the engine refused for a missing or wrong engine key (not from the plugin)."""
    response = entry.get("response")
    return isinstance(response, dict) and str(response.get("status")) == str(REFUSED_STATUS)


def store(
    conn: sqlite3.Connection,
    entry: dict[str, Any],
    modes: sites.SiteModes,
    geo_lookup: Callable[[str], str],
    low_score: bool = False,
) -> bool:
    """Store one audit log entry. Returns True if a new row was written."""
    transaction = entry.get("transaction", {}) or {}
    request = entry.get("request", {}) or {}
    response = entry.get("response", {}) or {}
    uid = transaction.get("transaction_id") or transaction.get("id") or ""
    label, category, rule_id, rule_msg, rule_ids, score, network, tags = classify(entry, modes)
    if label == "logged" and not low_score:
        return False
    line = request.get("request_line", "") or ""
    parts = line.split(" ")
    method = parts[0] if parts else ""
    uri = parts[1] if len(parts) > 1 else ""
    host = norm_host(header(request.get("headers"), "host"))
    ip = transaction.get("remote_address", "")
    body = request.get("body")
    if isinstance(body, list):
        body = "\n".join(x if isinstance(x, str) else json.dumps(x) for x in body)
    if isinstance(body, str) and len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n... [truncated]"
    headers = request.get("headers", {})
    if isinstance(headers, dict):  # the engine masks it already (sanitiseRequestHeader); never store it anyway
        headers = {k: ("(removed)" if str(k).lower() in SECRET_HEADERS else v) for k, v in headers.items()}
    detail = {
        "transaction": transaction,
        "request": {"request_line": line, "headers": headers, "body": body or ""},
        "response": {"status": response.get("status"), "headers": response.get("headers", {})},
        "audit_data": {k: v for k, v in (entry.get("audit_data", {}) or {}).items() if k != "stopwatch"},
    }
    try:
        cursor = conn.execute(
            "INSERT OR IGNORE INTO events(uid, ts, site, ip, country, method, uri, status, action, category, rule_id, "
            "rule_msg, rule_ids, score, ua, detail, network, tags) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                uid or None,
                parse_time(transaction.get("time", "")),
                host,
                ip,
                geo_lookup(ip),
                method,
                uri[:MAX_URI],
                int(response.get("status") or 0),
                label,
                category,
                rule_id,
                rule_msg[:MAX_MSG],
                rule_ids,
                score,
                header(request.get("headers"), "user-agent")[:MAX_UA],
                zlib.compress(json.dumps(detail, ensure_ascii=False).encode("utf-8"), ZLIB_LEVEL),
                network,
                tags,
            ),
        )
    except sqlite3.Error as error:
        log.warning("could not store event %s: %s", uid, error)
        return False
    return cursor.rowcount > 0


class CollectorStatus(TypedDict, total=False):
    last_run: int
    events: int
    blocked_24h: int


class Collector:
    """Incremental audit log -> SQLite. State (offset, inode) in <state_dir>/collector.json."""

    def __init__(
        self,
        audit_log: str,
        db_path: str,
        state_dir: str,
        geo_lookup: Callable[[str], str] | None = None,
        secrets: list[str] | None = None,
    ) -> None:
        self.audit_log = audit_log
        # values never stored, wherever they appear in an entry (the engine key: a rule's msg / logdata could quote
        # the header the engine masks only in the request headers)
        self.secrets = [secret for secret in secrets or [] if secret]
        self.db_path = db_path
        self.state_dir = state_dir
        self.state_file = os.path.join(state_dir, "collector.json")
        self.lock_file = os.path.join(state_dir, "collector.lock")
        self.geo_lookup: Callable[[str], str] = geo_lookup or (lambda ip: "")
        self.refused = 0  # entries of requests the engine refused for a missing / wrong engine key (this run)

    def _state(self) -> dict[str, Any]:
        try:
            with open(self.state_file) as f:
                state: dict[str, Any] = json.load(f)
                return state
        except (OSError, ValueError):
            return {}

    def _save(self, state: dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(self.state_file), exist_ok=True)
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, self.state_file)

    def run(self, cfg: Config) -> int:
        """Collect new audit log entries (one collector at a time). Returns the number of stored events."""
        os.makedirs(os.path.dirname(self.lock_file), exist_ok=True)
        with open(self.lock_file, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                return self._run(cfg)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _run(self, cfg: Config) -> int:
        state = self._state()
        stored = 0
        if os.path.exists(self.audit_log):
            stat = os.stat(self.audit_log)
            offset = state.get("offset", 0)
            if state.get("inode") != stat.st_ino or stat.st_size < offset:
                offset = 0  # rotated or truncated
            if stat.st_size > offset:
                modes = sites.site_modes(cfg)
                applied = scoping.load_applied(self.state_dir) if cfg.apps else None
                modes["plan"] = dict(applied) if applied else None
                stored, offset = self._read(offset, modes, cfg.logs.low_score)
            state.update({"inode": stat.st_ino, "offset": offset})
            try:  # rotate: once everything is read and the file is big, truncate it in place
                size = os.stat(self.audit_log).st_size
                if size >= ROTATE_BYTES and size == offset:
                    os.truncate(self.audit_log, 0)
                    state["offset"] = 0
            except OSError as error:
                log.warning("could not truncate %s: %s", self.audit_log, error)
        state["last_run"] = int(time.time())
        if self.refused:
            state["refused_unauthenticated"] = int(state.get("refused_unauthenticated", 0)) + self.refused
            log.warning("dropped %d audit log entries of requests without a valid engine key", self.refused)
            self.refused = 0
        self._maintenance(state, cfg)
        try:  # events stored by 0.1.2 or older: attack-first categories, network / tags (a few runs for big logs)
            with db(self.db_path) as conn:
                converted = backfill(conn, sites.site_modes(cfg))
            if converted:
                log.info("log database: re-derived the category of %d older events", converted)
        except sqlite3.Error as error:
            log.warning("could not convert older events: %s", error)
        self._save(state)
        if stored:
            log.debug("stored %d events", stored)
        return stored

    def _read(self, offset: int, modes: sites.SiteModes, low_score: bool) -> tuple[int, int]:
        stored = 0
        decoder = json.JSONDecoder()
        with db(self.db_path) as conn, open(self.audit_log, "rb") as f:
            f.seek(offset)
            buf = b""
            while chunk := f.read(READ_CHUNK):
                lines = (buf + chunk).split(b"\n")
                buf = lines.pop()  # incomplete last line: read again with the next chunk / next run
                for raw in lines:
                    line = raw.strip()
                    if not line:
                        continue
                    text = line.decode("utf-8", "replace")
                    for secret in self.secrets:
                        text = text.replace(secret, "(removed)")
                    try:
                        entry, _ = decoder.raw_decode(text)
                    except ValueError:
                        continue
                    if isinstance(entry, dict) and refused(entry):
                        self.refused += 1
                        continue
                    if isinstance(entry, dict) and store(conn, entry, modes, self.geo_lookup, low_score):
                        stored += 1
                        if stored % COMMIT_EVERY == 0:
                            conn.commit()
            offset = f.tell() - len(buf)
            conn.commit()
        return stored, offset

    def _maintenance(self, state: dict[str, Any], cfg: Config) -> None:
        now = int(time.time())
        if now - state.get("last_size_check", 0) >= SIZE_CHECK_EVERY:
            with db(self.db_path) as conn:
                enforce_size(conn, cfg.logs.max_mb * 1024 * 1024)
            state["last_size_check"] = now
        if now - state.get("last_cleanup", 0) >= CLEANUP_EVERY:
            with db(self.db_path) as conn:
                conn.execute("DELETE FROM events WHERE ts < ?", (now - cfg.logs.days * 86400,))
                conn.commit()
                conn.execute("PRAGMA incremental_vacuum").fetchall()
            state["last_cleanup"] = now

    def status(self) -> CollectorStatus:
        out: CollectorStatus = {"last_run": self._state().get("last_run", 0), "events": 0}
        if os.path.exists(self.db_path):
            with db(self.db_path) as conn:
                out["events"] = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                out["blocked_24h"] = conn.execute(
                    "SELECT COUNT(*) FROM events WHERE action='blocked' AND ts>=?", (int(time.time()) - 86400,)
                ).fetchone()[0]
        return out


# ---------------------------------------------------------------- queries
COLS = (
    "id, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, score, ua, uid, network, tags"
)


def _row(row: tuple[Any, ...]) -> Event:
    return {
        "id": row[0],
        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[1])),
        "ts": row[1],
        "site": row[2],
        "ip": row[3],
        "country": row[4] or "",
        "method": row[5],
        "uri": row[6],
        "status": row[7],
        "action": row[8],
        "category": row[9],
        "rule_id": row[10],
        "rule_msg": row[11],
        "score": row[12],
        "ua": row[13],
        "unique_id": row[14] or "",
        "network": row[15] or "",
        "tags": [t for t in (row[16] or "").split(",") if t],
    }


def query(
    db_path: str,
    site: str = "",
    ip: str = "",
    action: str = "attacks",
    rule_id: str = "",
    since: int = 0,
    limit: int = 50,
    category: str = "",
    network: str = "",
) -> list[Event]:
    """Recent events, newest first. action: attacks (blocked + monitored + counted) | blocked | monitored | counted |
    logged | all. category: the event's category (e.g. "SQL injection"); network: tor | vpn | datacenter (events from
    that network, whatever their category)."""
    where: list[str] = ["ts>=?"]
    params: list[Any] = [int(since)]
    if action == "attacks":
        where.append(f"action IN ({','.join('?' * len(ATTACK_ACTIONS))})")
        params.extend(ATTACK_ACTIONS)
    elif action in STORED_ACTIONS:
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
    if category:
        where.append("category=?")
        params.append(category)
    if network:
        where.append("(',' || network || ',') LIKE ?")
        params.append("%," + network + ",%")
    with db(db_path) as conn:
        rows = conn.execute(
            f"SELECT {COLS} FROM events WHERE {' AND '.join(where)} ORDER BY ts DESC, id DESC LIMIT ?",
            [*params, max(1, min(int(limit), MAX_LOG_LIMIT))],
        ).fetchall()
    return [_row(r) for r in rows]


STATS_TOP = 10  # entries per top list


class StatsBucket(TypedDict):
    ts: int  # start of the bucket (unix time)
    blocked: int
    monitored: int
    counted: int
    logged: int


class Stats(TypedDict):
    since: int
    until: int
    bucket: int  # seconds per bucket
    totals: dict[str, int]  # per label
    series: list[StatsBucket]  # every bucket from `since` to `until`, empty ones as zeros
    top_rules: list[dict[str, Any]]  # rule_id, rule_msg, count (attacks only)
    top_ips: list[dict[str, Any]]  # ip, country, count
    top_countries: list[dict[str, Any]]  # country, count
    top_sites: list[dict[str, Any]]  # site, count
    top_categories: list[dict[str, Any]]  # category, count
    top_networks: list[dict[str, Any]]  # network (tor | vpn | datacenter), count - attacks from such networks


def stats(db_path: str, since: int, until: int, bucket: int) -> Stats:
    """Event counts per label in fixed time buckets, and the most frequent rules / IPs / countries / sites /
    categories of the attacks (blocked + monitored + counted) since `since`. Only events are stored: requests no rule
    matched are not counted anywhere."""
    bucket = max(60, int(bucket))
    first = int(since) // bucket * bucket
    series: dict[int, StatsBucket] = {
        ts: {"ts": ts, "blocked": 0, "monitored": 0, "counted": 0, "logged": 0}
        for ts in range(first, int(until) + 1, bucket)
    }
    out: Stats = {
        "since": int(since),
        "until": int(until),
        "bucket": bucket,
        "totals": dict.fromkeys(STORED_ACTIONS, 0),
        "series": [],
        "top_rules": [],
        "top_ips": [],
        "top_countries": [],
        "top_sites": [],
        "top_categories": [],
        "top_networks": [],
    }
    if not os.path.exists(db_path):
        out["series"] = list(series.values())
        return out
    attacks = f"action IN ({','.join('?' * len(ATTACK_ACTIONS))})"
    window = "ts>=? AND ts<=?"
    params: list[Any] = [int(since), int(until)]

    def top(conn: sqlite3.Connection, column: str, extra: str = "") -> list[tuple[Any, ...]]:
        return conn.execute(
            f"SELECT {column}{extra}, COUNT(*) AS n FROM events WHERE {window} AND {attacks} AND {column}!='' "
            f"GROUP BY {column} ORDER BY n DESC, {column} LIMIT ?",
            [*params, *ATTACK_ACTIONS, STATS_TOP],
        ).fetchall()

    with db(db_path) as conn:
        rows = conn.execute(
            f"SELECT (ts/?)*?, action, COUNT(*) FROM events WHERE {window} GROUP BY 1, 2", [bucket, bucket, *params]
        ).fetchall()
        for start, action, count in rows:
            if action in out["totals"]:
                out["totals"][action] += count
                slot = series.setdefault(start, {"ts": start, "blocked": 0, "monitored": 0, "counted": 0, "logged": 0})
                slot[action] += count  # type: ignore[literal-required]
        out["top_rules"] = [
            {"rule_id": r, "rule_msg": m, "count": n} for r, m, n in top(conn, "rule_id", ", MAX(rule_msg)")
        ]
        out["top_ips"] = [{"ip": ip, "country": c or "", "count": n} for ip, c, n in top(conn, "ip", ", MAX(country)")]
        out["top_countries"] = [{"country": c, "count": n} for c, n in top(conn, "country")]
        out["top_sites"] = [{"site": s, "count": n} for s, n in top(conn, "site")]
        out["top_categories"] = [{"category": c, "count": n} for c, n in top(conn, "category")]
        networks: dict[str, int] = {}
        for value, n in top(conn, "network"):  # "tor,vpn" counts for both
            for name in str(value).split(","):
                networks[name] = networks.get(name, 0) + n
        out["top_networks"] = [
            {"network": name, "count": n} for name, n in sorted(networks.items(), key=lambda item: (-item[1], item[0]))
        ]
    out["series"] = [series[ts] for ts in sorted(series)]
    return out


CANARY_UA = "openwaf-canary"  # `openwaf test` requests (sent from inside the Docker network)


def recent_client_ips(db_path: str, since: int, limit: int) -> list[str]:
    """Client addresses of the most recent events (all labels), without the canary's own requests."""
    if not os.path.exists(db_path):
        return []
    with db(db_path) as conn:
        rows = conn.execute(
            "SELECT ip FROM events WHERE ts>=? AND ua!=? ORDER BY ts DESC, id DESC LIMIT ?",
            (int(since), CANARY_UA, int(limit)),
        ).fetchall()
    return [str(row[0]) for row in rows]


def event_messages(db_path: str, site: str, since: int, limit: int) -> list[tuple[str, list[Message]]]:
    """(uri, parsed rule messages) of the most recent events of a host (`*.example.com` allowed; "" = all)."""
    if not os.path.exists(db_path):
        return []
    where = "ts>=?"
    params: list[Any] = [int(since)]
    if site and not site.startswith("*."):
        where += " AND site=?"
        params.append(norm_host(site))
    out: list[tuple[str, list[Message]]] = []
    with db(db_path) as conn:
        rows = conn.execute(
            f"SELECT site, uri, detail FROM events WHERE {where} ORDER BY ts DESC, id DESC LIMIT ?", [*params, limit]
        ).fetchall()
    for host, uri, blob in rows:
        if site.startswith("*.") and not sites.matches(site, host):
            continue
        try:
            stored = json.loads(zlib.decompress(blob).decode("utf-8", "replace"))
        except (zlib.error, ValueError, TypeError):
            continue
        out.append((uri, parse_messages((stored.get("audit_data") or {}).get("messages") or [])))
    return out


def detail(db_path: str, unique_id: str = "", event_id: int | None = None) -> EventDetail | None:
    """One event with the request, parsed rule messages and candidate exclusion targets."""
    with db(db_path) as conn:
        if event_id is not None:
            row = conn.execute(f"SELECT {COLS}, rule_ids, detail FROM events WHERE id=?", (int(event_id),)).fetchone()
        else:
            row = conn.execute(f"SELECT {COLS}, rule_ids, detail FROM events WHERE uid=?", (unique_id,)).fetchone()
    if not row:
        return None
    out: EventDetail = {**_row(row)}
    try:
        stored = json.loads(zlib.decompress(row[18]).decode("utf-8", "replace"))
    except (zlib.error, ValueError, TypeError):
        stored = {}
    audit_data = stored.get("audit_data", {}) or {}
    out.update(
        {
            "rule_ids": row[17],
            "request": stored.get("request", {}),
            "messages": parse_messages(audit_data.get("messages", []) or []),
            "targets": suggest_targets(stored),
        }
    )
    return out


BACKFILL_BATCH = 500
BACKFILL_PER_RUN = 20000  # rows per collector run: a big database is converted over a few runs
BACKFILL_SECONDS = 1.5  # ... and at most this long per run (the collector also runs before `logs`, `explain`, ...)


BACKFILL_KEY = "backfill_v3"  # v2 (unreleased) ignored the inbound threshold: v3 re-derives every older row again


def backfill(
    conn: sqlite3.Connection,
    modes: sites.SiteModes,
    limit: int = BACKFILL_PER_RUN,
    seconds: float = BACKFILL_SECONDS,
) -> int:
    """Re-derive category, rule, network and tags of events stored before this version (attack-first categories;
    metadata read only from the rule section of a message) from their stored detail, with `modes` - the current
    sites.site_modes(cfg), as for live events (the inbound threshold decides whether a CRS attack is the category).
    `action` and `score` stay: they depended on the mode and threshold at the time. Resumable and idempotent (meta:
    BACKFILL_KEY = last id done, then "done"; rows stored after the first run are already right); returns rows done."""
    end_key = f"{BACKFILL_KEY}_end"
    state = conn.execute("SELECT value FROM meta WHERE key=?", (BACKFILL_KEY,)).fetchone()
    if state and state[0] == "done":
        return 0
    last = int(state[0]) if state else 0
    if not state:  # rows stored from now on are already right: convert up to the newest existing one
        top = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (end_key, str(top)))
    end_row = conn.execute("SELECT value FROM meta WHERE key=?", (end_key,)).fetchone()
    end = int(end_row[0]) if end_row else 0
    done = 0
    deadline = time.monotonic() + seconds
    while done < limit and time.monotonic() < deadline:
        rows = conn.execute(
            "SELECT id, detail FROM events WHERE id>? AND id<=? ORDER BY id LIMIT ?",
            (last, end, min(BACKFILL_BATCH, limit - done)),
        ).fetchall()
        if not rows:
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, 'done')", (BACKFILL_KEY,))
            conn.commit()
            return done
        for row_id, blob in rows:
            try:
                stored = json.loads(zlib.decompress(blob).decode("utf-8", "replace"))
            except (zlib.error, ValueError, TypeError):
                continue
            entry = {
                "audit_data": stored.get("audit_data") or {},
                "response": stored.get("response") or {},
                "request": stored.get("request") or {},
            }
            _label, category, rule_id, rule_msg, rule_ids, _score, network, tags = classify(entry, modes)
            conn.execute(
                "UPDATE events SET category=?, rule_id=?, rule_msg=?, rule_ids=?, network=?, tags=? WHERE id=?",
                (category, rule_id, rule_msg[:MAX_MSG], rule_ids, network, tags, row_id),
            )
        last = rows[-1][0]
        done += len(rows)
        conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (BACKFILL_KEY, str(last)))
        conn.commit()
    return done
