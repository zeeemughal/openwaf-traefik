# SPDX-License-Identifier: Apache-2.0
"""Rate limit counters of removed rules (#20).

A rule's counter lives in the client's record of its collection (resource / session / user) until it expires - up to
the window (<= 600 s) or the ban (`penalty`, <= 3600 s). A removed rule's counter would stay there that long, next to
the counters of the rules that replaced it: replacing more than a few rules of one collection could make a client's
record too large to be stored, and ModSecurity then silently stops counting that client. So the backend remembers the
counters of removed rules for REMOVED_RATE_KEEP seconds (generator.REMOVED_RATE_KEEP) and the generated rules delete
them from a client's record whenever the collection is opened.

State: <state dir>/rate-removed.json, a list of {"collection", "key", "removed": epoch seconds}; at most MAX_ENTRIES
(the oldest are dropped, with a warning). Written only after the engine loaded the rules that use it.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from typing import Any

from .generator import RATE_KEY_RE, REMOVED_RATE_KEEP

log = logging.getLogger(__name__)

STATE_FILE = "rate-removed.json"
MAX_ENTRIES = 300  # 10 full replacements of all 30 rules within REMOVED_RATE_KEEP
COLLECTIONS = ("resource", "session", "user")

Entry = dict[str, Any]


def _path(state_dir: str) -> str:
    return os.path.join(state_dir, STATE_FILE)


def load(state_dir: str) -> list[Entry]:
    """The stored entries; [] when there are none or the file is unreadable (logged)."""
    try:
        with open(_path(state_dir), encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as error:
        log.warning("rate limits: %s is unreadable (%s) - counters of removed rules are not deleted", STATE_FILE, error)
        return []
    out = []
    for item in data if isinstance(data, list) else []:
        if (
            isinstance(item, dict)
            and item.get("collection") in COLLECTIONS
            and isinstance(item.get("key"), str)
            and RATE_KEY_RE.match(item["key"])
            and isinstance(item.get("removed"), int | float)
        ):
            out.append({"collection": item["collection"], "key": item["key"], "removed": int(item["removed"])})
    return out


def update(entries: list[Entry], live: set[tuple[str, str]], current: set[tuple[str, str]], now: float) -> list[Entry]:
    """The entries after an apply: `live` = (collection, key) of the rules the engine runs now (the rule files on
    disk), `current` = those of every rule in the config being applied (disabled ones too: re-enabling a rule keeps
    its counter). Rules in `live` but not in `current` are removed now; a key in `current` is never deleted (a rule
    re-added, or replaced by one with the same name); entries older than REMOVED_RATE_KEEP are dropped."""
    by_key: dict[tuple[str, str], int] = {}
    for entry in entries:
        pair = (entry["collection"], entry["key"])
        by_key[pair] = max(by_key.get(pair, 0), entry["removed"])
    for pair in live - current:
        by_key.setdefault(pair, int(now))
    kept = [
        {"collection": c, "key": k, "removed": removed}
        for (c, k), removed in by_key.items()
        if (c, k) not in current and now - removed < REMOVED_RATE_KEEP
    ]
    kept.sort(key=lambda e: (-e["removed"], e["collection"], e["key"]))
    if len(kept) > MAX_ENTRIES:
        log.warning(
            "rate limits: more than %d rules removed within %d s - the counters of the %d oldest are no longer "
            "deleted from clients' records (they expire by themselves)",
            MAX_ENTRIES,
            REMOVED_RATE_KEEP,
            len(kept) - MAX_ENTRIES,
        )
        kept = kept[:MAX_ENTRIES]
    return kept


def save(state_dir: str, entries: list[Entry]) -> None:
    """Write atomically (temp file + rename)."""
    os.makedirs(state_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".rate-removed.", dir=state_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, _path(state_dir))
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
