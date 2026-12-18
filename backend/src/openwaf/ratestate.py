# SPDX-License-Identifier: Apache-2.0
"""Rate limit counters of removed rules (#20).

A rule's counter lives in the client's record of its collection (resource / session / user) until it expires - up to
the window (<= 600 s) or the ban (`penalty`, <= 3600 s). A removed rule's counter would stay there that long, next to
the counters of the rules that replaced it: replacing more than a few rules of one collection could make a client's
record too large to be stored, and ModSecurity then silently stops counting that client. So the backend remembers the
counters of removed rules for REMOVED_RATE_KEEP seconds (generator.REMOVED_RATE_KEEP) and the generated rules delete
them from a client's record whenever the collection is opened.

State: <state dir>/rate-removed.json:
  {"applied_at": epoch seconds of the last apply,
   "keys": [[collection, key], ...] of every rule in the config last applied (disabled ones too: not in the rule files),
   "removed": [{"collection", "key", "removed": epoch seconds}, ...]}
with at most MAX_ENTRIES removed counters (the oldest are dropped, with a warning). Written only after the engine
loaded the rules that use it.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import dataclass, field
from typing import Any

from .generator import RATE_KEY_RE, REMOVED_RATE_KEEP

log = logging.getLogger(__name__)

STATE_FILE = "rate-removed.json"
MAX_ENTRIES = 300  # 10 full replacements of all 30 rules within REMOVED_RATE_KEEP (600 deletes load fine)
COLLECTIONS = ("resource", "session", "user")

Entry = dict[str, Any]


def _path(state_dir: str) -> str:
    return os.path.join(state_dir, STATE_FILE)


@dataclass
class State:
    applied_at: int = 0  # 0 = never applied with this state
    keys: set[tuple[str, str]] = field(default_factory=set)
    removed: list[Entry] = field(default_factory=list)


def _pair(item: Any) -> tuple[str, str] | None:
    if (
        isinstance(item, list | tuple)
        and len(item) == 2
        and item[0] in COLLECTIONS
        and isinstance(item[1], str)
        and RATE_KEY_RE.match(item[1])
    ):
        return (item[0], item[1])
    return None


def load(state_dir: str) -> State:
    """The stored state; empty when there is none or the file is unreadable (logged)."""
    try:
        with open(_path(state_dir), encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return State()
    except (OSError, ValueError) as error:
        log.warning("rate limits: %s is unreadable (%s) - counters of removed rules are not deleted", STATE_FILE, error)
        return State()
    if not isinstance(data, dict):
        return State()
    raw_removed = data.get("removed")
    raw_keys = data.get("keys")
    removed: list[Entry] = []
    for item in raw_removed if isinstance(raw_removed, list) else []:
        pair = _pair([item.get("collection"), item.get("key")]) if isinstance(item, dict) else None
        if pair and isinstance(item.get("removed"), int | float):
            removed.append({"collection": pair[0], "key": pair[1], "removed": int(item["removed"])})
    keys = {p for p in map(_pair, raw_keys if isinstance(raw_keys, list) else []) if p}
    applied_at = data.get("applied_at")
    return State(int(applied_at) if isinstance(applied_at, int | float) else 0, keys, removed)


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
    kept: list[Entry] = [
        {"collection": c, "key": k, "removed": removed}
        for (c, k), removed in by_key.items()
        if (c, k) not in current and now - removed < REMOVED_RATE_KEEP
    ]
    kept.sort(key=lambda e: (-int(e["removed"]), str(e["collection"]), str(e["key"])))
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


def save(state_dir: str, state: State) -> None:
    """Write atomically (temp file + rename)."""
    os.makedirs(state_dir, exist_ok=True)
    data = {"applied_at": state.applied_at, "keys": sorted([c, k] for c, k in state.keys), "removed": state.removed}
    fd, tmp = tempfile.mkstemp(prefix=".rate-removed.", dir=state_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, _path(state_dir))
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
