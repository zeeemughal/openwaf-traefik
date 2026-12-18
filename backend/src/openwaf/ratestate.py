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
import math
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
        and RATE_KEY_RE.fullmatch(item[1])
    ):
        return (item[0], item[1])
    return None


def _epoch(value: Any) -> int | None:
    """A whole, finite, non-negative number of seconds (JSON allows NaN / Infinity; bool is an int in Python)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        return None
    return int(value) if 0 <= value < 2**63 else None


def _parse(data: Any) -> State:
    """Raises ValueError for anything but the documented shape; entries with bad values are an error too."""
    if not isinstance(data, dict):
        raise ValueError("not an object")
    raw_removed, raw_keys = data.get("removed", []), data.get("keys", [])
    if not isinstance(raw_removed, list) or not isinstance(raw_keys, list):
        raise ValueError("removed / keys must be lists")
    removed: list[Entry] = []
    for item in raw_removed:
        pair = _pair([item.get("collection"), item.get("key")]) if isinstance(item, dict) else None
        when = _epoch(item.get("removed")) if isinstance(item, dict) else None
        if pair is None or when is None:
            raise ValueError(f"bad removed entry {item!r:.80}")
        removed.append({"collection": pair[0], "key": pair[1], "removed": when})
    keys = set()
    for item in raw_keys:
        pair = _pair(item)
        if pair is None:
            raise ValueError(f"bad key {item!r:.80}")
        keys.add(pair)
    applied_at = _epoch(data.get("applied_at", 0))
    if applied_at is None:
        raise ValueError("bad applied_at")
    return State(applied_at, keys, removed)


def load(state_dir: str) -> State:
    """The stored state; an empty state (with a warning) when the file is unreadable or not exactly what save()
    writes - a hand-edited or damaged file never stops apply or status."""
    try:
        with open(_path(state_dir), encoding="utf-8") as f:
            return _parse(json.load(f))
    except FileNotFoundError:
        return State()
    except Exception as error:  # any problem with the file: start empty, as documented
        log.warning("rate limits: %s is unreadable (%s) - starting without it", STATE_FILE, error)
        return State()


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
