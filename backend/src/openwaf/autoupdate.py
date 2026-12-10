# SPDX-License-Identifier: Apache-2.0
"""Automatic list updates for `openwaf serve`: the country / Tor / VPN / datacenter / crawler / relay lists the
config uses are downloaded every `interval` seconds plus a random `jitter` (so installations do not all hit the
sources at the same minute). A failed download keeps the list in use; the rules are re-applied only when a list
changed (Service.lists_update). The outcome is kept in <data>/state/lists-auto.json for `openwaf status`.
"""

from __future__ import annotations

import json
import logging
import os
import random
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from . import lists

if TYPE_CHECKING:
    from .service import Service

log = logging.getLogger(__name__)

STATE_FILE = "lists-auto.json"
FIRST_RUN_MAX_DELAY = 300.0  # never updated: the first round within 5 minutes of the start (plus no jitter)
MIN_INTERVAL = 3600.0  # a smaller OPENWAF_LISTS_UPDATE_INTERVAL is raised to this (the sources update daily at most)


def effective_interval(interval: float) -> float:
    """0 (or less) = off; anything else at least MIN_INTERVAL."""
    return 0.0 if interval <= 0 else max(MIN_INTERVAL, interval)


def state_path(state_dir: str) -> str:
    return os.path.join(state_dir, STATE_FILE)


def read_state(state_dir: str) -> dict[str, Any]:
    """The last round's state; {} when missing or not a JSON object (a damaged file must not stop the updater)."""
    try:
        with open(state_path(state_dir), encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _save(state_dir: str, state: dict[str, Any]) -> None:
    os.makedirs(state_dir, exist_ok=True)
    path = state_path(state_dir)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)


class ListsAuto:
    """One scheduler per `openwaf serve` process. `clock` / `jitter_fn` are replaced in tests."""

    def __init__(
        self,
        service: Service,
        interval: float,
        jitter: float,
        clock: Callable[[], float] = time.time,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.service = service
        self.interval = effective_interval(interval)
        self.jitter = max(0.0, jitter)
        self.clock = clock
        self.jitter_fn = jitter_fn
        self.state_dir = service.settings.state_dir
        self.next_run = self._first_run()

    @property
    def enabled(self) -> bool:
        return self.interval > 0

    def _delay(self) -> float:
        return self.interval + (self.jitter_fn(0.0, self.jitter) if self.jitter else 0.0)

    def _first_run(self) -> float:
        """After a restart, keep the rhythm: last round + interval (+ jitter); never run: soon."""
        now = self.clock()
        last = _number(read_state(self.state_dir).get("last_run"))
        if last:
            return max(now, last + self._delay())
        return now + (self.jitter_fn(0.0, min(self.jitter, FIRST_RUN_MAX_DELAY)) if self.jitter else 0.0)

    def tick(self) -> dict[str, Any] | None:
        """Run a round if it is due; returns its state, else None."""
        if not self.enabled or self.clock() < self.next_run:
            return None
        state = self.run_once()
        self.next_run = self.clock() + self._delay()
        state["next_run"] = int(self.next_run)
        _save(self.state_dir, state)
        return state

    def run_once(self) -> dict[str, Any]:
        """Update the lists in use now (nothing when the config uses none). Never raises."""
        from .service import OpError  # the service imports this module's state helpers

        state: dict[str, Any] = {"last_run": int(self.clock()), "ok": True, "error": "", "lists": [], "changed": []}
        try:
            names = lists.needed(self.service.load())
        except Exception as error:  # an invalid openwaf.yml: report it, try again next round
            state.update(ok=False, error=f"config: {error}")
            log.error("automatic list update skipped: %s", error)
            return state
        state["lists"] = names
        if not names:
            log.info("automatic list update: the config uses no lists")
            return state
        try:
            result = self.service.lists_update(names)
        except OpError as error:  # failed lists keep their data; changed ones were applied
            result = error.result
            state.update(ok=False, error=str(error))
            log.error("automatic list update: %s", error)
        except Exception as error:  # keep the serve loop alive
            state.update(ok=False, error=str(error))
            log.exception("automatic list update failed")
            return state
        state["changed"] = [name for name, r in (result.get("lists") or {}).items() if r.get("updated")]
        state["applied"] = bool(result.get("apply"))
        log.info("automatic list update: lists %s, changed %s", ", ".join(names), ", ".join(state["changed"]) or "-")
        return state


def status(state_dir: str, interval: float, jitter: float) -> dict[str, Any]:
    """For `openwaf status`: the schedule (the effective interval) and the last round."""
    interval = effective_interval(interval)
    return {**read_state(state_dir), "enabled": interval > 0, "interval": interval, "jitter": jitter}
