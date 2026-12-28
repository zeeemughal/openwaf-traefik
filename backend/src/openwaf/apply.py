# SPDX-License-Identifier: Apache-2.0
"""Write generated rules into the mounted CRS plugin directory and confirm the engine loaded them.

The engine's watcher (engine/watcher.sh) polls a checksum of every file in the directory, runs `httpd -t` and
`httpd -k graceful`, and writes reload.json {"result": started|reloaded|invalid|error, "checksum": ...}. An invalid
config leaves the running rules untouched, so on invalid / error / timeout / write errors we restore exactly the
previous files (the engine then reloads them) and report the reason.

The rules directory is a bind mount: files are swapped one by one (temp file next to the target + os.replace, never
a rename across mounts). Lists and support files (openwaf-multipart.lua) first, then the conf files that use them,
then stale lists are removed. The conf and support files are never deleted except by an exact rollback to a state
without them.
"""

from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import logging
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from .generator import CONF_FILES, LISTS_DIR

log = logging.getLogger(__name__)

TMP_PREFIX = ".openwaf-tmp-"
FILE_MODE = 0o644  # the engine (another user) must be able to read the rules
DEFAULT_TIMEOUT = 20.0
DEFAULT_POLL = 0.25  # seconds between reads of reload.json
LOADED = ("reloaded", "started")
REPORTED = ("reloaded", "invalid", "error", "started")

Files = dict[str, bytes]
Verify = Callable[[], str]  # after the engine loaded the rules: "" = fine, else why they must not stay


@dataclass
class ApplyResult:
    ok: bool
    result: str  # unchanged | reloaded | invalid | error | timeout | unverified (loaded, but verify() failed)
    message: str = ""
    checksum: str = ""
    changed: list[str] = field(default_factory=list)
    rolled_back: bool = False
    rollback_result: str = ""
    rate_state_saved: bool = True  # False: the rate limits' state (ratestate.STATE_FILE) could not be saved

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def read_status(status_file: str) -> dict[str, Any] | None:
    """The watcher's last report, None if missing / unreadable."""
    try:
        with open(status_file, encoding="utf-8") as f:
            status: dict[str, Any] = json.load(f)
            return status
    except (OSError, ValueError):
        return None


def watcher_checksum(rules_dir: str, engine_dir: str) -> str:
    """Reproduce engine/watcher.sh's `find $RULES -type f -exec md5sum {} + | sort | md5sum` with engine-side paths
    (the one checksum implementation in Python; tests compare it with the shell pipeline)."""
    lines = []
    for root, _dirs, names in os.walk(rules_dir):
        for name in names:
            full = os.path.join(root, name)
            relative = os.path.relpath(full, rules_dir)
            try:
                if not os.path.isfile(full):
                    continue
                with open(full, "rb") as f:
                    digest = hashlib.md5(f.read()).hexdigest()
            except OSError:  # vanished meanwhile (a temp file being renamed), like `find ... 2>/dev/null`
                continue
            lines.append(f"{digest}  {engine_dir.rstrip('/')}/{relative}\n")
    lines.sort(key=lambda line: line.encode())  # sort in the C locale (the image sets no locale)
    return hashlib.md5("".join(lines).encode()).hexdigest()


def managed_files(rules_dir: str) -> Files:
    """{relative path: bytes} of everything OpenWAF owns in the rules dir (the conf files and the lists dir)."""
    out: Files = {}
    for name in CONF_FILES:
        path = os.path.join(rules_dir, name)
        if os.path.isfile(path):
            with open(path, "rb") as f:
                out[name] = f.read()
    lists_dir = os.path.join(rules_dir, LISTS_DIR)
    if os.path.isdir(lists_dir):
        for name in sorted(os.listdir(lists_dir)):
            path = os.path.join(lists_dir, name)
            if os.path.isfile(path) and not name.startswith(TMP_PREFIX):
                with open(path, "rb") as f:
                    out[f"{LISTS_DIR}/{name}"] = f.read()
    return out


def _write(rules_dir: str, relative: str, data: bytes) -> None:
    path = os.path.join(rules_dir, relative)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(directory, TMP_PREFIX + os.path.basename(path))
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, FILE_MODE)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def write_files(rules_dir: str, new: Files, old: Files, exact: bool = False) -> list[str]:
    """Swap to `new`; `old` is what is there now. Lists and support files (a Lua script) first, conf files last
    (the engine's watcher never loads a .conf before what it uses), then stale lists are removed. With exact=True
    (rollback) every managed file not in `new` is removed, conf files included, so the previous set is restored
    exactly. Returns the changed paths."""
    changed = []
    for relative in sorted(new, key=lambda r: (r.endswith(".conf"), r)):  # lists and support files, then confs
        if old.get(relative) != new[relative]:
            _write(rules_dir, relative, new[relative])
            changed.append(relative)
    for relative in old:
        if relative not in new and (exact or relative.startswith(LISTS_DIR + "/")):
            try:
                os.remove(os.path.join(rules_dir, relative))
                changed.append(relative)
            except FileNotFoundError:
                pass
    return changed


def _restore(rules_dir: str, old: Files) -> str:
    """Best effort: put back exactly the previous files. Returns an error text ('' = ok)."""
    try:
        write_files(rules_dir, old, managed_files(rules_dir), exact=True)
        return ""
    except OSError as error:
        log.error("restoring the previous rules failed: %s", error)
        return str(error)


def wait_for(status_file: str, checksum: str, timeout: float, poll: float = DEFAULT_POLL) -> dict[str, Any] | None:
    """Wait for a watcher report with this checksum. Reports with another checksum (an intermediate state the
    watcher may have caught mid-swap) are ignored."""
    end = time.monotonic() + timeout
    while True:
        status = read_status(status_file)
        if status and status.get("checksum") == checksum and status.get("result") in REPORTED:
            return status
        if time.monotonic() >= end:
            return None
        time.sleep(poll)


@contextmanager
def lock(lock_file: str) -> Iterator[None]:
    """Process-wide exclusive lock (one apply / config change at a time)."""
    os.makedirs(os.path.dirname(lock_file), exist_ok=True)
    with open(lock_file, "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _unchanged(
    rules_dir: str, engine_dir: str, status_file: str, timeout: float, poll: float, verify: Verify | None
) -> ApplyResult:
    """The files are in place - but "unchanged" is only ok if the engine reports it loaded exactly these files (and
    `verify` passes: nothing to roll back to, so a failure is reported)."""
    checksum = watcher_checksum(rules_dir, engine_dir)
    status = read_status(status_file)
    if not (status and status.get("checksum") == checksum):
        status = wait_for(status_file, checksum, timeout, poll)
    if status and status.get("result") in LOADED:
        problem = verify() if verify else ""
        if problem:
            return ApplyResult(False, "unverified", problem, checksum)
        return ApplyResult(True, "unchanged", "rules already in place and loaded", checksum)
    result = status.get("result", "error") if status else "timeout"
    detail = (
        status.get("message", "")
        if status
        else f"the engine has not confirmed loading the current rules within {timeout:g} s"
    )
    return ApplyResult(
        False, result, "the rule files are unchanged but the engine has not loaded them: " + detail, checksum
    )


def apply_files(
    files: dict[str, str] | Files,
    rules_dir: str,
    engine_dir: str,
    status_file: str,
    timeout: float = DEFAULT_TIMEOUT,
    poll: float = DEFAULT_POLL,
    verify: Verify | None = None,
) -> ApplyResult:
    """Swap in `files` and wait for the engine; roll back exactly on failure. `verify` runs once the engine loaded
    the new rules (the service proves engine authentication with it): a problem rolls back too ("unverified").
    Caller holds the lock."""
    new: Files = {k: v.encode("utf-8") if isinstance(v, str) else v for k, v in files.items()}
    for name in CONF_FILES:
        if name not in new:
            raise ValueError(f"{name} missing from generated files")
    old = managed_files(rules_dir)
    if old == new:
        return _unchanged(rules_dir, engine_dir, status_file, timeout, poll, verify)
    try:
        changed = write_files(rules_dir, new, old)
    except OSError as error:
        restore_error = _restore(rules_dir, old)
        message = f"writing the rules failed: {error}" + (
            f"; restoring failed too: {restore_error}" if restore_error else ""
        )
        log.error(message)
        return ApplyResult(
            False, "error", message, rolled_back=True, rollback_result="error" if restore_error else "restored"
        )
    checksum = watcher_checksum(rules_dir, engine_dir)
    status = wait_for(status_file, checksum, timeout, poll)
    problem = ""
    if status and status.get("result") in LOADED:
        problem = verify() if verify else ""
        if not problem:
            log.info("rules reloaded by the engine (%d files changed)", len(changed))
            return ApplyResult(True, "reloaded", status.get("message", ""), checksum, changed)
    if problem:
        result, message = "unverified", "the engine loaded the new rules, but " + problem
    else:
        result = status.get("result", "error") if status else "timeout"
        message = (
            status.get("message", "")
            if status
            else (
                f"the engine did not confirm the new rules within {timeout:g} s (is the engine watcher running and "
                f"is {status_file} shared with the backend?)"
            )
        )
    log.warning("engine rejected the new rules (%s): %s - restoring the previous rules", result, message)
    restore_error = _restore(rules_dir, old)
    if restore_error:
        return ApplyResult(
            False,
            result,
            message + f"; restoring the previous rules failed: {restore_error}",
            checksum,
            changed,
            rolled_back=True,
            rollback_result="error",
        )
    back = wait_for(status_file, watcher_checksum(rules_dir, engine_dir), timeout, poll)
    return ApplyResult(
        False,
        result,
        message,
        checksum,
        changed,
        rolled_back=True,
        rollback_result=(back or {}).get("result", "timeout"),
    )
