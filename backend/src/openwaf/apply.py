# SPDX-License-Identifier: Apache-2.0
"""Write generated rules into the mounted CRS plugin directory and confirm the engine loaded them.

The engine's watcher (engine/watcher.sh) polls a checksum of every file in the directory, runs `httpd -t` and
`httpd -k graceful`, and writes reload.json {"result": started|reloaded|invalid|error, "checksum": ...}. An invalid
config leaves the running rules untouched, so on invalid / error / timeout we restore the previous files (the
engine then reloads them) and report the Apache message.

The rules directory is a bind mount: files are swapped one by one (temp file next to the target + os.replace, never
a rename across mounts). Lists first, then the three conf files, then stale lists are removed. The three conf files
are never deleted (Apache fails on an empty Include wildcard).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

from .generator import CONF_FILES, LISTS_DIR

TMP_PREFIX = ".openwaf-tmp-"


@dataclass
class ApplyResult:
    ok: bool
    result: str  # unchanged | reloaded | invalid | error | timeout
    message: str = ""
    checksum: str = ""
    changed: list = field(default_factory=list)
    rolled_back: bool = False
    rollback_result: str = ""

    def as_dict(self):
        return dict(self.__dict__)


def read_status(status_file):
    try:
        with open(status_file, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def watcher_checksum(rules_dir, engine_dir):
    """Reproduce the watcher's `find $RULES -type f -exec md5sum {} + | sort | md5sum`, with engine-side paths."""
    lines = []
    for root, _dirs, names in os.walk(rules_dir):
        for n in names:
            full = os.path.join(root, n)
            rel = os.path.relpath(full, rules_dir)
            try:
                if not os.path.isfile(full):
                    continue
                with open(full, "rb") as f:
                    digest = hashlib.md5(f.read()).hexdigest()
            except OSError:  # vanished meanwhile (a temp file being renamed), like `find ... 2>/dev/null`
                continue
            lines.append(f"{digest}  {engine_dir.rstrip('/')}/{rel}\n")
    lines.sort(key=lambda s: s.encode())  # sort in the C locale (the image sets no locale)
    return hashlib.md5("".join(lines).encode()).hexdigest()


def managed_files(rules_dir):
    """{relative path: bytes} of everything OpenWAF owns in the rules dir (the conf files and the lists dir)."""
    out = {}
    for name in CONF_FILES:
        p = os.path.join(rules_dir, name)
        if os.path.isfile(p):
            with open(p, "rb") as f:
                out[name] = f.read()
    ldir = os.path.join(rules_dir, LISTS_DIR)
    if os.path.isdir(ldir):
        for n in sorted(os.listdir(ldir)):
            p = os.path.join(ldir, n)
            if os.path.isfile(p) and not n.startswith(TMP_PREFIX):
                with open(p, "rb") as f:
                    out[f"{LISTS_DIR}/{n}"] = f.read()
    return out


def _write(rules_dir, rel, data):
    path = os.path.join(rules_dir, rel)
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, TMP_PREFIX + os.path.basename(path))
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o644)  # the engine (another user) must be able to read it
    os.replace(tmp, path)


def write_files(rules_dir, new, old, exact=False):
    """Swap to `new` ({rel: bytes}); `old` is what is there now. Lists first, conf files last, then stale lists are
    removed. With exact=True (rollback) every managed file not in `new` is removed, conf files included, so the
    previous set is restored exactly. Returns the list of changed paths."""
    changed = []
    order = sorted(new, key=lambda r: (not r.startswith(LISTS_DIR + "/"), r))  # lists first, then confs
    for rel in order:
        if old.get(rel) != new[rel]:
            _write(rules_dir, rel, new[rel])
            changed.append(rel)
    for rel in old:
        if rel not in new and (exact or rel.startswith(LISTS_DIR + "/")):
            try:
                os.remove(os.path.join(rules_dir, rel))
                changed.append(rel)
            except FileNotFoundError:
                pass
    return changed


def _restore(rules_dir, old):
    """Best effort: put back exactly the previous files. Returns an error text ('' = ok)."""
    try:
        write_files(rules_dir, old, managed_files(rules_dir), exact=True)
        return ""
    except OSError as e:
        return str(e)


def wait_for(status_file, checksum, timeout, poll=0.25):
    """Wait for a watcher report with this checksum. Reports with another checksum (an intermediate state the
    watcher may have caught mid-swap) are ignored."""
    end = time.monotonic() + timeout
    while True:
        st = read_status(status_file)
        if st and st.get("checksum") == checksum and st.get("result") in ("reloaded", "invalid", "error", "started"):
            return st
        if time.monotonic() >= end:
            return None
        time.sleep(poll)


@contextmanager
def lock(lock_file):
    os.makedirs(os.path.dirname(lock_file), exist_ok=True)
    with open(lock_file, "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def apply_files(files, rules_dir, engine_dir, status_file, timeout=20.0, poll=0.25):
    """Swap in `files` ({rel: str}) and wait for the engine. Caller holds the lock."""
    new = {k: v.encode("utf-8") if isinstance(v, str) else v for k, v in files.items()}
    for name in CONF_FILES:
        if name not in new:
            raise ValueError(f"{name} missing from generated files")
    old = managed_files(rules_dir)
    if old == new:
        # the files are in place - but "unchanged" is only ok if the engine reports it loaded exactly these files
        checksum = watcher_checksum(rules_dir, engine_dir)
        st = read_status(status_file)
        if not (st and st.get("checksum") == checksum):
            st = wait_for(status_file, checksum, timeout, poll)
        if st and st.get("result") in ("reloaded", "started"):
            return ApplyResult(True, "unchanged", "rules already in place and loaded", checksum)
        result = st.get("result", "error") if st else "timeout"
        message = (
            st.get("message", "")
            if st
            else f"the engine has not confirmed loading the current rules within {timeout:g} s"
        )
        return ApplyResult(
            False, result, "the rule files are unchanged but the engine has not loaded them: " + message, checksum
        )
    try:
        changed = write_files(rules_dir, new, old)
    except OSError as e:
        err = _restore(rules_dir, old)
        return ApplyResult(
            False,
            "error",
            f"writing the rules failed: {e}" + (f"; restoring failed too: {err}" if err else ""),
            rolled_back=True,
            rollback_result="error" if err else "restored",
        )
    checksum = watcher_checksum(rules_dir, engine_dir)
    st = wait_for(status_file, checksum, timeout, poll)
    if st and st.get("result") in ("reloaded", "started"):
        return ApplyResult(True, "reloaded", st.get("message", ""), checksum, changed)
    result = st.get("result") if st else "timeout"
    message = (
        st.get("message", "")
        if st
        else (
            f"the engine did not confirm the new rules within {timeout:g} s (is the engine watcher running and is "
            f"{status_file} shared with the backend?)"
        )
    )
    # roll back to exactly the previous files and wait for the engine to (re)load them
    err = _restore(rules_dir, old)
    if err:
        return ApplyResult(
            False,
            result,
            message + f"; restoring the previous rules failed: {err}",
            checksum,
            changed,
            rolled_back=True,
            rollback_result="error",
        )
    back = watcher_checksum(rules_dir, engine_dir)
    st2 = wait_for(status_file, back, timeout, poll)
    return ApplyResult(
        False,
        result,
        message,
        checksum,
        changed,
        rolled_back=True,
        rollback_result=(st2 or {}).get("result", "timeout"),
    )
