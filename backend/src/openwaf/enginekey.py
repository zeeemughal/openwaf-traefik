# SPDX-License-Identifier: Apache-2.0
"""The engine key: authenticates the OpenWAF plugin to the engine for per-app settings (labels).

The plugin's per-app settings travel to the engine as X-OpenWAF-* request headers. The engine must not take them from
anybody else - an older plugin or another proxy may forward a client's own X-OpenWAF-* headers. So the generated
label rules only act on requests that carry this key in `X-OpenWAF-Key` (the plugin option `engineKey`); without a
key file, no label rule is generated and the headers are ignored (fail safe).

The key is a file the backend creates (`openwaf labels key`), readable by the backend only. The generated rules
contain only its SHA-1 (ModSecurity compares `t:sha1,t:hexEncode` of the header), the engine masks the header in its
audit log (`sanitiseRequestHeader`), and no interface returns it except `openwaf labels key` on the CLI.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import secrets
import tempfile

log = logging.getLogger(__name__)

HEADER = "X-OpenWAF-Key"
KEY_RE = re.compile(r"\A[A-Za-z0-9_-]{32,128}\Z", re.ASCII)  # same as the plugin's engineKeyRe


_reported: set[tuple[str, float]] = set()  # (path, mtime) of invalid key files already logged


def read(path: str) -> str:
    """The key, "" when the file is missing or invalid (logged once per version of the file: the collector reads it
    every round)."""
    try:
        stamp = os.stat(path).st_mtime
        with open(path, encoding="utf-8") as f:
            key = f.read().strip()
    except FileNotFoundError:
        return ""
    except OSError as error:
        _report(path, 0.0, f"{error}")
        return ""
    if not KEY_RE.match(key):
        _report(path, stamp, "not 32-128 characters A-Z a-z 0-9 _ -")
        return ""
    return key


def _report(path: str, stamp: float, problem: str) -> None:
    if (path, stamp) not in _reported:
        _reported.add((path, stamp))
        log.error("engine key %s: %s - per-app settings that relax protection are ignored", path, problem)


def new_key() -> str:
    return secrets.token_urlsafe(32)  # 43 characters, 256 bits


def write_temp(path: str, key: str) -> str:
    """Write `key` to a new temp file (0600, unique name) next to `path`; returns its name (os.replace it to store)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".engine-key-", dir=directory)  # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key + "\n")
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise
    return tmp


def write(path: str, key: str) -> None:
    """Store `key` (0600, atomically)."""
    tmp = write_temp(path, key)
    try:
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def create(path: str) -> str:
    """Write a new random key and return it."""
    key = new_key()
    write(path, key)
    return key


def digest(key: str) -> str:
    """What the generated rule compares: lower-case hex SHA-1 (ModSecurity has no SHA-256 transformation)."""
    return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest() if key else ""
