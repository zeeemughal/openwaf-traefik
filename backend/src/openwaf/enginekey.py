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


def read(path: str) -> str:
    """The key, "" when the file is missing or invalid (logged)."""
    try:
        with open(path, encoding="utf-8") as f:
            key = f.read().strip()
    except FileNotFoundError:
        return ""
    except OSError as error:
        log.error("engine key %s: %s - per-app settings (labels) are ignored", path, error)
        return ""
    if not KEY_RE.match(key):
        log.error("engine key %s: not 32-128 characters A-Z a-z 0-9 _ - - per-app settings (labels) are ignored", path)
        return ""
    return key


def new_key() -> str:
    return secrets.token_urlsafe(32)  # 43 characters, 256 bits


def write(path: str, key: str) -> None:
    """Store `key` (0600, atomically, through a temp file with a unique name)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".engine-key-", dir=directory)  # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key + "\n")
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
