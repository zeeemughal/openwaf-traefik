# SPDX-License-Identifier: Apache-2.0
"""The engine key: authenticates the OpenWAF plugin to the engine.

Every container on Traefik's network can reach the engine. The engine trusts the visitor address in `X-Real-Ip`
(rate limits, bans, IP lists, logs) and the per-app settings in X-OpenWAF-* headers - so it must only take requests
from the plugin. The plugin sends this key in `X-OpenWAF-Key` on every engine request; the engine's key gate (the
outer layer of engine/waf-vhosts.conf, outside ModSecurity) refuses every request without a valid key with 511 before
any rule runs. The gate compares Apache's `sha1()` of the header with the digests in the generated
`openwaf-gate.conf` (generator.gate_conf); the inner rules only mask the header in the audit log and flag keyed
requests for the per-app label rules.

The key is a file the backend creates (`openwaf key`, or the first `openwaf apply`), in a directory that Traefik can
read too - a subdirectory of Traefik's dynamic configuration directory, mounted into the backend on its own: the
plugin reads it (option `engineKeyFile`), so the key never appears in Traefik's configuration or API. The name has
no .yml / .yaml / .toml extension, so Traefik's file provider skips it (it loads only those, also in
subdirectories). The gate and the rules contain only its SHA-1, and no interface returns it.

Rotation (`openwaf key --rotate`): a gate and rules accepting the new and the previous key are applied, then the new
key file replaces the old one (the plugin re-reads it within seconds), and the previous key's digest - kept in
`<state>/engine-key-rotation.json`, never the key - is dropped after a grace period: by `openwaf serve` on its own,
or by the first apply after it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
import time
from typing import Any

log = logging.getLogger(__name__)

HEADER = "X-OpenWAF-Key"
KEY_RE = re.compile(r"\A[A-Za-z0-9_-]{32,128}\Z", re.ASCII)  # same as the plugin's engineKeyRe


_reported: dict[str, float] = {}  # path -> mtime of the invalid key file last logged (one entry per path)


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
    if _reported.get(path) != stamp:
        _reported[path] = stamp
        log.error("engine key %s: %s - the engine refuses requests with it", path, problem)


def new_key() -> str:
    return secrets.token_urlsafe(32)  # 43 characters, 256 bits


def write_temp(path: str, key: str, gid: int | None = None) -> str:
    """Write `key` to a new temp file next to `path` (unique name); returns its name (os.replace it to store). Mode
    0600; with `gid` (OPENWAF_ENGINE_KEY_GID, Traefik running as a non-root user in that group) group `gid` and mode
    0640. Setting the group needs the backend to be in it (compose `group_add`); if it is not, nothing is written."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".engine-key-", dir=directory)  # 0600
    try:
        if gid is not None:
            try:
                os.fchown(fd, -1, gid)
            except PermissionError as error:
                raise PermissionError(
                    error.errno,
                    f"cannot give the engine key file the group {gid} (OPENWAF_ENGINE_KEY_GID): the backend is not "
                    f"in that group - add `group_add: [\"{gid}\"]` to the backend in the compose file",
                ) from error
            os.fchmod(fd, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            f.write(key + "\n")
    except BaseException:
        if fd >= 0:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise
    return tmp


def write(path: str, key: str, gid: int | None = None) -> None:
    """Store `key` atomically (mode and group: write_temp)."""
    tmp = write_temp(path, key, gid)
    try:
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def create(path: str, gid: int | None = None) -> str:
    """Write a new random key and return it."""
    key = new_key()
    write(path, key, gid)
    return key


def access_problem(path: str, gid: int | None) -> str:
    """What `status` reports when the key file's group / mode is not what OPENWAF_ENGINE_KEY_GID asks for ("" =
    fine, no file, or the variable is unset: the mode is then not checked, as before)."""
    if gid is None:
        return ""
    try:
        st = os.stat(path)
    except OSError:
        return ""
    if st.st_gid == gid and st.st_mode & 0o777 == 0o640:
        return ""
    return (
        f"engine key {path} has group {st.st_gid}, mode {st.st_mode & 0o777:04o}, not group {gid}, mode 0640 "
        "(OPENWAF_ENGINE_KEY_GID): a Traefik running in that group cannot read it - `openwaf key --rotate` "
        "writes it again"
    )


def digest(key: str) -> str:
    """What the generated rule compares: lower-case hex SHA-1 (ModSecurity has no SHA-256 transformation)."""
    return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest() if key else ""


ROTATION_FILE = "engine-key-rotation.json"


def rotation(state_dir: str) -> dict[str, Any]:
    """The rotation in progress: {"previous_sha1": digest still accepted, "since": unix time} or {} (none / damaged:
    a damaged file drops the previous key - the safe direction)."""
    try:
        with open(os.path.join(state_dir, ROTATION_FILE), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    previous, since = data.get("previous_sha1"), data.get("since")
    if not (isinstance(previous, str) and re.fullmatch(r"[0-9a-f]{40}", previous)):
        return {}
    if not isinstance(since, (int, float)):
        return {}
    return {"previous_sha1": previous, "since": float(since)}


def rotation_start(state_dir: str, previous_sha1: str, now: float | None = None) -> None:
    os.makedirs(state_dir, exist_ok=True)
    path = os.path.join(state_dir, ROTATION_FILE)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"previous_sha1": previous_sha1, "since": time.time() if now is None else now}, f)
    os.replace(tmp, path)


def rotation_end(state_dir: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.remove(os.path.join(state_dir, ROTATION_FILE))
