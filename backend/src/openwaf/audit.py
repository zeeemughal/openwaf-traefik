# SPDX-License-Identifier: Apache-2.0
"""Audit trail of changes: one JSON object per line {time, interface, command, arguments, result}.

Written by the service layer, so changes from the CLI, the MCP server and the REST API are all recorded -
including failed changes and rollbacks. Tokens are never passed in arguments.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
from typing import Any

SECRET_KEYS = {"token", "api_token", "password", "authorization"}
MAX_VALUE = 4000  # longer strings (e.g. custom rules) are truncated in the trail
FILE_MODE = 0o600


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("***" if k.lower() in SECRET_KEYS else _clean(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, str) and len(value) > MAX_VALUE:
        return value[:MAX_VALUE] + "...[truncated]"
    return value


def record(
    path: str, interface: str, command: str, arguments: dict[str, Any], result: dict[str, Any], actor: str = ""
) -> dict[str, Any]:
    """Append one entry (with an exclusive lock). Raises OSError (the caller logs it)."""
    entry = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "ts": int(time.time()),
        "interface": interface,
        "actor": actor,
        "command": command,
        "arguments": _clean(arguments or {}),
        "result": _clean(result or {}),
    }
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False, default=str) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, FILE_MODE)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line.encode("utf-8"))
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    return entry


def tail(path: str, entries: int = 50) -> list[dict[str, Any]]:
    """The last `entries` entries, oldest first ([] if there is no trail yet)."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()[-max(1, entries) :]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
