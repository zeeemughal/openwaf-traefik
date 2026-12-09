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

SECRET_KEYS = {"token", "api_token", "password", "authorization"}


def _clean(v):
    if isinstance(v, dict):
        return {k: ("***" if k.lower() in SECRET_KEYS else _clean(x)) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in v]
    if isinstance(v, str) and len(v) > 4000:
        return v[:4000] + "...[truncated]"
    return v


def record(path: str, interface: str, command: str, arguments: dict, result: dict, actor: str = "") -> dict:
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
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line.encode("utf-8"))
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    return entry


def tail(path: str, n: int = 50) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()[-max(1, min(n, 1000)) :]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
