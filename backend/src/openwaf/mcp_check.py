# SPDX-License-Identifier: Apache-2.0
"""`openwaf mcp-check`: start the MCP server over stdio like an AI assistant would, and check it.

Lists the tools, verifies their annotations (read-only tools: read_only_hint=True, destructive_hint=False; changing
tools: read_only_hint=False, destructive_hint=True) and calls the read-only `status` and `sites` tools. Changes
nothing, so it can run on any install: `docker exec openwaf-backend openwaf mcp-check`.

The MCP SDK 2.x uses snake_case attributes (`tool.annotations.read_only_hint`, `result.is_error`,
`result.structured_content`); on the wire they are readOnlyHint, isError, structuredContent.
"""

from __future__ import annotations

import os
import sys
from typing import Any, TypedDict

TIMEOUT = 60.0


class Check(TypedDict):
    name: str
    ok: bool
    detail: str


class Report(TypedDict):
    ok: bool
    checks: list[Check]


def stdio_server() -> Any:
    """`openwaf mcp` with this Python and this environment (the same settings as the command that runs the check)."""
    from mcp import StdioServerParameters

    return StdioServerParameters(command=sys.executable, args=["-m", "openwaf.cli", "mcp"], env=dict(os.environ))


def annotation_problems(tools: list[Any], read_only: frozenset[str], changing: frozenset[str]) -> list[str]:
    """Wrong or missing annotations, missing and unknown tools."""
    problems: list[str] = []
    names = {tool.name for tool in tools}
    problems += [f"missing tool {name}" for name in sorted((read_only | changing) - names)]
    problems += [f"unknown tool {name}" for name in sorted(names - read_only - changing)]
    for tool in tools:
        hints = tool.annotations
        read_only_hint = getattr(hints, "read_only_hint", None)
        destructive_hint = getattr(hints, "destructive_hint", None)
        if tool.name in read_only and (read_only_hint is not True or destructive_hint is not False):
            problems.append(f"{tool.name}: read-only tool must have read_only_hint=True, destructive_hint=False")
        if tool.name in changing and (read_only_hint is not False or destructive_hint is not True):
            problems.append(f"{tool.name}: changing tool must have read_only_hint=False, destructive_hint=True")
    return problems


def _error_text(result: Any) -> str:
    return " ".join(getattr(item, "text", "") for item in result.content or [])[:300]


async def _check(server: Any, read_only: frozenset[str], changing: frozenset[str]) -> list[Check]:
    import anyio
    from mcp import Client

    checks: list[Check] = []
    with anyio.fail_after(TIMEOUT):
        async with Client(server) as client:
            checks.append({"name": "server", "ok": True, "detail": "started, initialised"})
            tools = (await client.list_tools()).tools
            problems = annotation_problems(tools, read_only, changing)
            counts = f"{len(tools)} tools ({len(read_only)} read-only, {len(changing)} changing expected)"
            checks.append({"name": "tools", "ok": not problems, "detail": "; ".join(problems) or counts})
            status = await client.call_tool("status", {})
            if status.is_error:
                checks.append({"name": "status", "ok": False, "detail": _error_text(status)})
            else:
                data = status.structured_content or {}
                detail = f"engine {data.get('engine', {}).get('result', '?')}, mode {data.get('mode', '?')}"
                if data.get("config_error"):
                    detail += ", config INVALID"
                detail += "".join(f"; WARNING: {warning}" for warning in data.get("warnings") or [])
                checks.append({"name": "status", "ok": True, "detail": detail})
            found = await client.call_tool("sites", {})
            if found.is_error:
                checks.append({"name": "sites", "ok": False, "detail": _error_text(found)})
            else:
                data = found.structured_content or {}
                detail = (
                    f"{len(data.get('configured') or {})} configured, {len(data.get('discovered') or [])} "
                    f"discovered hosts (discovery {data.get('discovery', '?')})"
                )
                checks.append({"name": "sites", "ok": True, "detail": detail})
    return checks


def run(server: Any = None, read_only: frozenset[str] | None = None, changing: frozenset[str] | None = None) -> Report:
    """Run the check against `server` (default: `openwaf mcp` over stdio; tests pass an in-memory server)."""
    import anyio

    from .mcp_server import CHANGING_TOOLS, READ_ONLY_TOOLS

    read_only = READ_ONLY_TOOLS if read_only is None else read_only
    changing = CHANGING_TOOLS if changing is None else changing
    try:
        checks = anyio.run(_check, server if server is not None else stdio_server(), read_only, changing)
    except Exception as error:  # startup failures arrive wrapped in exception groups
        reason: BaseException = error
        while isinstance(reason, BaseExceptionGroup) and reason.exceptions:
            reason = reason.exceptions[0]
        checks = [{"name": "server", "ok": False, "detail": f"{type(reason).__name__}: {reason}"[:500]}]
    return {"ok": all(check["ok"] for check in checks), "checks": checks}
