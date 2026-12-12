# SPDX-License-Identifier: Apache-2.0
"""`openwaf mcp-check`: the MCP self-check that works on any install."""

import json
from types import SimpleNamespace

from mcp_types import ToolAnnotations

from openwaf import cli, mcp_check, mcp_server
from openwaf.service import Service


def test_stdio_server_passes_every_check(basic_config, capsys):
    """The real thing: `python -m openwaf.cli mcp` as a subprocess over stdio, with this environment."""
    assert cli.main(["mcp-check"]) == 0
    out = capsys.readouterr().out
    lines = out.strip().splitlines()
    expected = [["OK", "server"], ["OK", "tools"], ["OK", "status"], ["OK", "sites"]]
    assert [line.split()[:2] for line in lines] == expected
    assert "26 tools (10 read-only, 16 changing expected)" in out and "mode block" in out
    assert cli.main(["--json", "mcp-check"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def in_memory(settings):
    return mcp_server.build(lambda: Service(settings, interface="mcp"))


def test_wrong_annotations_and_missing_tools_fail():
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name="broken")

    @server.tool(annotations=mcp_server.CHANGE)  # a read-only tool marked as changing
    def status() -> dict:
        return {"engine": {"result": "reloaded"}, "mode": "block"}

    @server.tool(annotations=mcp_server.READ)
    def sites() -> dict:
        return {"configured": {}, "discovered": [], "discovery": "off"}

    report = mcp_check.run(server, read_only=frozenset({"status", "sites", "backup"}), changing=frozenset())
    checks = {c["name"]: c for c in report["checks"]}
    assert not report["ok"] and not checks["tools"]["ok"] and checks["status"]["ok"] and checks["sites"]["ok"]
    assert "missing tool backup" in checks["tools"]["detail"]
    assert "status: read-only tool must have" in checks["tools"]["detail"]


def test_annotation_rules():
    def tool(name, **hints):
        return SimpleNamespace(name=name, annotations=ToolAnnotations(**hints) if hints else None)

    ok = [
        tool("a", read_only_hint=True, destructive_hint=False),
        tool("b", read_only_hint=False, destructive_hint=True),
    ]
    assert mcp_check.annotation_problems(ok, frozenset({"a"}), frozenset({"b"})) == []
    bad = [tool("a"), tool("b", read_only_hint=True, destructive_hint=True), tool("c", read_only_hint=True)]
    problems = mcp_check.annotation_problems(bad, frozenset({"a"}), frozenset({"b"}))
    assert problems == [
        "unknown tool c",
        "a: read-only tool must have read_only_hint=True, destructive_hint=False",
        "b: changing tool must have read_only_hint=False, destructive_hint=True",
    ]


def test_failing_tool_calls_are_reported(settings):
    with open(settings.config_file, "w") as f:
        f.write("mode: nope\n")  # status still answers (config INVALID); sites fails
    report = mcp_check.run(in_memory(settings))
    checks = {c["name"]: c for c in report["checks"]}
    assert checks["status"]["ok"] and "config INVALID" in checks["status"]["detail"]
    assert not checks["sites"]["ok"] and "invalid config" in checks["sites"]["detail"]
    assert not report["ok"]


def test_server_that_does_not_start(monkeypatch, capsys, basic_config):
    from mcp import StdioServerParameters

    monkeypatch.setattr(
        mcp_check, "stdio_server", lambda: StdioServerParameters(command="/nonexistent/openwaf", args=["mcp"])
    )
    assert cli.main(["mcp-check"]) == 1
    assert capsys.readouterr().out.startswith("FAIL server")
