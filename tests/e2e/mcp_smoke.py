# SPDX-License-Identifier: Apache-2.0
"""MCP smoke test, run inside the backend container: start `openwaf mcp` over stdio, list tools, call a few."""
import os
import sys

import anyio
from mcp import Client, StdioServerParameters


async def main():
    async with Client(StdioServerParameters(command="openwaf", args=["mcp"], env=dict(os.environ))) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert {"status", "sites", "logs", "explain", "site_set", "ip_list", "apply"} <= set(tools), sorted(tools)
        assert tools["status"].annotations.read_only_hint is True
        assert tools["site_set"].annotations.read_only_hint is False and tools["site_set"].annotations.destructive_hint is True
        st = await c.call_tool("status", {})
        assert not st.is_error and st.structured_content["engine"]["result"] == "reloaded", st
        sites = await c.call_tool("sites", {})
        hosts = {d["host"] for d in sites.structured_content["discovered"]}
        assert {"app.localhost", "monitor.localhost"} <= hosts, hosts
        app = next(d for d in sites.structured_content["discovered"] if d["host"] == "app.localhost")
        assert len(hosts) == len(sites.structured_content["discovered"]), "one entry per host"
        assert app["inspected"] == "partial" and app["routers"], app  # web inspected, bare not
        logs = await c.call_tool("logs", {"site": "app.localhost", "action": "blocked"})
        assert logs.structured_content["events"], "no blocked events via MCP"
        bad = await c.call_tool("ip_list", {"list_name": "block", "op": "add", "ip": "not-an-ip"})
        assert bad.is_error
    print(f"MCP OK: {len(tools)} tools")


try:
    anyio.run(main)
except BaseException as e:  # noqa: BLE001 - assertion errors arrive wrapped in exception groups
    print("MCP FAIL:", repr(e)[:2000])
    sys.exit(1)
