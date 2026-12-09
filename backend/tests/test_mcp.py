# SPDX-License-Identifier: Apache-2.0
import socket
import threading
import time

import anyio
import httpx
import pytest
from mcp import Client

from openwaf import audit, mcp_server
from openwaf.service import Service

READ_ONLY = {"status", "validate", "show_config", "sites", "logs", "explain", "audit_trail", "test_protection"}
CHANGING = {
    "apply",
    "site_set",
    "site_remove",
    "mode_set",
    "ip_list",
    "exclusion_add",
    "exclusion_remove",
    "custom_rules_set",
    "lists_update",
}


def server(settings):
    return mcp_server.build(lambda actor="": Service(settings, interface="mcp", actor=actor))


def test_tool_listing_and_annotations(basic_config):
    async def main():
        async with Client(server(basic_config)) as c:
            return (await c.list_tools()).tools

    tools = anyio.run(main)
    names = {t.name for t in tools}
    assert names == READ_ONLY | CHANGING
    for t in tools:
        wire = t.annotations.model_dump(by_alias=True, exclude_none=True)
        assert t.description
        if t.name in READ_ONLY:
            assert wire["readOnlyHint"] is True and wire["destructiveHint"] is False
        else:
            assert wire["readOnlyHint"] is False and wire["destructiveHint"] is True


def test_calls_and_audit(basic_config, watcher):
    async def main():
        async with Client(server(basic_config)) as c:
            st = await c.call_tool("status", {})
            ch = await c.call_tool("site_set", {"host": "api.example.com", "mode": "monitor"})
            bad = await c.call_tool("ip_list", {"list_name": "block", "op": "add", "ip": "nope"})
            ex = await c.call_tool("explain", {"key": "203.0.113.1"})
            return st, ch, bad, ex

    st, ch, bad, ex = anyio.run(main)
    assert not st.is_error and st.structured_content["mode"] == "block"
    assert not ch.is_error and ch.structured_content["apply"]["result"] == "reloaded"
    assert bad.is_error and "invalid IP" in bad.content[0].text
    assert ex.structured_content["type"] == "ip"
    trail = audit.tail(basic_config.audit_trail)
    assert [(t["interface"], t["command"], t["result"]["ok"]) for t in trail] == [
        ("mcp", "site set", True),
        ("mcp", "ip block add", False),
    ]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def http_server(basic_config):
    import uvicorn

    port = free_port()
    token = "t" * 32
    app = mcp_server.http_app(token, "127.0.0.1", server(basic_config))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp", token
    srv.should_exit = True
    t.join(5)


def test_streamable_http_requires_token(http_server):
    url, token = http_server
    r = httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r.status_code == 401
    r = httpx.post(url, json={}, headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401


def test_streamable_http_client(http_server):
    import httpx2
    from mcp.client.streamable_http import streamable_http_client

    url, token = http_server

    async def main():
        async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as hc:
            async with Client(streamable_http_client(url, http_client=hc)) as c:
                tools = (await c.list_tools()).tools
                st = await c.call_tool("status", {})
                return tools, st

    tools, st = anyio.run(main)
    assert len(tools) == len(READ_ONLY | CHANGING)
    assert st.structured_content["mode"] == "block"
