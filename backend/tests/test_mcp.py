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

READ_ONLY = mcp_server.READ_ONLY_TOOLS
CHANGING = mcp_server.CHANGING_TOOLS


def server(settings):
    return mcp_server.build(lambda: Service(settings, interface="mcp"))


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
    app = mcp_server.http_app(token, basic_config, server(basic_config))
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
    url, _token = http_server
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


# MCP over HTTP: the same minimum token length as the REST API (docs review of #14, M6)
def test_mcp_over_http_needs_a_token_of_16_characters(basic_config, monkeypatch):
    from openwaf import server as serve_module

    with pytest.raises(ValueError, match="at least 16 characters"):
        mcp_server.http_app("short-token", basic_config, server(basic_config))
    basic_config.mcp_http_enabled = True
    monkeypatch.setenv("OPENWAF_API_TOKEN", "fifteen-chars-x")
    assert serve_module.serve(basic_config) == serve_module.EXIT_USAGE  # refuses to start (logged)


# deploy/docker-compose.mcp.yml (review of #15, L3): MCP over HTTP listens on the UI network only, like the REST API,
# and is reached through the UI container's /mcp; the Host check is only DNS-rebinding protection. Reachability from
# the Traefik network is checked in tests/e2e/ui-test.sh.
def test_the_documented_mcp_http_setup(basic_config):
    import os
    import re

    import uvicorn
    import yaml

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "deploy", "docker-compose.mcp.yml")) as f:
        backend = yaml.safe_load(f)["services"]["openwaf-backend"]
    env = dict(item.split("=", 1) for item in backend["environment"])
    # a Unix socket in the volume shared with the UI only: never on a network
    assert "ports" not in backend and env["OPENWAF_MCP_SOCKET"] == "/run/openwaf/mcp.sock"
    with open(os.path.join(root, "ui", "nginx", "default.conf")) as f:
        nginx = f.read()
    mcp = nginx[nginx.index("location = /mcp {") :]
    mcp = mcp[: mcp.index("}")]
    assert "proxy_pass http://unix:/run/openwaf/mcp.sock;" in mcp and "proxy_set_header Host $http_host;" in mcp
    allowed = re.sub(r"\$\{OPENWAF_UI_PORT:-(\d+)\}", r"\1", env["OPENWAF_MCP_ALLOWED_HOSTS"]).split(",")
    assert allowed == ["127.0.0.1:8090", "localhost:8090"]  # the UI's port (the SSH tunnel)
    basic_config.mcp_host = "127.0.0.1"
    basic_config.mcp_allowed_hosts = allowed
    token = "t" * 32
    port = free_port()
    app = mcp_server.http_app(token, basic_config, server(basic_config))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if srv.started:
                break
            time.sleep(0.05)
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "1"}}}  # fmt: skip
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
        url = f"http://127.0.0.1:{port}/mcp"
        tunnel = httpx.post(url, json=init, headers={**headers, "Host": "127.0.0.1:8090"})
        assert tunnel.status_code == 200, tunnel.text
        rebound = httpx.post(url, json=init, headers={**headers, "Host": "attacker.example:8090"})
        assert rebound.status_code in (400, 403, 421), rebound.status_code  # a DNS-rebinding page
        # the dashboard's public domain (docker-compose.ui-public.yml): MCP stays on the SSH tunnel
        public = httpx.post(url, json=init, headers={**headers, "Host": "waf.example.com"})
        assert public.status_code == 421, public.status_code
    finally:
        srv.should_exit = True
        t.join(5)
