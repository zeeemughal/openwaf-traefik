# SPDX-License-Identifier: Apache-2.0
"""A broken openwaf.yml on disk must give a clear error on every interface, never a crash / 500."""

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from openwaf import cli, mcp_server
from openwaf.api import create_app
from openwaf.service import Service

TOKEN = "test-token-0123456789abcdef"


@pytest.fixture
def broken(settings):
    with open(settings.config_file, "w") as f:
        f.write("mode: sometimes\nsites: {app.example.com: {mode: nope}}\n")
    return settings


@pytest.mark.parametrize(
    "args",
    [
        ["logs"],
        ["sites"],
        ["config"],
        ["explain", "203.0.113.1"],
        ["collect"],
        ["exclusion", "list"],
        ["apply"],
        ["ip", "block", "add", "203.0.113.1"],
    ],
)
def test_cli(broken, capsys, args):
    assert cli.main(args) == 1
    err = capsys.readouterr().err
    assert "invalid config" in err.lower() or "mode:" in err
    assert "Traceback" not in err


def test_cli_status_reports_it(broken, capsys):
    assert cli.main(["status"]) == 1
    assert "INVALID" in capsys.readouterr().out


def test_mcp(broken):
    srv = mcp_server.build(lambda actor="": Service(broken, interface="mcp"))

    async def main():
        async with Client(srv) as c:
            return [
                await c.call_tool(n, a)
                for n, a in (("logs", {}), ("sites", {}), ("show_config", {}), ("audit_trail", {}), ("apply", {}))
            ]

    res = anyio.run(main)
    for r in res[:3] + res[4:]:
        assert r.is_error and "mode" in r.content[0].text, r
    assert not res[3].is_error  # the audit trail does not need the config


def test_rest(broken):
    c = TestClient(create_app(TOKEN, broken))
    h = {"Authorization": f"Bearer {TOKEN}"}
    for path in ("/api/logs", "/api/sites", "/api/config"):
        r = c.get(path, headers=h)
        assert r.status_code == 409 and r.json()["errors"][0].startswith("mode:"), path
    assert c.post("/api/apply", headers=h).status_code == 409
    assert c.get("/api/status", headers=h).json()["config_error"]
