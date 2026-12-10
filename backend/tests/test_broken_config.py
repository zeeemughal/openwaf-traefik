# SPDX-License-Identifier: Apache-2.0
"""A broken openwaf.yml on disk must give a clear error on every interface, never a crash / 500. Reading the events
already stored (logs, statistics) still works: that is when they matter most (review of #11, L3)."""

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
    srv = mcp_server.build(lambda: Service(broken, interface="mcp"))

    async def main():
        async with Client(srv) as c:
            return [
                await c.call_tool(n, a)
                for n, a in (("sites", {}), ("show_config", {}), ("apply", {}), ("audit_trail", {}), ("logs", {}))
            ]

    res = anyio.run(main)
    for r in res[:3]:
        assert r.is_error and "mode" in r.content[0].text, r
    assert not res[3].is_error and not res[4].is_error  # the audit trail and the stored events need no config


def test_rest(broken):
    c = TestClient(create_app(TOKEN, broken))
    h = {"Authorization": f"Bearer {TOKEN}"}
    for path in ("/api/sites", "/api/config"):
        r = c.get(path, headers=h)
        assert r.status_code == 409 and r.json()["errors"][0].startswith("mode:"), path
    for path in ("/api/logs", "/api/stats?hours=24"):  # stored events: the overview keeps its chart
        assert c.get(path, headers=h).status_code == 200, path
    assert c.post("/api/apply", headers=h).status_code == 409
    assert c.get("/api/status", headers=h).json()["config_error"]


def test_cli_logs_still_read_the_stored_events(broken, capsys):
    assert cli.main(["logs"]) == 0
    assert "Traceback" not in capsys.readouterr().err
