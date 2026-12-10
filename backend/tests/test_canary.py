# SPDX-License-Identifier: Apache-2.0
"""Canary target defaults: `openwaf test` (CLI, MCP `test_protection`, REST `POST /api/test`) works without
--url / --host when the backend knows Traefik."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from openwaf import cli, discovery, mcp_server
from openwaf.api import create_app
from openwaf.service import OpError, Service, traefik_entrypoint_url

ROUTERS = [
    {"name": "mon@docker", "rule": "Host(`monitor.example.com`)", "entryPoints": ["web"]},
    {"name": "tls@docker", "rule": "Host(`secure.example.com`)", "entryPoints": ["websecure"]},
    {"name": "app@docker", "rule": "Host(`app.example.com`)", "entryPoints": ["web", "websecure"]},
]


def svc(settings):
    return Service(settings, actor="tester")


@pytest.fixture
def traefik(basic_config, monkeypatch):
    basic_config.traefik_api = "http://traefik:8080"
    monkeypatch.setattr(discovery, "http_get_json", lambda url, timeout=5.0, auth="": ROUTERS)
    return basic_config


def test_traefik_entrypoint_url():
    assert traefik_entrypoint_url("http://traefik:8080") == "http://traefik"
    assert traefik_entrypoint_url("https://dokploy-traefik:8080/api") == "http://dokploy-traefik"
    assert traefik_entrypoint_url("http://[2001:db8::1]:8080") == "http://[2001:db8::1]"
    assert traefik_entrypoint_url("not a url") == ""


def test_defaults_from_traefik(traefik):
    target = svc(traefik).canary_target()
    assert target == {
        "url": "http://traefik",
        "url_source": "OPENWAF_TRAEFIK_API",
        # discovered, in block mode and on the web entrypoint (monitor.example.com is first but in monitor mode)
        "host": "app.example.com",
        "host_source": "Traefik",
        "host_mode": "block",
    }


def test_explicit_settings_win(traefik):
    traefik.test_url, traefik.test_host = "http://edge.example.com:8000", "shop.example.com"
    target = svc(traefik).canary_target()
    assert (target["url"], target["url_source"]) == ("http://edge.example.com:8000", "OPENWAF_TEST_URL")
    assert (target["host"], target["host_source"]) == ("shop.example.com", "OPENWAF_TEST_HOST")
    target = svc(traefik).canary_target("http://other.example.com", "x.example.com")
    assert (target["url_source"], target["host_source"]) == ("argument", "argument")


def test_web_entrypoint_preferred_among_blocking_hosts(traefik, monkeypatch):
    monkeypatch.setattr(discovery, "http_get_json", lambda url, timeout=5.0, auth="": ROUTERS[1:2] + ROUTERS[2:])
    # secure.example.com sorts first but is only on websecure; the canary's default URL is port 80
    assert svc(traefik).canary_target()["host"] == "app.example.com"


def test_discovery_failure_falls_back_to_configured_sites(traefik, monkeypatch):
    def down(url, timeout=5.0, auth=""):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(discovery, "http_get_json", down)
    target = svc(traefik).canary_target()
    assert (target["host"], target["host_source"], target["host_mode"]) == ("app.example.com", "config", "block")


def test_wildcards_are_skipped_and_monitor_sites_are_last_resort(settings):
    with open(settings.config_file, "w") as f:
        f.write("mode: monitor\nsites:\n  '*.example.com': {mode: block}\n  mon.example.com: {mode: monitor}\n")
    settings.test_url = "http://traefik"
    target = svc(settings).canary_target()
    assert (target["host"], target["host_mode"]) == ("mon.example.com", "monitor")


def test_explicit_url_without_any_site_uses_its_host(settings):
    with open(settings.config_file, "w") as f:
        f.write("mode: block\n")
    settings.test_url = "http://app.example.com"
    target = svc(settings).canary_target()
    assert (target["host"], target["host_source"]) == ("app.example.com", "url")


def test_clear_errors_when_nothing_is_known(basic_config, settings):
    with pytest.raises(OpError, match="no target: pass --url") as error:
        svc(basic_config).canary()
    assert error.value.status == 400 and "OPENWAF_TRAEFIK_API" in str(error.value)
    with open(settings.config_file, "w") as f:
        f.write("mode: block\n")
    settings.traefik_api = "http://traefik:8080"
    with pytest.raises(OpError, match="no target host"):
        svc(settings).canary()  # Traefik known but no router and no site: the Traefik host is not a site
    with pytest.raises(OpError, match="http"):
        svc(settings).canary("ftp://x")


class Recorder(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str, str]]] = []
    status = 403

    def do_GET(self):
        Recorder.seen.append((self.headers["Host"], self.path, self.headers["User-Agent"]))
        self.send_response(Recorder.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def entrypoint():
    Recorder.seen, Recorder.status = [], 403
    server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(5)


def test_canary_uses_the_discovered_host(traefik, entrypoint, capsys, monkeypatch):
    traefik.test_url = entrypoint
    result = svc(traefik).canary()
    assert result["ok"] and result["host"] == "app.example.com" and "protection is on" in result["message"]
    host, path, agent = Recorder.seen[-1]
    assert host == "app.example.com" and "openwaf_canary" in path and agent == "openwaf-canary"
    Recorder.status = 200
    with pytest.raises(OpError, match=r"NOT blocked \(HTTP 200\).*app.example.com \(from Traefik, mode block\)"):
        svc(traefik).canary()


def test_canary_through_cli_mcp_and_rest(traefik, entrypoint, capsys, monkeypatch):
    monkeypatch.setenv("OPENWAF_TEST_URL", entrypoint)
    monkeypatch.setenv("OPENWAF_TRAEFIK_API", "http://traefik:8080")
    assert cli.main(["test"]) == 0
    assert "PASS" in capsys.readouterr().out and Recorder.seen[-1][0] == "app.example.com"
    traefik.test_url = entrypoint

    async def main():
        async with Client(mcp_server.build(lambda: Service(traefik, interface="mcp"))) as c:
            return await c.call_tool("test_protection", {})

    result = anyio.run(main)
    assert not result.is_error and result.structured_content["host_source"] == "Traefik"
    token = "test-token-0123456789abcdef"
    response = TestClient(create_app(token, traefik)).post("/api/test", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200 and response.json()["host"] == "app.example.com"


def test_canary_request_failure(traefik):
    traefik.test_url = "http://127.0.0.1:9"  # discard port: nothing listens
    with pytest.raises(OpError, match=r"canary request to http://127\.0\.0\.1:9 with Host app\.example\.com") as error:
        svc(traefik).canary(timeout=2)
    assert error.value.status == 502
