# SPDX-License-Identifier: Apache-2.0
"""openwaf serve: refuses HTTP interfaces without a token, opens nothing by default, stops on SIGTERM."""

import os
import signal
import socket
import subprocess
import sys
import threading
import time

from openwaf import server


def test_http_interfaces_need_a_token(settings, monkeypatch):
    monkeypatch.delenv("OPENWAF_API_TOKEN", raising=False)
    monkeypatch.delenv("OPENWAF_API_TOKEN_FILE", raising=False)
    settings.api_enabled = True
    assert server.serve(settings) == server.EXIT_USAGE
    settings.api_enabled, settings.mcp_http_enabled = False, True
    assert server.serve(settings) == server.EXIT_USAGE


def test_public_dashboard_needs_a_long_token(settings, monkeypatch):
    """OPENWAF_UI_DOMAIN: the token's SHA-1 is in the WAF rules - refuse a token a brute force could find."""
    monkeypatch.delenv("OPENWAF_API_TOKEN_FILE", raising=False)
    monkeypatch.setenv("OPENWAF_API_TOKEN", "a" * 31)
    settings.api_enabled, settings.ui_domain = True, "waf.example.com"
    assert server.serve(settings) == server.EXIT_USAGE


def test_token_file(settings, monkeypatch, tmp_path):
    token = tmp_path / "token"
    token.write_text("file-token-0123456789\n")
    monkeypatch.delenv("OPENWAF_API_TOKEN", raising=False)
    monkeypatch.setenv("OPENWAF_API_TOKEN_FILE", str(token))
    assert settings.api_token() == "file-token-0123456789"


def test_collector_only_until_sigterm(settings):
    """Default mode: no listening socket, collects, exits 0 promptly on SIGTERM (as PID 1 in a container)."""
    settings.collect_interval = 0.05
    calls = []

    def fake_collect(self):
        calls.append(1)
        return 0

    original = server.Service.collect
    server.Service.collect = fake_collect  # type: ignore[method-assign]
    try:
        threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
        started = time.monotonic()
        assert server.serve(settings) == 0
        assert time.monotonic() - started < 3
    finally:
        server.Service.collect = original  # type: ignore[method-assign]
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.default_int_handler)
    assert len(calls) >= 2


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_api_process_serves_and_stops_on_sigterm(settings, tmp_path):
    """The real process: REST API on 127.0.0.1, /healthz answers, SIGTERM stops it quickly."""
    port = free_port()
    env = {**os.environ, "OPENWAF_API": "on", "OPENWAF_API_TOKEN": "process-token-0123456789",
           "OPENWAF_LISTEN_PORT": str(port), "OPENWAF_COLLECT_INTERVAL": "60"}  # fmt: skip
    proc = subprocess.Popen([sys.executable, "-m", "openwaf.cli", "serve"], env=env, stderr=subprocess.PIPE)
    try:
        import httpx

        for _ in range(100):
            try:
                if httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise AssertionError("API did not start")
        assert httpx.get(f"http://127.0.0.1:{port}/api/status", timeout=2).status_code == 401
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()


def listening(path: str) -> bool:
    with socket.socket(socket.AF_UNIX) as s:
        return s.connect_ex(path) == 0


def test_api_and_mcp_on_unix_sockets(settings):
    """OPENWAF_LISTEN_SOCKET / OPENWAF_MCP_SOCKET: no TCP port; a stale socket file from a previous run is replaced;
    the sockets are 0666 (the shared directory decides who connects)."""
    import shutil
    import stat
    import tempfile

    import httpx

    directory = tempfile.mkdtemp(prefix="ow", dir="/tmp")  # AF_UNIX paths are short (104 bytes on macOS)
    api_sock, mcp_sock = os.path.join(directory, "api.sock"), os.path.join(directory, "mcp.sock")
    stale = socket.socket(socket.AF_UNIX)
    stale.bind(api_sock)  # left behind, as after a crash
    stale.close()
    port = free_port()
    env = {**os.environ, "OPENWAF_API": "on", "OPENWAF_MCP_HTTP": "on", "OPENWAF_API_TOKEN": "socket-token-0123456789",
           "OPENWAF_LISTEN_SOCKET": api_sock, "OPENWAF_MCP_SOCKET": mcp_sock, "OPENWAF_LISTEN_PORT": str(port),
           "OPENWAF_COLLECT_INTERVAL": "60"}  # fmt: skip
    proc = subprocess.Popen([sys.executable, "-m", "openwaf.cli", "serve"], env=env, stderr=subprocess.PIPE)
    try:
        with (
            httpx.Client(transport=httpx.HTTPTransport(uds=api_sock), base_url="http://ui") as api,
            httpx.Client(transport=httpx.HTTPTransport(uds=mcp_sock), base_url="http://127.0.0.1:8090") as mcp,
        ):
            # wait with a plain socket: a failed httpx connect to a Unix socket leaves its socket unclosed
            for _ in range(100):
                if all(listening(path) for path in (api_sock, mcp_sock)):
                    break
                time.sleep(0.1)
            else:
                raise AssertionError("API did not start on its socket")
            assert api.get("/healthz", timeout=1).status_code == 200
            assert api.get("/api/status").status_code == 401
            headers = {"Authorization": "Bearer socket-token-0123456789"}
            assert api.get("/api/status", headers=headers).status_code == 200
            assert mcp.post("/mcp", json={}).status_code == 401
            for path in (api_sock, mcp_sock):
                mode = os.stat(path).st_mode
                assert stat.S_ISSOCK(mode) and stat.S_IMODE(mode) == 0o666
            with socket.socket() as tcp:  # nothing on the TCP port
                assert tcp.connect_ex(("127.0.0.1", port)) != 0
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()
        shutil.rmtree(directory, ignore_errors=True)
