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
