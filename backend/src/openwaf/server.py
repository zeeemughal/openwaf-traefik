# SPDX-License-Identifier: Apache-2.0
"""`openwaf serve`: the backend container's long-running process.

Always: collect the engine's audit log into SQLite every few seconds. Optional (off by default, so a CLI-only
install opens no ports): the REST API (--api / OPENWAF_API=on) and the MCP server over streamable HTTP
(--mcp-http / OPENWAF_MCP_HTTP=on, port OPENWAF_MCP_PORT, default 8081). Both need OPENWAF_API_TOKEN.
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
import threading

from .service import Service
from .settings import Settings, api_token


def _collector_loop(settings: Settings, interval: float, stop: threading.Event):
    svc = Service(settings, interface="serve")
    while not stop.is_set():
        try:
            svc.collect()
        except Exception as e:  # noqa: BLE001 - keep running; report on stderr
            print(f"collector: {e}", file=sys.stderr, flush=True)
        stop.wait(interval)


def serve(settings: Settings, api=False, mcp_http=False, host="127.0.0.1", port=8080, interval=10.0) -> int:
    stop = threading.Event()
    t = threading.Thread(target=_collector_loop, args=(settings, interval, stop), daemon=True)
    t.start()
    servers = []
    if api or mcp_http:
        import uvicorn

        token = api_token()
        if not token:
            print(
                "ERROR: the REST API / MCP over HTTP need OPENWAF_API_TOKEN (or OPENWAF_API_TOKEN_FILE)",
                file=sys.stderr,
            )
            return 2
        if api:
            from .api import create_app

            servers.append(
                uvicorn.Server(uvicorn.Config(create_app(token, settings), host=host, port=port, log_level="warning"))
            )
            print(f"REST API on http://{host}:{port}/api", file=sys.stderr, flush=True)
        if mcp_http:
            from .mcp_server import http_app

            mport = int(os.environ.get("OPENWAF_MCP_PORT", "8081"))
            servers.append(
                uvicorn.Server(uvicorn.Config(http_app(token, host), host=host, port=mport, log_level="warning"))
            )
            print(f"MCP (streamable HTTP) on http://{host}:{mport}/mcp", file=sys.stderr, flush=True)
    print(f"collector: every {interval:g} s from {settings.audit_log}", file=sys.stderr, flush=True)

    def on_signal(_signo, _frame):  # PID 1 in a container: SIGTERM must stop us promptly
        stop.set()
        for s in servers:
            s.should_exit = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        if servers:

            async def main():
                await asyncio.gather(*(s.serve() for s in servers))

            asyncio.run(main())
        else:
            while not stop.wait(3600):
                pass
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
    return 0
