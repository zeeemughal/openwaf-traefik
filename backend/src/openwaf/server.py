# SPDX-License-Identifier: Apache-2.0
"""`openwaf serve`: the backend container's long-running process.

Always: collect the engine's audit log into SQLite every `collect_interval` seconds (and drop the previous engine key
once a rotation's grace period is over), and update the lists the config
uses once a day (`lists_update_interval`, plus jitter; 0 = off). With OPENWAF_TRAEFIK_API: refresh the apps'
last-known membership every APPS_EVERY seconds (joins / leaves to the audit trail; read-only towards Traefik) and
apply the rules again when the app plan changed.
Update notice (openwaf.yml `update_check`, default on): at most one request a day to GitHub's API for the latest
release (updatecheck.py) - shown in the status, never installed ("Check now" asks at once: updatecheck.check_now).
Optional (off by default, so a CLI-only install opens no ports): the REST API (OPENWAF_API=on) and the MCP server
over streamable HTTP (OPENWAF_MCP_HTTP=on). Both need OPENWAF_API_TOKEN. SIGTERM / SIGINT stop everything promptly
(PID 1 in a container).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import stat
import threading
from functools import partial
from types import FrameType
from typing import Any

import uvicorn

from . import scoping
from .api import create_app
from .autoupdate import ListsAuto, effective_interval
from .mcp_server import http_app
from .service import Service
from .settings import MIN_TOKEN_LENGTH, UI_MIN_TOKEN_LENGTH, Settings, configure_logging
from .updatecheck import UpdateCheck

log = logging.getLogger(__name__)

EXIT_USAGE = 2
IDLE_WAIT = 3600.0
LISTS_CHECK_EVERY = 60.0  # seconds between checks whether a list update is due
APPS_EVERY = 30.0  # seconds between app refreshes = the most often a plan change re-applies the rules
UPDATE_CHECK_EVERY = 60.0  # seconds between checks whether the daily update check is due


def _collector_loop(settings: Settings, stop: threading.Event) -> None:
    service = Service(settings, interface="serve")
    while not stop.is_set():
        try:
            service.collect()
        except Exception:  # keep running: one bad round must not stop log collection
            log.exception("collector round failed")
        try:  # an engine key rotation: drop the previous key once its grace period is over
            Service(settings, interface="serve", actor="engine key rotation").finish_key_rotation()
        except Exception:
            log.exception("finishing the engine key rotation failed")
        stop.wait(settings.collect_interval)


def _lists_loop(settings: Settings, stop: threading.Event) -> None:
    auto: ListsAuto | None = None
    while not stop.is_set():
        try:
            if auto is None:  # in the loop: a failure here (e.g. a damaged state file) must not end the thread
                auto = ListsAuto(Service(settings, interface="serve", actor="lists auto-update"),
                                 settings.lists_update_interval, settings.lists_update_jitter)  # fmt: skip
            auto.tick()
        except Exception:  # keep running: the next round may work
            log.exception("list update round failed")
        stop.wait(LISTS_CHECK_EVERY)


def _update_allowed(settings: Settings) -> bool:
    """openwaf.yml `update_check`, read at each due check (an invalid file raises: no request)."""
    return Service(settings, interface="serve").load().update_check


def _update_loop(settings: Settings, stop: threading.Event) -> None:
    """The update notice: UpdateCheck asks GitHub at most once a day, only while openwaf.yml allows it."""
    check: UpdateCheck | None = None
    while not stop.is_set():
        try:
            if check is None:
                check = UpdateCheck(settings.state_dir, partial(_update_allowed, settings))
            check.tick()
        except Exception:  # keep running: a damaged state file or a full disk must not end the thread
            log.exception("update check round failed")
        stop.wait(UPDATE_CHECK_EVERY)


def _config(app: Any, host: str, port: int, socket_path: str) -> uvicorn.Config:
    """A TCP listener, or a Unix socket (uvicorn makes it 0666: who may connect is decided by who has the directory -
    in deploy/docker-compose.yml a volume shared with the web UI container only). A stale socket file from a previous
    run is removed first."""
    # proxy_headers off: uvicorn would otherwise take X-Forwarded-For from 127.0.0.1 (the UI's dev server) as the
    # client address in the audit trail
    if socket_path:
        with contextlib.suppress(FileNotFoundError):
            if stat.S_ISSOCK(os.lstat(socket_path).st_mode):
                os.unlink(socket_path)
        return uvicorn.Config(app, uds=socket_path, log_level="warning", proxy_headers=False)
    return uvicorn.Config(app, host=host, port=port, log_level="warning", proxy_headers=False)


def _where(host: str, port: int, socket_path: str) -> str:
    return f"unix:{socket_path}" if socket_path else f"http://{host}:{port}"


def _servers(settings: Settings, token: str) -> list[Any]:
    servers = []
    if settings.api_enabled:
        api_app = create_app(token, settings)
        servers.append(
            uvicorn.Server(_config(api_app, settings.listen_host, settings.listen_port, settings.listen_socket))
        )
        log.info("REST API on %s/api", _where(settings.listen_host, settings.listen_port, settings.listen_socket))
    if settings.mcp_http_enabled:
        mcp_app = http_app(token, settings)
        servers.append(uvicorn.Server(_config(mcp_app, settings.mcp_host, settings.mcp_port, settings.mcp_socket)))
        log.info("MCP (streamable HTTP) on %s/mcp", _where(settings.mcp_host, settings.mcp_port, settings.mcp_socket))
    return servers


def _apps_loop(settings: Settings, stop: threading.Event) -> None:
    """Keep the apps' last-known membership and Traefik snapshot fresh (grace period, joins / leaves in the audit
    trail) and apply the rules again when the app plan changed (a router joined, left or changed priority) - at most
    once per APPS_EVERY seconds. A Traefik failure never fails or blocks an apply: the plan falls back to the last
    snapshot, and to the strictest per anchored host once that is older than the grace period."""
    while not stop.wait(APPS_EVERY):
        try:
            refresh_apps(Service(settings, interface="serve", actor="apps"))
        except Exception:  # keep running: Traefik may be back next round
            log.exception("app membership refresh failed")


def refresh_apps(service: Service) -> bool:
    """One round of _apps_loop. Returns True when the rules were applied again."""
    cfg = service.load()
    if cfg.apps:
        service.apps()
    plan = service.app_plan(cfg)
    applied = scoping.load_applied(service.settings.state_dir)
    if (applied or scoping.empty())["hosts"] == plan["hosts"]:
        return False
    log.info("apps: the app plan changed - applying the rules again")
    service.apply()
    return True


def serve(settings: Settings) -> int:
    """Run until SIGTERM / SIGINT. Returns the exit code (2 = an HTTP interface is enabled without a token)."""
    configure_logging(settings.log_level)
    servers: list[Any] = []
    if settings.api_enabled or settings.mcp_http_enabled:
        token = settings.api_token()
        if len(token) < MIN_TOKEN_LENGTH:
            log.error("the REST API / MCP over HTTP need OPENWAF_API_TOKEN (or OPENWAF_API_TOKEN_FILE) of at least %d "
                      "characters", MIN_TOKEN_LENGTH)  # fmt: skip
            return EXIT_USAGE
        if settings.ui_domain and len(token) < UI_MIN_TOKEN_LENGTH:
            log.error("with OPENWAF_UI_DOMAIN (the dashboard on a public domain) the API token must have at least %d "
                      "characters - a random one: openssl rand -hex 32", UI_MIN_TOKEN_LENGTH)  # fmt: skip
            return EXIT_USAGE
        servers = _servers(settings, token)
    stop = threading.Event()

    def on_signal(_signo: int, _frame: FrameType | None) -> None:
        stop.set()
        for server in servers:
            server.should_exit = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    collector = threading.Thread(target=_collector_loop, args=(settings, stop), daemon=True)
    collector.start()
    log.info("collector: every %g s from %s", settings.collect_interval, settings.audit_log)
    apps_thread = None
    if settings.traefik_api:
        apps_thread = threading.Thread(target=_apps_loop, args=(settings, stop), daemon=True)
        apps_thread.start()
    updater = None
    if settings.lists_update_interval > 0:
        updater = threading.Thread(target=_lists_loop, args=(settings, stop), daemon=True)
        updater.start()
        interval = effective_interval(settings.lists_update_interval)
        if interval != settings.lists_update_interval:
            log.warning("OPENWAF_LISTS_UPDATE_INTERVAL %g s is below the minimum: using %g s",
                        settings.lists_update_interval, interval)  # fmt: skip
        log.info("lists: automatic updates every %g s (+ up to %g s)", interval, settings.lists_update_jitter)
    update_thread = threading.Thread(target=_update_loop, args=(settings, stop), daemon=True)
    update_thread.start()
    try:
        if servers:

            async def main() -> None:
                await asyncio.gather(*(server.serve() for server in servers))

            asyncio.run(main())
        else:
            while not stop.wait(IDLE_WAIT):
                pass
    finally:
        stop.set()
        collector.join(timeout=5)
        if updater:
            updater.join(timeout=5)
        if apps_thread:
            apps_thread.join(timeout=5)
        update_thread.join(timeout=5)
    return 0
