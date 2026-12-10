# SPDX-License-Identifier: Apache-2.0
"""Automatic list updates in `openwaf serve` (downloads mocked: tests never touch the network)."""

import time

import pytest

from openwaf import autoupdate, lists, server
from openwaf.service import Service

TOR = "\n".join(f"192.0.2.{i}" for i in range(1, 200)).encode()
TOR_NEW = "\n".join(f"198.51.100.{i}" for i in range(1, 200)).encode()


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def tor_config(basic_config):
    with open(basic_config.config_file, "a") as f:
        f.write("anon: {tor: block, allow_crawlers: false, allow_relay: false}\n")
    return basic_config


@pytest.fixture
def downloads(monkeypatch):
    """Serve TOR (or what the test puts in body[0]); count the requests; `down` = network down."""
    calls = []
    body = [TOR]
    down = []

    def http_get(url, method="GET", timeout=0):
        calls.append(url)
        if down:
            raise OSError("network down")
        return body[0], {}

    monkeypatch.setattr(lists, "http_get", http_get)
    return calls, body, down


def auto(settings, clock, interval=86400, jitter=3600):
    return autoupdate.ListsAuto(Service(settings, interface="serve"), interval, jitter, clock, lambda lo, hi: hi)


def test_schedule_only_lists_in_use_and_reapply_on_change(tor_config, watcher, downloads):
    calls, body, _ = downloads
    clock = Clock()
    updater = auto(tor_config, clock)
    assert updater.next_run == clock.now + 300  # never ran: soon (jitter capped at 5 minutes)
    assert updater.tick() is None and not calls  # not due yet
    clock.now += 300
    state = updater.tick()
    assert state["ok"] and state["lists"] == ["tor"] and state["changed"] == ["tor"] and state["applied"]
    assert all("torproject" in url for url in calls)  # only the list the config uses
    assert updater.next_run == clock.now + 86400 + 3600
    assert autoupdate.read_state(tor_config.state_dir)["next_run"] == int(updater.next_run)
    # next day, same content: downloaded, nothing changed, no re-apply
    clock.now = updater.next_run
    state = updater.tick()
    assert state["ok"] and state["changed"] == [] and not state["applied"]
    # new content: re-applied
    body[0] = TOR_NEW
    clock.now = updater.next_run
    state = updater.tick()
    assert state["changed"] == ["tor"] and state["applied"]
    with open(lists.Lists(tor_config.data_dir).path("tor")) as f:
        assert f.read().startswith("198.51.100.1")


def test_failure_keeps_the_old_list_and_is_reported(tor_config, watcher, downloads):
    _, _, down = downloads
    clock = Clock()
    updater = auto(tor_config, clock, jitter=0)
    assert updater.next_run == clock.now
    assert updater.tick()["ok"]
    down.append(True)
    clock.now = updater.next_run
    state = updater.tick()
    assert not state["ok"] and "lists failed: tor" in state["error"] and state["changed"] == []
    assert lists.Lists(tor_config.data_dir).text("tor").startswith("192.0.2.1")
    status = Service(tor_config).status()["lists_auto"]
    assert status["enabled"] and status["ok"] is False and "tor" in status["error"]
    assert Service(tor_config).lists.summary()["tor"]["error"] == "network down"


def test_restart_keeps_the_rhythm_and_no_lists_means_no_downloads(basic_config, downloads):
    calls, _, _ = downloads
    clock = Clock()
    updater = auto(basic_config, clock, jitter=0)
    state = updater.tick()
    assert state["ok"] and state["lists"] == [] and not calls  # the config uses no lists
    clock.now += 3600
    restarted = auto(basic_config, clock, jitter=0)
    assert restarted.next_run == clock.now - 3600 + 86400


def test_disabled_and_invalid_config(basic_config, downloads):
    clock = Clock()
    assert auto(basic_config, clock, interval=0).tick() is None
    with open(basic_config.config_file, "w") as f:
        f.write("mode: sometimes\n")
    state = auto(basic_config, clock, jitter=0).tick()
    assert not state["ok"] and state["error"].startswith("config:")


def test_unexpected_error_keeps_the_loop_alive(tor_config, monkeypatch):
    clock = Clock()
    updater = auto(tor_config, clock, jitter=0)

    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(updater.service, "lists_update", boom)
    state = updater.tick()
    assert not state["ok"] and state["error"] == "boom"


def test_serve_starts_the_updater_thread(basic_config, monkeypatch):
    ticks = []
    monkeypatch.setattr(autoupdate.ListsAuto, "tick", lambda self: ticks.append(1))
    monkeypatch.setattr(server, "LISTS_CHECK_EVERY", 0.01)
    stop = server.threading.Event()
    thread = server.threading.Thread(target=server._lists_loop, args=(basic_config, stop))
    thread.start()
    deadline = time.time() + 5
    while len(ticks) < 2 and time.time() < deadline:
        time.sleep(0.01)
    stop.set()
    thread.join(2)
    assert not thread.is_alive() and len(ticks) >= 2
