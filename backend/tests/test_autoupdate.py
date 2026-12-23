# SPDX-License-Identifier: Apache-2.0
"""Automatic list updates in `openwaf serve` (downloads mocked: tests never touch the network)."""

import os
import time

import pytest

from openwaf import autoupdate, lists, server
from openwaf.service import Service

TOR = "\n".join(f"192.0.4.{i}" for i in range(1, 200)).encode()
# a normal day's change: 50 new addresses (a list that changes by more than half is refused, see test_lists.py)
TOR_NEW = TOR + b"\n" + "\n".join(f"198.51.102.{i}" for i in range(1, 51)).encode()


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
        assert "198.51.102.1\n" in f.read()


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
    assert lists.Lists(tor_config.data_dir).text("tor").startswith("192.0.4.1")
    status = Service(tor_config).status()["lists_auto"]
    assert status["enabled"] and status["ok"] is False and "tor" in status["error"]
    assert "failed: network down" in Service(tor_config).lists.summary()["tor"]["error"]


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


# review PR #10, finding 16: a damaged state file or a tiny interval must not break the updater
@pytest.mark.parametrize("content", ["[1, 2]", '"text"', "null", '{"last_run": "yesterday"}', '{"last_run": [1]}'])
def test_damaged_state_file(basic_config, downloads, content):
    import os

    os.makedirs(basic_config.state_dir, exist_ok=True)
    with open(autoupdate.state_path(basic_config.state_dir), "w") as f:
        f.write(content)
    clock = Clock()
    updater = auto(basic_config, clock, jitter=0)  # the constructor reads the state
    assert updater.next_run == clock.now  # treated as "never ran"
    assert isinstance(autoupdate.read_state(basic_config.state_dir), dict)
    status = Service(basic_config).status()["lists_auto"]  # `openwaf status` reads it too
    assert status["enabled"] and status["interval"] == 86400


def test_status_renders_a_damaged_state(basic_config):
    from openwaf import cli

    text = cli.render_lists_auto({"enabled": True, "interval": 86400, "last_run": "x", "ok": False, "error": 5,
                                  "changed": "tor", "next_run": "?"})  # fmt: skip
    assert "last unknown ERROR: 5" in text and "next unknown" in text


def test_interval_has_a_lower_bound(basic_config):
    clock = Clock()
    assert auto(basic_config, clock, interval=1).interval == autoupdate.MIN_INTERVAL
    assert auto(basic_config, clock, interval=0).interval == 0  # off stays off
    assert autoupdate.status(basic_config.state_dir, 60, 0)["interval"] == autoupdate.MIN_INTERVAL


def test_lists_loop_survives_a_failing_constructor(basic_config, monkeypatch):
    calls = []

    class Flaky:
        def __init__(self, *args, **kwargs):
            calls.append("init")
            if len(calls) == 1:
                raise ValueError("damaged state")

        def tick(self):
            calls.append("tick")

    monkeypatch.setattr(server, "ListsAuto", Flaky)
    monkeypatch.setattr(server, "LISTS_CHECK_EVERY", 0.01)
    stop = server.threading.Event()
    thread = server.threading.Thread(target=server._lists_loop, args=(basic_config, stop))
    thread.start()
    deadline = time.time() + 5
    while "tick" not in calls and time.time() < deadline:
        time.sleep(0.01)
    stop.set()
    thread.join(2)
    assert calls[:3] == ["init", "init", "tick"]


# review PR #10, finding 2: the downloads run without the lock - a change committed meanwhile must not be replaced by
# the rules of the config read before the downloads
@pytest.mark.usefixtures("watcher", "downloads")
def test_lists_update_applies_the_config_as_it_is_after_the_downloads(tor_config, monkeypatch):
    from openwaf import config

    real = lists.http_get

    def slow_download(url, method="GET", timeout=0):
        cfg = config.load(tor_config.config_file)  # an admin blocks an attacker while the lists download
        cfg.ip_block = [*cfg.ip_block, "203.0.99.66"]
        config.save(cfg, tor_config.config_file)
        return real(url, method, timeout)

    monkeypatch.setattr(lists, "http_get", slow_download)
    result = Service(tor_config).lists_update(["tor"])
    assert result["ok"] and result["apply"]["result"] == "reloaded"
    with open(os.path.join(tor_config.rules_dir, "openwaf-lists", "ip_block.txt")) as f:
        assert "203.0.99.66" in f.read()
