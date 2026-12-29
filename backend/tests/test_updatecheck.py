# SPDX-License-Identifier: Apache-2.0
"""The update notice (openwaf/updatecheck.py): strict versions, malformed / huge / hostile answers, the schedule, the
`update_check: false` switch (no request at all), and the three places it shows (status, CLI, REST / MCP). No test
reaches GitHub: the checks get a fake fetcher, the real one is only run against a local stub server."""

import http.server
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
from pathlib import Path
from typing import ClassVar

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from openwaf import cli, config, mcp_server, server, updatecheck
from openwaf.api import create_app
from openwaf.service import Service

REAL_HTTPS_GET = updatecheck.https_get  # bound at import, before conftest blocks it for every test
NOW = 1_800_000_000.0
DAY = updatecheck.INTERVAL


def release(tag="v0.1.5", **extra):
    body = {"tag_name": tag, "draft": False, "prerelease": False, "published_at": "2026-12-20T10:00:00Z"}
    body.update(extra)
    return json.dumps(body).encode()


class FakeGitHub:
    """A fetcher that answers from a queue and records each request."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url, headers):
        self.calls.append((url, dict(headers)))
        answer = self.answers.pop(0) if self.answers else updatecheck.Response(200, {}, release())
        if isinstance(answer, BaseException):
            raise answer
        return answer


def ok(body=None, etag='"abc"'):
    return updatecheck.Response(200, {"ETag": etag} if etag else {}, release() if body is None else body)


# ----------------------------------------------------------------------------------------------- versions
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("0.1.4", (0, 1, 4)),
        ("10.20.300", (10, 20, 300)),
        ("0+unknown", None),
        ("1.2", None),
        ("1.2.3.4", None),
        ("1.2.3-rc1", None),
        ("01.2.3", None),
        ("v1.2.3", None),
        ("1.2.3\n", None),
        ("\uff11.2.3", None),  # fullwidth digit one: \d would take it
        ("1234567.0.0", None),
        ("", None),
        (None, None),
        (123, None),
    ],
)
def test_parse_version_is_strict(text, expected):
    assert updatecheck.parse_version(text) == expected


def test_versions_compare_numerically():
    assert updatecheck.parse_version("0.10.0") > updatecheck.parse_version("0.9.9")
    assert updatecheck.parse_version("1.0.0") > updatecheck.parse_version("0.99.99")


# ----------------------------------------------------------------------------------------------- answers
def test_parse_answer_keeps_only_the_version_and_a_plain_date():
    body = release(
        "v0.2.0",
        html_url="https://evil.example/phish",
        body="<script>alert(1)</script> install from https://evil.example",
        name="<img src=x onerror=alert(1)>",
        published_at="2026-12-20T10:00:00Z<script>",
    )
    assert updatecheck.parse_answer(body) == {"latest": "0.2.0", "published_at": ""}
    assert updatecheck.parse_answer(release("v0.2.0"))["published_at"] == "2026-12-20T10:00:00Z"


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>rate limited</html>",
        b"\xff\xfe not utf-8",
        b"[" * 60000,  # deep nesting: RecursionError, not ValueError
        b"[]",
        b'"v0.2.0"',
        release("0.2.0"),
        release("v0.2"),
        release("v0.2.0-rc.1"),
        release("v0.2.0\n"),
        release("v0.2.0 "),
        release("v00.2.0"),
        release("v0.2.0<script>"),
        release("<script>alert(1)</script>"),
        release(None),
        release(["v0.2.0"]),
        release("v0.2.0", draft=True),
        release("v0.2.0", prerelease=True),
        release("v0.2.0", draft=1),  # any truthy flag (review F7)
        release("v0.2.0", prerelease="true"),
    ],
)
def test_parse_answer_refuses_malformed_answers(body):
    with pytest.raises(updatecheck.CheckError):
        updatecheck.parse_answer(body)


def test_release_url_is_built_from_the_validated_version():
    assert updatecheck.release_url("0.2.0") == "https://github.com/zeeemughal/openwaf-traefik/releases/tag/v0.2.0"
    for bad in ("0.2.0/../../x", "javascript:alert(1)", "0.2", ""):
        with pytest.raises(ValueError):
            updatecheck.release_url(bad)


# ----------------------------------------------------------------------------------------------- one check
def test_request_is_generic():
    fake = FakeGitHub(ok())
    updatecheck.check({}, fake, NOW)
    url, headers = fake.calls[0]
    assert url == "https://api.github.com/repos/zeeemughal/openwaf-traefik/releases/latest"
    assert headers == {"User-Agent": "openwaf-update-check", "Accept": "application/vnd.github+json"}


def test_no_etag_is_kept_or_sent_back():
    """Review F5: no server-chosen token is echoed back (no ETag cookie); every request is the same."""
    fake = FakeGitHub(ok(etag='W/"v1"'), ok(etag='W/"v2"'))
    first = updatecheck.check({}, fake, NOW)
    assert first["ok"] and first["latest"] == "0.1.5" and first["last_ok_at"] == NOW and "etag" not in first
    second = updatecheck.check({**first, "etag": '"planted"'}, fake, NOW + DAY)
    assert second["ok"] and second["checked_at"] == NOW + DAY
    assert fake.calls[0][1] == fake.calls[1][1] == updatecheck.request_headers()
    assert not any(k.lower() == "if-none-match" for _, headers in fake.calls for k in headers)


def test_304_is_an_error():
    state = updatecheck.check({"latest": "0.1.5"}, FakeGitHub(updatecheck.Response(304)), NOW)
    assert not state["ok"] and "HTTP 304" in state["error"] and state["latest"] == "0.1.5"


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (updatecheck.Response(403), "HTTP 403, probably its rate limit"),
        (updatecheck.Response(429), "HTTP 429, probably its rate limit"),
        (updatecheck.Response(404), "no release found"),
        (updatecheck.Response(500, {}, b"<b>GitHub says something</b>"), "unexpected answer (HTTP 500)"),
        (updatecheck.Response(301, {"Location": "https://evil.example/"}), "unexpected answer (HTTP 301)"),
        (ok(b"not json"), "not JSON"),
        (ok(release("v9.9.9-beta")), "not vX.Y.Z"),
        (OSError("Name or service not known"), "network error (OSError)"),
        (TimeoutError("timed out"), "network error (TimeoutError)"),
        (ssl.SSLCertVerificationError("certificate verify failed"), "network error (SSLCertVerificationError)"),
        (urllib.error.URLError(OSError("407 Proxy says <b>hi</b>")), "network error (OSError)"),
        (updatecheck.CheckError("answer too large"), "answer too large"),
        (RuntimeError("anything"), "check failed: RuntimeError"),
    ],
)
def test_could_not_check_keeps_the_last_version(answer, error):
    before = {"latest": "0.1.5", "published_at": "2026-12-20T10:00:00Z", "last_ok_at": 5}
    state = updatecheck.check(before, FakeGitHub(answer), NOW)
    assert not state["ok"] and error in state["error"]
    assert state["latest"] == "0.1.5" and state["last_ok_at"] == 5 and state["checked_at"] == NOW
    assert "GitHub says" not in state["error"] and "Proxy says" not in state["error"] and "<" not in state["error"]


# ----------------------------------------------------------------------------------------------- status
@pytest.mark.parametrize(
    ("current", "latest", "available"),
    [
        ("0.1.4", "0.1.5", True),
        ("0.1.4", "0.2.0", True),
        ("0.1.4", "0.1.4", False),
        ("0.1.5", "0.1.4", False),  # running a newer version (e.g. a build from main): no notice
        ("0+unknown", "0.1.5", False),
        ("0.1.4", "", False),
    ],
)
def test_status_compares_with_the_running_version(tmp_path, current, latest, available):
    updatecheck.save_state(str(tmp_path), {"checked_at": int(NOW), "ok": True, "latest": latest})
    st = updatecheck.status(str(tmp_path), True, current)
    assert st["update_available"] is available
    expected = f"https://github.com/zeeemughal/openwaf-traefik/releases/tag/v{latest}" if available else ""
    assert st["release_url"] == expected
    assert ("note" in st) is (current == "0+unknown")


TAMPERED = [
    '{"checked_at": Infinity, "latest": "9.9.9"}',  # Python's json accepts these three (review F1)
    '{"checked_at": 1e400}',
    '{"next_check": NaN}',
    '{"checked_at": -Infinity, "next_check": 1e400}',
    '{"checked_at": 99999999999999999999999}',
    '{"checked_at": -5, "next_check": true}',
    '{"checked_at": [1], "next_check": {"a": 1}}',
    '{"latest": 5, "published_at": "<script>"}',
    '{"latest": "9.9.9/../x", "checked_at": "x", "published_at": 3}',
    "[1, 2]",
    "[" * 50000,
    "not json",
]


@pytest.mark.parametrize("raw", TAMPERED)
def test_status_ignores_a_tampered_state_file(tmp_path, raw):
    (tmp_path / updatecheck.STATE_FILE).write_text(raw)
    st = updatecheck.status(str(tmp_path), True, "0.1.4")
    assert st["update_available"] is False and st["release_url"] == ""
    assert st["checked_at"] == 0 and st["next_check"] == 0 and st["published_at"] == ""
    json.dumps(st, allow_nan=False)  # what REST / MCP send
    check = updatecheck.UpdateCheck(
        str(tmp_path), lambda: True, fetcher=FakeGitHub(), clock=Clock(), jitter_fn=lambda a, b: b, monotonic=Clock()
    )
    assert NOW < check.next_run <= NOW + updatecheck.FIRST_RUN[1]  # damage = never checked: checks soon, not never


def test_service_status_survives_a_damaged_state_file(basic_config):
    """review F1 (repro2.py): the whole status (CLI, REST, MCP, Overview) must not fail because of this feature."""
    os.makedirs(basic_config.state_dir, exist_ok=True)
    for raw in TAMPERED:
        Path(basic_config.state_dir, updatecheck.STATE_FILE).write_text(raw)
        st = Service(basic_config).status()
        assert st["mode"] == "block" and st["update"]["enabled"] is True


def test_service_status_survives_any_update_state_error(basic_config, monkeypatch):
    def broken(*args, **kwargs):
        raise OverflowError("cannot convert float infinity to integer")

    monkeypatch.setattr(updatecheck, "status", broken)
    st = Service(basic_config).status()
    assert st["mode"] == "block"
    assert st["update"]["error"] == "update state unreadable" and st["update"]["ok"] is False


def test_status_when_off_shows_nothing_but_that(tmp_path):
    updatecheck.save_state(str(tmp_path), {"checked_at": int(NOW), "ok": True, "latest": "9.0.0"})
    assert updatecheck.status(str(tmp_path), False, "0.1.4") == {"enabled": False, "current": "0.1.4"}


# ----------------------------------------------------------------------------------------------- schedule
class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


def make(tmp_path, fake, enabled=lambda: True, clock=None, monotonic=None):
    clock = clock or Clock()
    return updatecheck.UpdateCheck(
        str(tmp_path), enabled, fetcher=fake, clock=clock, jitter_fn=lambda a, b: b, monotonic=monotonic or clock
    )


def test_first_check_comes_later_then_once_a_day(tmp_path):
    clock, fake = Clock(), FakeGitHub()
    check = make(tmp_path, fake, clock=clock)
    assert check.next_run == NOW + updatecheck.FIRST_RUN[1]
    assert check.tick() is None and not fake.calls  # not at boot
    clock.now = check.next_run
    state = check.tick()
    assert state and state["ok"] and len(fake.calls) == 1
    assert state["next_check"] == clock.now + DAY + updatecheck.JITTER
    for _ in range(100):  # the serve loop ticks every minute
        clock.now += 60
        check.tick()
    assert len(fake.calls) == 1
    clock.now = NOW + updatecheck.FIRST_RUN[1] + DAY + updatecheck.JITTER
    check.tick()
    assert len(fake.calls) == 2


def test_failed_check_also_waits_a_day(tmp_path):
    clock, fake = Clock(), FakeGitHub(updatecheck.Response(429))
    check = make(tmp_path, fake, clock=clock)
    clock.now = check.next_run
    assert check.tick()["error"]
    clock.now += 3600
    assert check.tick() is None and len(fake.calls) == 1


def test_restart_keeps_the_rhythm(tmp_path):
    updatecheck.save_state(str(tmp_path), {"checked_at": int(NOW - 3600), "ok": True, "latest": "0.1.5"})
    clock, fake = Clock(), FakeGitHub()
    check = make(tmp_path, fake, clock=clock)  # a restart loop must not ask again
    assert check.next_run == NOW - 3600 + DAY + updatecheck.JITTER
    assert check.tick() is None and not fake.calls


def test_future_checked_at_does_not_silence_the_checks(tmp_path):
    """review F2: the clock was ahead at the last check (bad RTC, NTP not synced yet) - a checked_at a year in the
    future counts as now, so the next check is at most a day away."""
    updatecheck.save_state(str(tmp_path), {"checked_at": int(NOW + 365 * DAY), "ok": True, "latest": "0.1.5"})
    check = make(tmp_path, FakeGitHub())
    assert check.next_run == NOW + DAY + updatecheck.JITTER


def test_wall_clock_jumps_do_not_move_the_schedule(tmp_path):
    """review F2: the schedule runs on the monotonic clock; a wall-clock jump back after a check changes nothing."""
    wall, mono, fake = Clock(), Clock(1000.0), FakeGitHub()
    check = make(tmp_path, fake, clock=wall, monotonic=mono)
    mono.now = check.next_run
    assert check.tick() and len(fake.calls) == 1
    wall.now -= 30 * DAY  # the wall clock is set back a month
    mono.now += DAY + updatecheck.JITTER
    assert check.tick() and len(fake.calls) == 2


class Counting:
    def __init__(self, answer):
        self.answer, self.calls = answer, 0

    def __call__(self):
        self.calls += 1
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def test_disabled_makes_no_request_at_all(tmp_path):
    clock, fake, enabled = Clock(), FakeGitHub(), Counting(False)
    check = make(tmp_path, fake, enabled=enabled, clock=clock)
    for _ in range(3 * 24 * 60):  # three days of serve-loop ticks
        clock.now += 60
        assert check.tick() is None
    assert not fake.calls and not (tmp_path / updatecheck.STATE_FILE).exists()
    assert enabled.calls <= 3 * 24 * 6 + 1  # openwaf.yml read at most every 10 minutes while off


def test_switching_it_back_on_checks_within_ten_minutes(tmp_path):
    allowed = {"on": False}
    clock, fake = Clock(), FakeGitHub()
    check = make(tmp_path, fake, enabled=lambda: allowed["on"], clock=clock)
    clock.now = check.next_run + 3600
    assert check.tick() is None
    allowed["on"] = True
    clock.now += 60
    assert check.tick() is None  # the setting is read again after RECHECK_CONFIG
    clock.now += updatecheck.RECHECK_CONFIG
    assert check.tick() and len(fake.calls) == 1


def test_unreadable_config_makes_no_request_and_is_logged_once(tmp_path, caplog):
    clock, fake = Clock(), FakeGitHub()
    enabled = Counting(config.ConfigError(["mode: invalid"]))
    check = make(tmp_path, fake, enabled=enabled, clock=clock)
    clock.now = check.next_run
    with caplog.at_level("INFO", logger="openwaf.updatecheck"):
        for _ in range(24 * 60):  # a day of ticks
            assert check.tick() is None
            clock.now += 60
        enabled.answer = False  # a change of reason is logged again
        clock.now += updatecheck.RECHECK_CONFIG
        check.tick()
    skipped = [r.getMessage() for r in caplog.records if "skipped" in r.getMessage()]
    assert skipped == [
        "update check skipped: openwaf.yml is invalid (ConfigError)",
        "update check skipped: update_check: false",
    ]
    assert not fake.calls and enabled.calls <= 24 * 6 + 2


def test_serve_reads_update_check_from_openwaf_yml(settings):
    Path(settings.config_file).write_text("update_check: false\n")
    assert server._update_allowed(settings) is False
    Path(settings.config_file).write_text("mode: block\n")
    assert server._update_allowed(settings) is True
    Path(settings.config_file).write_text("update_check: maybe\n")
    with pytest.raises(config.ConfigError):
        server._update_allowed(settings)


def test_serve_loop_with_update_check_off_sends_nothing(settings, monkeypatch, no_update_check_request):
    """The real serve thread, due at once, with openwaf.yml saying no: the blocked real fetcher is never called."""
    Path(settings.config_file).write_text("update_check: false\n")
    monkeypatch.setattr(updatecheck, "FIRST_RUN", (0.0, 0.0))
    monkeypatch.setattr(server, "UPDATE_CHECK_EVERY", 0.01)
    stop = threading.Event()
    thread = threading.Thread(target=server._update_loop, args=(settings, stop))
    thread.start()
    threading.Event().wait(0.3)
    stop.set()
    thread.join(timeout=5)
    assert not no_update_check_request
    assert not Path(settings.state_dir, updatecheck.STATE_FILE).exists()


# ----------------------------------------------------------------------------------------------- config
def test_update_check_option(tmp_path):
    assert config.loads("mode: block\n").update_check is True
    off = config.loads("update_check: false\n")
    assert off.update_check is False
    assert "update_check: false" in config.dumps(off)
    assert "update_check" not in config.dumps(config.Config())  # a default file still loads in 0.1.3
    assert config.loads(config.dumps(off)).update_check is False


def test_update_check_does_not_change_the_rules(basic_config):
    text = Path(basic_config.config_file).read_text()
    service = Service(basic_config)
    on = service.generate(config.loads(text))
    off = service.generate(config.loads(text + "\nupdate_check: false\n"))
    assert on == off


# ----------------------------------------------------------------------------------------------- where it shows
def _found(settings, latest="0.1.5", ok=True, error=""):
    updatecheck.save_state(
        settings.state_dir, {"checked_at": int(NOW), "ok": ok, "latest": latest, "error": error, "next_check": 0}
    )


def test_status_rest_mcp_and_cli_show_it(basic_config, monkeypatch, capsys):
    monkeypatch.setattr("openwaf.service.__version__", "0.1.4")
    _found(basic_config)
    st = Service(basic_config).status()
    assert st["update"]["update_available"] is True and st["update"]["latest"] == "0.1.5"

    token = "test-token-0123456789abcdef"
    rest = TestClient(create_app(token, basic_config)).get("/api/status", headers={"Authorization": f"Bearer {token}"})
    assert rest.json()["update"]["release_url"].endswith("/releases/tag/v0.1.5")

    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            return await c.call_tool("status", {})

    assert anyio.run(main).structured_content["update"]["update_available"] is True

    assert cli.main(["status"]) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith("update:"))
    assert "OpenWAF 0.1.5 is available (you run 0.1.4)" in line
    assert "https://github.com/zeeemughal/openwaf-traefik/releases/tag/v0.1.5" in line


def test_status_with_an_invalid_config_says_skipped(basic_config, capsys):
    """review F6: not "update_check: false" - the admin did not switch it off."""
    _found(basic_config)
    Path(basic_config.config_file).write_text("mode: sometimes\n")
    st = Service(basic_config).status()
    assert st["config_error"]
    assert st["update"] == {"enabled": False, "current": st["update"]["current"], "reason": "config_invalid"}
    assert cli.main(["status"]) == 1
    assert "update:     check skipped: openwaf.yml invalid" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("update", "text"),
    [
        ({"enabled": False, "current": "0.1.4"}, "check off (update_check: false in openwaf.yml)"),
        ({"enabled": False, "current": "0.1.4", "reason": "config_invalid"}, "check skipped: openwaf.yml invalid"),
        ({"enabled": True, "current": "0.1.4", "checked_at": 0}, "not checked yet (you run 0.1.4"),
        ({"enabled": True, "current": "0.1.4", "checked_at": 1, "ok": True, "latest": "0.1.4"}, "up to date"),
        (
            {"enabled": True, "current": "0.1.4", "checked_at": 1, "ok": False, "latest": "", "error": "x (HTTP 429)"},
            "latest release unknown (you run 0.1.4); could not check",
        ),
        (
            {"enabled": True, "current": "0+unknown", "checked_at": 1, "ok": True, "latest": "0.1.5", "note": "n"},
            "latest release 0.1.5 (n)",
        ),
    ],
)
def test_cli_update_line(update, text):
    assert text in cli.render_update(update)


# ----------------------------------------------------------------------------------------------- check now
def test_check_now_asks_once_and_keeps_the_schedule(tmp_path):
    updatecheck.save_state(str(tmp_path), {"checked_at": int(NOW - DAY), "ok": True, "latest": "0.1.4",
                                           "next_check": int(NOW + 500)})  # fmt: skip
    github = FakeGitHub(ok(release("v0.1.5")))
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW) == {"checked": True}
    assert len(github.calls) == 1 and github.calls[0] == (updatecheck.API_URL, updatecheck.request_headers())
    state = updatecheck.read_state(str(tmp_path))
    assert state["latest"] == "0.1.5" and state["checked_at"] == int(NOW) and state["ok"] is True
    assert state["next_check"] == int(NOW + 500)  # the daily schedule is not moved


def test_check_now_has_a_cooldown(tmp_path):
    github = FakeGitHub()
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW)["checked"] is True
    again = updatecheck.check_now(str(tmp_path), github, lambda: NOW + 10)
    assert again == {"checked": False, "retry_after": 50}
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW + 59.5)["retry_after"] == 1
    assert len(github.calls) == 1  # no request during the cooldown
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW + updatecheck.COOLDOWN)["checked"] is True
    assert len(github.calls) == 2


def test_check_now_cooldown_counts_the_daily_check_too_and_a_failed_one(tmp_path):
    """The cooldown is about GitHub's rate limit: any request counts, also one that failed."""
    github = FakeGitHub(updatecheck.Response(429))
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW)["checked"] is True
    assert updatecheck.read_state(str(tmp_path))["ok"] is False
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW + 30)["checked"] is False
    assert len(github.calls) == 1


@pytest.mark.parametrize("checked_at", [NOW + 3600, NOW + DAY * 365, "x", None])
def test_check_now_a_future_or_damaged_checked_at_does_not_block_it(tmp_path, checked_at):
    updatecheck.save_state(str(tmp_path), {"checked_at": checked_at})
    github = FakeGitHub()
    assert updatecheck.check_now(str(tmp_path), github, lambda: NOW)["checked"] is True
    assert len(github.calls) == 1


def test_check_now_and_the_schedule_share_the_state(tmp_path):
    github = FakeGitHub()
    clock = [NOW]
    check = updatecheck.UpdateCheck(str(tmp_path), lambda: True, github, lambda: clock[0], lambda a, b: a,
                                    lambda: clock[0])  # fmt: skip
    clock[0] += updatecheck.FIRST_RUN[0]
    assert check.tick() is not None
    # a "Check now" right after the daily check: refused by the cooldown, nothing is asked twice
    assert updatecheck.check_now(str(tmp_path), github, lambda: clock[0] + 5)["checked"] is False
    assert len(github.calls) == 1
    assert os.path.exists(os.path.join(str(tmp_path), updatecheck.LOCK_FILE))


def _check_now_github(monkeypatch, *answers):
    github = FakeGitHub(*answers)
    monkeypatch.setattr(updatecheck, "https_get", github)
    return github


def test_check_now_through_the_service(basic_config, monkeypatch):
    monkeypatch.setattr("openwaf.service.__version__", "0.1.4")
    github = _check_now_github(monkeypatch, ok(release("v0.1.5")))
    result = Service(basic_config).update_check_now()
    assert result["checked"] is True and len(github.calls) == 1
    update = result["update"]
    assert update["update_available"] is True and update["latest"] == "0.1.5"
    assert update["upgrade_command"] == "cd <checkout>/deploy && sudo ./upgrade.sh v0.1.5"
    assert Service(basic_config).update_check_now()["retry_after"] > 0
    assert len(github.calls) == 1


def test_check_now_off_or_invalid_config_makes_no_request(basic_config, monkeypatch):
    github = _check_now_github(monkeypatch)
    path = Path(basic_config.config_file)
    path.write_text(path.read_text() + "\nupdate_check: false\n")
    result = Service(basic_config).update_check_now()
    assert result == {"checked": False, "update": {"enabled": False, "current": result["update"]["current"]}}
    path.write_text("mode: sometimes\n")
    result = Service(basic_config).update_check_now()
    assert result["checked"] is False and result["update"]["reason"] == "config_invalid"
    assert not github.calls
    assert not Path(basic_config.state_dir, updatecheck.STATE_FILE).exists()


def test_check_now_rest_is_an_authenticated_post(basic_config, monkeypatch):
    monkeypatch.setattr("openwaf.service.__version__", "0.1.4")
    github = _check_now_github(monkeypatch, ok(release("v0.1.5")))
    token = "test-token-0123456789abcdef"
    client = TestClient(create_app(token, basic_config))
    assert client.post("/api/update/check").status_code == 401
    wrong = {"Authorization": "Bearer wrong-token-0123456789abcdef"}
    assert client.post("/api/update/check", headers=wrong).status_code == 401
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/update/check", headers=auth).status_code == 405
    assert client.post("/api/update/check?dry_run=true", headers=auth).status_code == 400
    assert not github.calls
    answer = client.post("/api/update/check", headers=auth).json()
    assert answer["checked"] is True and answer["update"]["latest"] == "0.1.5"
    assert answer["update"]["upgrade_command"].endswith("./upgrade.sh v0.1.5")
    assert client.post("/api/update/check", headers=auth).json()["checked"] is False
    assert len(github.calls) == 1


def test_check_now_mcp_and_cli(basic_config, monkeypatch, capsys):
    monkeypatch.setattr("openwaf.service.__version__", "0.1.4")
    github = _check_now_github(monkeypatch, ok(release("v0.1.5")))

    async def main():
        async with Client(mcp_server.build(lambda: Service(basic_config, interface="mcp"))) as c:
            return await c.call_tool("update_check", {})

    assert anyio.run(main).structured_content["update"]["latest"] == "0.1.5"
    assert len(github.calls) == 1
    assert cli.main(["update-check"]) == 0  # within the cooldown: the last check, no request
    out = capsys.readouterr().out
    assert "try again in" in out
    assert "OpenWAF 0.1.5 is available (you run 0.1.4)" in out
    assert "upgrade on the host: cd <checkout>/deploy && sudo ./upgrade.sh v0.1.5" in out
    assert cli.main(["update-check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["update"]["latest"] == "0.1.5"
    assert len(github.calls) == 1


def test_no_upgrade_command_without_a_newer_release(tmp_path):
    updatecheck.save_state(str(tmp_path), {"checked_at": int(NOW), "ok": True, "latest": "0.1.4"})
    assert updatecheck.status(str(tmp_path), True, "0.1.4")["upgrade_command"] == ""
    assert updatecheck.status(str(tmp_path), True, "0+unknown")["upgrade_command"] == ""


# ----------------------------------------------------------------------------------------------- the real fetcher
class Stub(http.server.BaseHTTPRequestHandler):
    """Local stand-in for GitHub (plain HTTP on 127.0.0.1; the URL is a function argument, not a setting)."""

    seen: ClassVar[list[dict[str, str]]] = []
    hits: ClassVar[list[str]] = []

    def do_GET(self):
        Stub.hits.append(self.path)
        Stub.seen.append(dict(self.headers.items()))
        if self.path == "/huge":
            self.send_response(200)
            self.end_headers()  # no Content-Length: the cap must stop the read
            self.wfile.write(b"[" * (updatecheck.MAX_BYTES + 10))
        elif self.path == "/huge-declared":
            self.send_response(200)
            self.send_header("Content-Length", str(10 * 1024 * 1024))
            self.end_headers()
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/trickle":
            self.send_response(200)
            self.send_header("Content-Length", "40")
            self.end_headers()
            try:
                for _ in range(40):  # one byte every 0.2 s: each read is quick, the whole answer is not
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:  # the client gave up (the point of the test)
                pass
        elif self.path == "/slow-headers":
            try:
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                for _ in range(40):  # #69: a header that trickles in, one byte every 0.2 s
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:
                pass
        elif self.path == "/not-modified":
            self.send_response(304)
            self.end_headers()
        else:
            data = release()
            self.send_response(200)
            self.send_header("ETag", '"stub"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def stub():
    Stub.seen, Stub.hits = [], []
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_real_fetcher_against_a_local_stub(stub):
    headers = updatecheck.request_headers()
    response = REAL_HTTPS_GET(stub + "/release", headers, timeout=5)
    assert response.status == 200 and updatecheck.parse_answer(response.body)["latest"] == "0.1.5"
    assert response.headers["ETag"] == '"stub"'
    sent = {k.lower(): v for k, v in Stub.seen[0].items()}
    assert sent["user-agent"] == "openwaf-update-check"
    assert set(sent) <= {"user-agent", "accept", "accept-encoding", "host", "connection"}  # nothing identifying
    assert REAL_HTTPS_GET(stub + "/not-modified", headers, timeout=5).status == 304


def test_real_fetcher_caps_the_answer(stub):
    for path in ("/huge", "/huge-declared"):
        with pytest.raises(updatecheck.CheckError, match="too large"):
            REAL_HTTPS_GET(stub + path, {}, timeout=5)


def test_real_fetcher_has_one_deadline_for_the_whole_answer(stub):
    """review F3: the timeout is not per read - a server sending one byte at a time is cut off at the deadline."""
    started = time.monotonic()
    with pytest.raises(updatecheck.CheckError, match="timed out"):
        REAL_HTTPS_GET(stub + "/trickle", {}, timeout=1.0)
    assert time.monotonic() - started < 2.5  # 40 bytes x 0.2 s = 8 s without the deadline


def test_real_fetcher_deadline_covers_the_headers(stub):
    """#69: the deadline is for the whole request, not only the body."""
    started = time.monotonic()
    with pytest.raises(updatecheck.CheckError, match="timed out"):
        REAL_HTTPS_GET(stub + "/slow-headers", {}, timeout=1.0)
    assert time.monotonic() - started < 2.5


def test_real_fetcher_deadline_covers_the_dns_lookup(monkeypatch):
    def slow_dns(*args, **kwargs):
        time.sleep(3)
        raise OSError("no DNS in tests")

    monkeypatch.setattr(socket, "getaddrinfo", slow_dns)
    started = time.monotonic()
    with pytest.raises(updatecheck.CheckError, match="timed out"):
        REAL_HTTPS_GET("https://api.example.invalid/", {}, timeout=0.5)
    assert time.monotonic() - started < 2


def test_real_fetcher_does_not_follow_redirects(stub):
    assert REAL_HTTPS_GET(stub + "/redirect", {}, timeout=5).status == 302
    assert Stub.hits == ["/redirect"]


def test_real_fetcher_verifies_tls(monkeypatch):
    contexts = []
    original = ssl.create_default_context

    def spy(*args, **kwargs):
        context = original(*args, **kwargs)
        contexts.append(context)
        return context

    monkeypatch.setattr(ssl, "create_default_context", spy)
    with pytest.raises(OSError):  # nothing listens on port 9 of 127.0.0.1; no request leaves the machine
        REAL_HTTPS_GET("https://127.0.0.1:9/", {}, timeout=2)
    assert contexts and contexts[0].verify_mode == ssl.CERT_REQUIRED and contexts[0].check_hostname


def test_nothing_is_ever_installed():
    """The update notice only reads: no process start, no file but its own state, no package tools."""
    source = Path(updatecheck.__file__).read_text()
    for word in ("subprocess", "os.system", "popen", "exec(", "eval(", "pip", "docker", "urlretrieve", "chmod"):
        assert word not in source.lower(), word
