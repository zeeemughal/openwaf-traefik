# SPDX-License-Identifier: Apache-2.0
"""#38: the engine never sees the app's answer - an event it let through is stored with the engine's 200."""


def test_cli_shows_pass_instead_of_the_engines_200():
    from openwaf.cli import format_event

    event = {
        "time": "2026-12-18 10:00:00", "action": "monitored", "status": 200, "site": "a.example.com",
        "ip": "198.51.100.7", "method": "POST", "uri": "/wp-login.php", "rule_id": "4109013",
        "category": "Body limit", "unique_id": "u1", "tags": [],
    }  # fmt: skip
    line = format_event(event)
    assert " monitored pass " in line and " 200 " not in line
    assert " blocked    413 " in format_event({**event, "action": "blocked", "status": 413})


def test_a_non_blocked_4xx_keeps_its_status():
    """A 4xx no rule blocked (408: the body never arrived) never reached the app: not "pass"."""
    from openwaf.cli import event_answer

    assert event_answer({"action": "logged", "status": 408}) == "408"
    assert event_answer({"action": "monitored", "status": 400}) == "400"
    assert event_answer({"action": "counted", "status": 200}) == "pass"
