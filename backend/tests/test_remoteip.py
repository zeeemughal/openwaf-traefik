# SPDX-License-Identifier: Apache-2.0
"""`openwaf status` warns when the engine logs the proxy instead of the visitors (wrong REMOTEIP_INT_PROXY)."""

import json

from conftest import write_audit_log

from openwaf import cli, remoteip
from openwaf.service import Service
from openwaf.settings import Settings

DOKPLOY_TRAEFIK = "10.0.1.5"  # Traefik on Dokploy's overlay network 10.0.1.0/24


def test_one_internal_address_warns():
    warning = remoteip.client_ip_warning([DOKPLOY_TRAEFIK] * 10, ["172.16.0.0/12"])
    assert "one internal address (10.0.1.5)" in warning and "detect-network.sh" in warning


def test_all_inside_the_trusted_range_warns():
    ips = ["10.0.1.5", "10.0.1.6", "10.0.1.7", "10.0.1.5", "10.0.1.9"]
    assert "inside the trusted proxy range (10.0.1.0/24)" in remoteip.client_ip_warning(ips, ["10.0.1.0/24"])
    assert remoteip.client_ip_warning(ips, []) == ""  # several internal addresses, range unknown: no guess
    assert "2001:db8:1::/64" in remoteip.client_ip_warning(["2001:db8:1::5"] * 5, ["10.0.1.0/24", "2001:db8:1::/64"])


def test_real_visitors_do_not_warn():
    visitors = ["203.0.113.7", "198.51.100.20", "192.0.2.44", "203.0.113.8", "203.0.113.9"]
    assert remoteip.client_ip_warning(visitors, ["10.0.1.0/24"]) == ""
    assert remoteip.client_ip_warning(["203.0.113.7"] * 20, ["10.0.1.0/24"]) == ""  # one public visitor
    assert remoteip.client_ip_warning([*visitors, DOKPLOY_TRAEFIK], ["10.0.1.0/24"]) == ""


def test_too_few_events_or_garbage_do_not_warn():
    assert remoteip.client_ip_warning([DOKPLOY_TRAEFIK] * (remoteip.MIN_EVENTS - 1), []) == ""
    assert remoteip.client_ip_warning(["", "x"] * 10, ["not-a-network"]) == ""
    assert "one internal" in remoteip.client_ip_warning([DOKPLOY_TRAEFIK] * 5 + ["x"], ["not-a-network"])


def log_from(settings, events, ip, ua="curl/8"):
    entries = []
    for n, recorded in enumerate(events):
        entry = json.loads(json.dumps(recorded["entry"]))
        entry["transaction"]["remote_address"] = ip
        entry["transaction"]["transaction_id"] = f"t{n}-{ip}"
        for key in list(entry["request"]["headers"]):
            if key.lower() == "user-agent":
                entry["request"]["headers"][key] = ua
        entries.append(entry)
    write_audit_log(settings.audit_log, entries)


def test_status_warns_on_the_dokploy_symptom(basic_config, events, capsys, monkeypatch):
    log_from(basic_config, events, DOKPLOY_TRAEFIK)
    s = Service(basic_config)
    s.collect()
    status = s.status()
    assert len(status["warnings"]) == 1 and "10.0.1.5" in status["warnings"][0]
    assert "WARNING:    all " in cli.render_status(dict(status))
    assert cli.main(["status"]) == 0  # a warning never fails the status
    assert "detect-network.sh" in capsys.readouterr().out
    monkeypatch.setenv("OPENWAF_REMOTEIP_INT_PROXY", "10.0.1.0/24, 2001:db8:1::/64")
    assert Settings.from_env().trusted_proxies == ["10.0.1.0/24", "2001:db8:1::/64"]
    assert "trusted proxy range" in Service(Settings.from_env()).status()["warnings"][0]


def test_status_without_warning(basic_config, events):
    log_from(basic_config, events, "203.0.113.7")
    s = Service(basic_config)
    s.collect()
    assert s.status()["warnings"] == []


def test_canary_requests_are_ignored(basic_config, events):
    """`openwaf test` runs inside the Docker network: its own events must not trigger the warning."""
    log_from(basic_config, events, DOKPLOY_TRAEFIK, ua="openwaf-canary")
    s = Service(basic_config)
    s.collect()
    assert s.status()["warnings"] == []


def test_status_on_an_invalid_config_still_warns(settings, events):
    with open(settings.config_file, "w") as f:
        f.write("mode: block\n")
    log_from(settings, events, DOKPLOY_TRAEFIK)
    Service(settings).collect()
    with open(settings.config_file, "w") as f:
        f.write("mode: nope\n")
    status = Service(settings).status()
    assert status["config_error"] and status["warnings"]
    assert "WARNING" in cli.render_status(dict(status))
