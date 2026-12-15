# SPDX-License-Identifier: Apache-2.0
"""Review finding A8: wildcard sites (*.example.com) must apply in log labelling and `openwaf sites` too."""

from openwaf import config, sites

CFG = config.loads(
    "mode: block\nsites:\n  '*.wild.example.com': {mode: monitor, inbound_threshold: 20}\n"
    "  exact.wild.example.com: {mode: 'off'}\n  app.example.com: {mode: block, aliases: ['*.app.example.com']}\n"
)


def test_wildcards_match_one_label():
    modes = sites.site_modes(CFG)
    assert sites.host_mode(modes, "a.wild.example.com") == "monitor"
    assert sites.host_mode(modes, "A.Wild.Example.com.") == "monitor"  # normalised like the engine does
    assert sites.host_mode(modes, "exact.wild.example.com") == "off"  # an exact host wins over a wildcard
    assert sites.host_mode(modes, "a.b.wild.example.com") == "block"  # one label only, like the generator
    assert sites.host_mode(modes, "wild.example.com") == "block"
    assert sites.host_mode(modes, "x.app.example.com") == "block"
    assert sites.host_threshold(modes, "a.wild.example.com") == 20
    assert sites.host_threshold(modes, "other.example.com") == 5


def test_collector_labels_wildcard_site_events():
    from openwaf import collector

    entry = {
        "request": {"headers": {"Host": "a.wild.example.com"}},
        "response": {"status": 200},
        "audit_data": {
            "messages": [
                'Warning. x [file "/x.conf"] [line "1"] [id "942100"] [msg "SQLi"] '
                '[severity "CRITICAL"] [tag "attack-sqli"]',
                'Warning. y [file "/x.conf"] [line "1"] [id "942190"] [msg "SQLi 2"] '
                '[severity "CRITICAL"] [tag "attack-sqli"]',
                'Warning. z [file "/x.conf"] [line "1"] [id "942200"] [msg "SQLi 3"] '
                '[severity "CRITICAL"] [tag "attack-sqli"]',
            ]
        },
    }
    # 15 points: over the global threshold (5) but under the wildcard site's 20 -> not "monitored"
    assert collector.classify(entry, sites.site_modes(CFG))[0] == "logged"


def test_service_sites_shows_wildcard_mode(basic_config, monkeypatch):
    from openwaf import discovery
    from openwaf.service import Service

    with open(basic_config.config_file, "w") as f:
        f.write("sites: {'*.wild.example.com': {mode: monitor}}\n")
    basic_config.traefik_api = "http://traefik:8080"
    monkeypatch.setattr(
        discovery,
        "http_get_json",
        lambda url, timeout=5.0, auth="": [
            {"name": "w@docker", "rule": "Host(`a.wild.example.com`)", "entryPoints": ["web"]}
        ],
    )
    r = Service(basic_config).sites()
    assert r["discovered"][0]["config_mode"] == "monitor"
