# SPDX-License-Identifier: Apache-2.0
from openwaf import discovery


def test_hosts_from_rule():
    assert discovery.hosts_from_rule("Host(`app.example.com`)") == ["app.example.com"]
    assert discovery.hosts_from_rule("Host(`A.example.com`) || Host(`b.example.com`) && PathPrefix(`/x`)") == [
        "a.example.com",
        "b.example.com",
    ]
    assert discovery.hosts_from_rule('Host("a.example.com", "c.example.com")') == ["a.example.com", "c.example.com"]
    assert discovery.hosts_from_rule("HostRegexp(`^.+\\.example\\.com$`) || HostSNI(`*`)") == []
    assert discovery.hosts_from_rule("PathPrefix(`/api`)") == []


def test_discover_with_mocked_api():
    seen = []

    def fetch(url, auth=""):
        seen.append((url, auth))
        return [
            {
                "name": "app@docker",
                "rule": "Host(`app.example.com`)",
                "entryPoints": ["web"],
                "provider": "docker",
                "status": "enabled",
            },
            {"name": "api@internal", "rule": "PathPrefix(`/api`)", "entryPoints": ["traefik"], "provider": "internal"},
            {
                "name": "two@file",
                "rule": "Host(`b.example.com`) || Host(`a.example.com`)",
                "entryPoints": ["web"],
                "provider": "file",
                "status": "enabled",
            },
        ]

    out = discovery.discover("http://traefik:8080/", auth="Basic x", fetch=fetch)
    assert [d["host"] for d in out] == ["a.example.com", "app.example.com", "b.example.com"]
    assert seen[0] == ("http://traefik:8080/api/http/routers?per_page=500&page=1", "Basic x")
