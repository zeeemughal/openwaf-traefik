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


def test_hosts_from_rule_leaves_negated_hosts_out():
    """#42: `!Host(a)` serves every host but a - it names no fixed host."""
    assert discovery.hosts_from_rule("!Host(`zzz.test`)") == []
    assert discovery.hosts_from_rule("!(Host(`a.test`) || Host(`b.test`))") == []
    assert discovery.hosts_from_rule("Host(`a.test`) && !Host(`b.test`)") == ["a.test"]
    assert discovery.hosts_from_rule("!!Host(`a.test`)") == ["a.test"]  # a double negation is the host itself
    assert discovery.hosts_from_rule("PathPrefix(`/Host(x)`) || Host(`a.test`)") == ["a.test"]  # matchers only
    # a rule the parser cannot read: Host() calls by text, none when it has a negation
    assert discovery.hosts_from_rule('Host("a.test") && Header("X", "a\\"b")') == ["a.test"]
    assert discovery.hosts_from_rule('!Host("a.test") && Header("X", "a\\"b")') == []
