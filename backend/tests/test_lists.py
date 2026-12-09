# SPDX-License-Identifier: Apache-2.0
import gzip
import json

import pytest

from openwaf import lists


@pytest.fixture
def net(monkeypatch):
    """Replace every download; record the URLs."""
    calls = []
    responses = {}

    def fake(url, method="GET", timeout=180):
        calls.append((method, url))
        for key, val in responses.items():
            if key in url:
                if isinstance(val, Exception):
                    raise val
                body = val if isinstance(val, bytes) else val.encode()
                return (b"" if method == "HEAD" else body), {"Last-Modified": "Wed, 09 Dec 2026 05:00:00 GMT"}
        raise OSError("no network in tests: " + url)
    monkeypatch.setattr(lists, "http_get", fake)
    return responses, calls


def tor_list(n=150):
    return "\n".join(f"203.0.113.{i % 250}" if i < 250 else f"198.51.100.{i % 250}" for i in range(n)) + "\n# comment\nbad\n"


def test_parse_and_merge():
    assert lists.Lists.parse("lines", "192.0.2.1 # x\n\nnope\n192.0.2.1\n2001:db8::/32") == ["192.0.2.1", "2001:db8::/32"]
    j = json.dumps({"prefixes": [{"ipv4Prefix": "198.51.100.64/27"}, {"ipv6Prefix": "2001:db8:4801:10::/64"}]})
    assert lists.Lists.parse("google_json", j) == ["198.51.100.64/27", "2001:db8:4801:10::/64"]
    assert lists.Lists.parse("first_csv_column", "203.0.113.32/27,GB,GB-EN,London,\n") == ["203.0.113.32/27"]
    assert lists.Lists.merge(["192.0.2.0/25", "192.0.2.128/25", "192.0.2.5", "2001:db8::/33", "2001:db8:8000::/33"]) == \
        ["192.0.2.0/24", "2001:db8::/32"]


def test_update_anon_and_keep_old_on_failure(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"192.0.2.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["tor"])
    assert r["tor"]["updated"] and lst.text("tor").startswith("192.0.2.1\n")
    responses["torbulkexitlist"] = "192.0.2.1\n"                      # implausibly small -> keep the list in use
    r = lst.update(["tor"])
    assert "error" in r["tor"] and "keeping the previous list" in r["tor"]["error"]
    assert lst.text("tor").count("\n") > 1
    responses["torbulkexitlist"] = OSError("network down")
    assert "network down" in lst.update(["tor"])["tor"]["error"]
    assert lst.summary()["tor"]["available"]


def user_csv(v):
    """Documentation ranges split into /28 rows: 192.0.2.0/24 and 203.0.113.0/24 = GB, 198.51.100.0/24 = RU."""
    if v == 4:
        rows = [f"{net}.{i * 16},{net}.{i * 16 + 15},{cc}" for net, cc in (("192.0.2", "GB"), ("198.51.100", "RU"),
                                                                         ("203.0.113", "GB")) for i in range(16)]
        return "\n".join(rows) + "\n192.0.2.1,bad,ZZ\n"
    return "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,GB\n"


def test_geo_user_country_build_and_lookup(settings, net, monkeypatch):
    responses, calls = net
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    monkeypatch.setattr(lists.Lists.build_geo, "__defaults__", (10,))
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["geo"], geo_source="user")
    assert r["geo"]["updated"] and r["geo"]["version"] == "2026-12-09"
    # 16 /28 rows per network are merged back into one /24 per country file
    assert lst.geo_nets("GB") == ["192.0.2.0/24", "203.0.113.0/24", "2001:db8::/32"]
    assert lst.lookup("192.0.2.77") == "GB" and lst.lookup("198.51.100.5") == "RU" and lst.lookup("10.0.0.1") == "LAN"
    assert lst.lookup("2001:db8::1") == "GB" and lst.lookup("bogus") == ""
    n = len(calls)
    assert lst.update(["geo"], geo_source="user")["geo"]["updated"] is False     # same date: only a HEAD request
    assert calls[n:] == [("HEAD", lists.UC_URL.format(4))]


def test_geo_incomplete_database_kept(settings, net):
    responses, _ = net
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["geo"], geo_source="user")
    assert "incomplete" in r["geo"]["error"] and not lst.geo_nets_available()


def test_geo_dbip(settings, net, monkeypatch):
    responses, _ = net
    responses["dbip-country-lite"] = gzip.compress(user_csv(4).encode() * 1)
    lst = lists.Lists(settings.data_dir)
    monkeypatch.setattr(lists.Lists.build_geo, "__defaults__", (10,))
    r = lst.update(["geo"], geo_source="dbip")
    assert r["geo"]["updated"] and lst.geo_nets("RU")


def test_needed():
    cfg = {"countries": {"mode": "off", "sites": {}}, "anon": {"tor": "block", "vpn": "off", "datacenter": "off",
                                                              "allow_crawlers": True, "allow_relay": False}}
    assert lists.needed(cfg) == ["tor", "crawlers"]
    cfg["countries"] = {"mode": "block", "sites": {}}
    assert lists.needed(cfg)[0] == "geo"
