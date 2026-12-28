# SPDX-License-Identifier: Apache-2.0
import gzip
import hashlib
import http.server
import json
import os
import shutil
import socket
import threading
import time

import pytest

from openwaf import lists

REAL_HTTP_GET = lists.http_get  # before the `net` fixture replaces it


def accept(lst, name, **kwargs):
    """An admin's accept of the held list as it is now (its SHA-256: what they reviewed)."""
    held = ((lst.state().get(name) or {}).get("refused") or {}).get("sha256", "")
    return lst.update([name], accept_large_change=True, expected_sha256={name: held}, **kwargs)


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
    return (
        "\n".join(f"203.0.99.{i % 250}" if i < 250 else f"198.51.102.{i % 250}" for i in range(n))
        + "\n# comment\nbad\n"
    )


def test_parse_and_merge():
    assert lists.parse("lines", "192.0.4.1 # x\n\nnope\n192.0.4.1\n2a0f:db8::/32") == [
        "192.0.4.1",
        "2a0f:db8::/32",
    ]
    j = json.dumps({"prefixes": [{"ipv4Prefix": "198.51.102.64/27"}, {"ipv6Prefix": "2a0f:db8:4801:10::/64"}]})
    assert lists.parse("google_json", j) == ["198.51.102.64/27", "2a0f:db8:4801:10::/64"]
    assert lists.parse("first_csv_column", "203.0.99.32/27,GB,GB-EN,London,\n") == ["203.0.99.32/27"]
    assert lists.merge(["192.0.4.0/25", "192.0.4.128/25", "192.0.4.5", "2a0f:db8::/33", "2a0f:db8:8000::/33"]) == [
        "192.0.4.0/24",
        "2a0f:db8::/32",
    ]


def test_update_anon_and_keep_old_on_failure(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"192.0.4.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["tor"])
    assert r["tor"]["updated"] and lst.text("tor").startswith("192.0.4.1\n")
    responses["torbulkexitlist"] = "192.0.4.1\n"  # implausibly small -> keep the list in use
    r = lst.update(["tor"])
    assert "error" in r["tor"] and "keeping the previous list" in r["tor"]["error"]
    assert lst.text("tor").count("\n") > 1
    responses["torbulkexitlist"] = OSError("network down")
    assert "network down" in lst.update(["tor"])["tor"]["error"]
    assert lst.summary()["tor"]["available"]


def user_csv(v):
    """Ranges split into /28 rows: 192.0.4.0/24 and 203.0.99.0/24 = GB, 198.51.102.0/24 = RU."""
    if v == 4:
        rows = [
            f"{net}.{i * 16},{net}.{i * 16 + 15},{cc}"
            for net, cc in (("192.0.4", "GB"), ("198.51.102", "RU"), ("203.0.99", "GB"))
            for i in range(16)
        ]
        return "\n".join(rows) + "\n192.0.4.1,bad,ZZ\n"
    return "2a0f:db8::,2a0f:db8:ffff:ffff:ffff:ffff:ffff:ffff,GB\n"


def test_geo_user_country_build_and_lookup(settings, net, monkeypatch):
    responses, calls = net
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["geo"], geo_source="user")
    assert r["geo"]["updated"] and r["geo"]["version"] == "2026-12-09"
    # 16 /28 rows per network are merged back into one /24 per country file
    assert lst.geo_nets("GB") == ["192.0.4.0/24", "203.0.99.0/24", "2a0f:db8::/32"]
    assert lst.lookup("192.0.4.77") == "GB" and lst.lookup("198.51.102.5") == "RU" and lst.lookup("10.0.0.1") == "LAN"
    assert lst.lookup("2a0f:db8::1") == "GB" and lst.lookup("bogus") == ""
    n = len(calls)
    assert lst.update(["geo"], geo_source="user")["geo"]["updated"] is False  # same date: only a HEAD request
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
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    r = lst.update(["geo"], geo_source="dbip")
    assert r["geo"]["updated"] and lst.geo_nets("RU")


def test_needed():
    from openwaf import config

    cfg = config.loads("anon: {tor: block, allow_relay: false}")
    assert lists.needed(cfg) == ["tor", "crawlers"]
    assert lists.needed(config.loads("countries: {mode: block, list: [XA]}")) == ["geo"]
    assert lists.needed(config.loads("countries: {sites: {a.example.com: {setting: own, own_list: [XA]}}}")) == ["geo"]
    assert lists.needed(config.Config()) == []


# review PR #10, finding 3: downloaded lists are applied unattended every day - a broken or compromised upstream must
# not be able to block everybody (0.0.0.0/0), Traefik's own network (172.16.0.0/12) or the LAN
@pytest.mark.parametrize(
    "entry",
    ["0.0.0.0/0", "1.0.0.0/7", "10.0.0.0/8", "172.0.0.0/8", "192.168.1.7", "127.0.0.1", "169.254.1.1", "224.0.0.1",
     "100.64.0.1", "2000::/3", "::1", "fe80::1", "fd00::/8", "ff02::1", "::ffff:10.0.0.1"],
)  # fmt: skip
def test_sane_rejects_wide_and_special_networks(entry):
    assert lists.sane([entry]) == ([], [entry])


def test_sane_keeps_real_world_widths():
    ok = ["1.0.0.0/8", "203.0.99.7", "2a0f::/20", "2a00:1450::/32"]
    assert lists.sane(ok) == (ok, [])


def test_update_anon_drops_and_logs_bad_entries(settings, net, caplog):
    responses, _ = net
    good = "\n".join(f"198.51.102.{i}" for i in range(1, 200))
    responses["torbulkexitlist"] = good + "\n0.0.0.0/0\n10.0.0.0/8\n172.17.0.0/16\n"
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]
    text = lst.text("tor")
    assert text and "0.0.0.0" not in text and "10.0.0.0" not in text and "172.17" not in text
    assert "tor: 3 entries rejected" in caplog.text and "0.0.0.0/0" in caplog.text


def test_exemption_lists_are_checked_too(settings, net):
    """crawlers / relay exempt their networks from the VPN / datacenter rules: a wide entry would exempt everyone."""
    responses, _ = net
    prefixes = [{"ipv4Prefix": f"203.0.99.{i}/32"} for i in range(20)] + [{"ipv4Prefix": "0.0.0.0/1"}]
    responses["googlebot.json"] = json.dumps({"prefixes": prefixes})
    responses["bingbot.json"] = json.dumps({"prefixes": []})
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["crawlers"])["crawlers"]["updated"]
    assert "0.0.0.0" not in (lst.text("crawlers") or "")


def test_update_anon_refuses_a_list_that_changes_too_much(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.102.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]  # the first download has nothing to compare with
    responses["torbulkexitlist"] = "\n".join(f"198.51.102.{i}" for i in range(1, 180))  # 20 of 199 gone: normal
    assert lst.update(["tor"])["tor"]["updated"]
    before = lst.text("tor")
    responses["torbulkexitlist"] = "\n".join(f"203.0.99.{i}" for i in range(1, 200))  # a different list
    result = lst.update(["tor"])["tor"]
    assert "update held" in result["error"] and "update tor --accept-large-change --sha256" in result["error"]
    assert lst.text("tor") == before  # the list in use is kept
    assert accept(lst, "tor")["tor"]["updated"]  # an admin can accept it
    assert (lst.text("tor") or "").startswith("203.0.99.")


def geo_csv_with(extra: str) -> str:
    return user_csv(4) + extra


def test_geo_drops_special_and_too_wide_rows(settings, net, monkeypatch, caplog):
    responses, _ = net
    responses["user-country-ipv4"] = geo_csv_with("0.0.0.0,255.255.255.255,US\n10.0.0.0,10.255.255.255,GB\n")
    responses["user-country-ipv6"] = user_csv(6)
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["geo"], geo_source="user")["geo"]["updated"]
    assert lst.geo_nets("US") == [] and "10.0.0.0/8" not in lst.geo_nets("GB")
    assert lst.lookup("8.8.8.8") == "" and lst.lookup("10.1.2.3") == "LAN"
    assert "geo: 2 entries rejected" in caplog.text


def test_geo_refuses_a_database_of_a_very_different_size(settings, net, monkeypatch):
    responses, _ = net
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    lst = lists.Lists(settings.data_dir)
    first = lst.update(["geo"], geo_source="user")["geo"]
    assert first["updated"] and lst.state()["geo"]["ranges"] == first["ranges"] == 49
    lst.update(["geo"], geo_source="user")  # unchanged (HEAD only): the recorded size stays
    assert lst.state()["geo"]["ranges"] == 49
    shrunk = "\n".join(user_csv(4).splitlines()[:16]) + "\n"  # one network of three left
    with pytest.raises(RuntimeError, match="16 ranges instead of 49"):
        lst.build_geo(shrunk, min_ranges=10, previous=49)
    assert lst.geo_nets("RU")  # the database in use is kept
    assert lst.build_geo(shrunk, min_ranges=10, previous=49, accept_large_change=True) == (16, 1)
    assert not lst.geo_nets("RU")


def test_too_different_counts_addresses_per_ip_version():
    old = ["198.51.102.0/24", "2a0f:db8::/32"]
    assert not lists.too_different(old, ["198.51.102.0/25", "198.51.102.128/25", "2a0f:db8::/32"])  # same coverage
    assert not lists.too_different(old, ["198.51.102.0/25", "198.51.102.128/26", "2a0f:db8::/32"])  # 25% gone
    assert lists.too_different(old, ["198.51.102.0/26", "2a0f:db8::/32"])  # 75% gone
    assert not lists.too_different(old, ["198.51.102.0/24", "198.51.101.0/24", "2a0f:db8::/32"])  # +256: small
    assert lists.too_different(old, ["198.51.102.0/24"])  # every IPv6 address gone
    assert not lists.too_different([], ["0.0.0.0/0"])  # nothing to compare with (sane() handles width)


# review of #13, M3 / M4
def test_change_problem_counts_entries_addresses_and_new_versions():
    old = [f"198.51.102.{i}" for i in range(1, 101)] + ["203.0.0.0/16"]
    # bypass by weight (before): keep the big prefix, swap every small entry
    swapped = [f"192.0.4.{i}" for i in range(1, 101)] + ["203.0.0.0/16"]
    assert "new entries" in lists.change_problem(old, swapped)
    # bypass by version (before): an IPv4-only list gains a huge IPv6 range
    assert "IPv6: added /16" in lists.change_problem(old, [*old, "2a00::/16"])
    # added address space is capped absolutely (here: a /7 worth of new /16s)
    wide = [*old, *(f"{n}.0.0.0/8" for n in (11, 12))]
    assert "IPv4: added 2 x /8" in lists.change_problem(old, wide)
    # the false refusal (before): 1000 IPv6 /64s plus one new /44 is a normal update
    v6 = [f"2a0f:db8:{i:x}::/64" for i in range(1000)]
    assert lists.change_problem(v6, [*v6, "2a0f:db8:f000::/44"]) == ""
    assert lists.change_problem(old, old[10:]) == ""  # a few removed: fine
    assert "removed" in lists.change_problem(old, old[:20])
    assert lists.change_problem([], ["203.0.99.0/24"]) == ""  # the first download


def test_entries_that_merge_into_a_too_wide_range_refuse_the_update(settings, net):
    """sane() checks every entry before merging; two adjacent /8s merge into a /7, wider than MIN_PREFIX."""
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(["12.0.0.0/8", "13.0.0.0/8", *(f"198.51.102.{i}" for i in range(1, 200))])
    lst = lists.Lists(settings.data_dir)
    result = lst.update(["tor"])["tor"]
    assert "too wide ranges (12.0.0.0/7)" in result["error"] and lst.text("tor") is None


def test_accepting_a_large_change_is_separate_from_downloading_again(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.102.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]
    responses["torbulkexitlist"] = "\n".join(f"203.0.99.{i}" for i in range(1, 200))
    # force: no bypass
    assert "update tor --accept-large-change --sha256" in lst.update(["tor"], force=True)["tor"]["error"]
    assert lst.state()["tor"]["refused"]["reason"].startswith("tor: update held - ")
    assert accept(lst, "tor")["tor"]["updated"]
    assert "refused" not in lst.state()["tor"]  # applied: the refusal is gone


# review of #13 (2), N3: the added space is relative to the list - an exemption list cannot grow by a /8 at once
def test_added_space_is_relative_to_the_list():
    crawlers = [f"66.249.{i}.0/27" for i in range(80)]  # ~2.5k addresses, like the real crawler list
    assert "IPv4: added 2 x /12, more than the limit of /16" in lists.change_problem(
        crawlers, [*crawlers, *(f"{n}.0.0.0/12" for n in (11, 12))]
    )
    assert lists.change_problem(crawlers, [*crawlers, "203.0.99.0/24"]) == ""  # a little growth: fine (floor /16)
    big = [f"{n}.0.0.0/8" for n in range(11, 41)]  # 30 /8s: half would be 15 /8s, the cap is one /8
    assert lists.added_space_allowed(4, lists._size(lists._intervals(big, 4))) == lists.ADDED_SPACE_CAP[4]


# review of #13 (2), N2: "accept" applies exactly the refused list, and never more than the hard cap
def test_accept_applies_only_the_refused_content(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.102.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]
    assert "nothing is held to accept" in accept(lst, "tor")["tor"]["error"]  # nothing held: nothing to accept
    responses["torbulkexitlist"] = "\n".join(f"203.0.99.{i}" for i in range(1, 200))
    lst.update(["tor"])  # refused, kept for review
    refused = lst.state()["tor"]["refused"]
    with open(lst.refused_path("tor")) as f:
        assert f.read().startswith("203.0.99.") and len(refused["sha256"]) == 64
    responses["torbulkexitlist"] = "\n".join(f"192.0.4.{i}" for i in range(1, 200))  # the source changed again
    result = accept(lst, "tor")["tor"]
    assert "changed since it was held" in result["error"] and (lst.text("tor") or "").startswith("198.51.102.")
    assert lst.state()["tor"]["refused"]["sha256"] != refused["sha256"]  # the new content is up for review now
    assert accept(lst, "tor")["tor"]["updated"]  # the reviewed content: applied
    assert (lst.text("tor") or "").startswith("192.0.4.") and not os.path.exists(lst.refused_path("tor"))


def test_accept_keeps_a_hard_space_cap(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.102.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    lst.update(["tor"])
    small = [f"198.51.102.{i}" for i in range(1, 200)]
    responses["torbulkexitlist"] = "\n".join([*small, *(f"{n}.0.0.0/8" for n in (20, 22, 24, 26, 28))])
    lst.update(["tor"])  # refused
    result = accept(lst, "tor")["tor"]
    assert "also when accepted" in result["error"] and (lst.text("tor") or "").startswith("198.51.102.1\n")
    assert "20.0.0.0" not in (lst.text("tor") or "")  # the list in use is kept


def test_geo_refuses_countries_swapped(settings, net, monkeypatch):
    responses, _ = net
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["geo"], geo_source="user")["geo"]["updated"]
    swapped = user_csv(4).replace(",GB", ",XX").replace(",RU", ",GB").replace(",XX", ",RU")  # same ranges, swapped
    with pytest.raises(lists.ChangeRefused, match="768 of 768 IPv4 addresses changed country") as refused:
        lst.build_geo(swapped, min_ranges=10, previous=49, version="2026-12-10")
    assert refused.value.digest == hashlib.sha256(swapped.encode()).hexdigest() and refused.value.text == swapped
    assert refused.value.version == "2026-12-10" and lst.geo_nets("RU") == ["198.51.102.0/24"]
    assert lst.build_geo(swapped, min_ranges=10, previous=49, accept_large_change=True) == (48, 2)


# ---------------------------------------------------------------- 0.1.4: automatic for normal churn, hold only abnormal
REAL_HELD_SHA256 = "247857ab818845bc65477a6546a57bbc1aee586ad449f3bb2d4d55fb2fd71775"


def fixture_list(name: str) -> list[str]:
    """A real X4BNet datacenter list (public data): the one in use on a test server and the routine update that 0.1.3
    held on 2026-12-17 for "718955438479737657972811104256 more IPv6 addresses" (a provider's /29 allocation)."""
    with gzip.open(os.path.join(os.path.dirname(__file__), "fixtures", f"x4bnet-datacenter-{name}.txt.gz"), "rt") as f:
        return f.read().split()


def serve_list(responses, name: str, entries: list[str]) -> None:
    """Serve `entries` as the X4BNet ipv4 / ipv6 files of `name`."""
    responses[f"output/{name}/ipv4.txt"] = "\n".join(e for e in entries if ":" not in e)
    responses[f"output/{name}/ipv6.txt"] = "\n".join(e for e in entries if ":" in e)


def set_baseline_age(lst: lists.Lists, name: str, days: float) -> None:
    """Make the list in use `days` old (last confirmed current then)."""
    state = lst.state()
    state[name]["updated"] = int(time.time() - days * lists.DAY)
    lst._save_state(state)


def test_a_real_routine_update_is_not_held():
    old, new = fixture_list("in-use"), fixture_list("refused")
    assert hashlib.sha256("".join(e + "\n" for e in new).encode()).hexdigest() == REAL_HELD_SHA256
    assert lists.change_problem(old, new, lists.DAY) == ""  # 0.1.3 held it (IPv6 cap a /32)
    summary = lists.Change(old, new).summary()
    assert summary == (
        "IPv4: removed ~3.5 x /20 (0.0035% of the list); IPv6: added ~1.1 x /29 (0.065% of the list), removed ~14 x "
        "/29 (0.8% of the list); entries: 22 added, 42 removed of 54581"
    )


def test_a_real_routine_update_applies_automatically(settings, net):
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    serve_list(responses, "datacenter", fixture_list("in-use"))
    assert lst.update(["datacenter"])["datacenter"]["updated"]
    serve_list(responses, "datacenter", fixture_list("refused"))
    result = lst.update(["datacenter"])["datacenter"]
    assert result == {"entries": 54563, "updated": True}
    assert hashlib.sha256((lst.text("datacenter") or "").encode()).hexdigest() == REAL_HELD_SHA256


def test_abnormal_updates_are_held():
    old = fixture_list("in-use")
    # 0.0.0.0/1 itself is dropped (sane: wider than /8, special space); the same space as separate /8s is held
    assert lists.sane(["0.0.0.0/1"]) == ([], ["0.0.0.0/1"])
    slash1 = [f"{n}.0.0.0/8" for n in range(1, 127, 2)]
    assert "IPv4: added" in lists.change_problem(old, lists.merge([*old, *slash1]), lists.DAY)
    # a list that doubles (as many new entries as in use)
    doubled = [*old, *(f"2a0f:db8:{i:x}::/48" for i in range(len(old)))]
    assert "new entries, more than half" in lists.change_problem(old, doubled, lists.DAY)
    # a swap: a hosting /8 removed and a broadband /8 added - the net change is zero, the gross added space a /8
    hosting = [*old, "21.0.0.0/8"]  # 21/8 and 25/8: no entries of the real list in them
    swapped = [*old, "25.0.0.0/8"]
    assert "IPv4: added /8" in lists.change_problem(hosting, swapped, lists.DAY)
    # IPv6: two /24s at once (a /23 - four times the largest day seen) is more than one day of churn
    two = ["2c0f:100::/24", "2c0f:300::/24"]
    assert "IPv6: added 2 x /24, the limit is less than /23" in lists.change_problem(old, [*old, *two], lists.DAY)
    assert lists.change_problem(old, [*old, two[0]], lists.DAY) == ""
    # a list that empties out
    assert "removed" in lists.change_problem(old, old[: len(old) // 3], lists.DAY)


def test_readable_space():
    assert lists.describe_space(2**24, 4) == "/8"
    assert lists.describe_space(3 * 2**8, 4) == "3 x /24"
    assert lists.describe_space(2**99 + 2**97, 6, 29) == "~1.2 x /29"
    assert lists.describe_space(300 * 2**80, 6, 48) == "300 x /48"
    assert lists.describe_space(301 * 2**80 + 1, 6, 48) == "~301 x /48"
    change = lists.Change(["198.51.102.0/24", "2a0f:db8::/32"], ["198.51.102.0/25", "2a0f:db8::/32", "2001:db9::/32"])
    assert change.summary() == (
        "IPv4: removed /25 (50% of the list); IPv6: added /32 (100% of the list); entries: 1 added, 1 removed of 2"
    )


def test_held_then_normal_next_day_applies(settings, net):
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    serve_list(responses, "datacenter", [*old, "21.0.0.0/8"])  # abnormal: held, the list in use is kept
    held = lst.update(["datacenter"])["datacenter"]
    assert held["held"] and held["held_changed"] and "update held - IPv4: added /8" in held["error"]
    refused = lst.state()["datacenter"]["refused"]
    assert refused["problem"].startswith("IPv4: added /8") and refused["summary"].startswith("IPv4: added /8")
    assert "21.0.0.0" not in (lst.text("datacenter") or "") and os.path.exists(lst.refused_path("datacenter"))
    again = lst.update(["datacenter"])["datacenter"]  # the same abnormal list the next day: still held, not new
    assert (
        again["held"]
        and not again["held_changed"]
        and lst.state()["datacenter"]["refused"]["since"] == refused["since"]
    )
    serve_list(responses, "datacenter", fixture_list("refused"))  # normal again: applied without an admin
    assert lst.update(["datacenter"])["datacenter"] == {"entries": 54563, "updated": True, "held_changed": True}
    assert "refused" not in lst.state()["datacenter"] and not os.path.exists(lst.refused_path("datacenter"))


def test_held_text_only_for_monitor_categories_and_the_recorded_content(settings, net):
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    assert lst.held_text("datacenter") is None
    serve_list(responses, "datacenter", [*old, "21.0.0.0/8"])
    lst.update(["datacenter"])
    assert "21.0.0.0/8" in (lst.held_text("datacenter") or "")
    with open(lst.refused_path("datacenter"), "a") as f:
        f.write("11.0.0.0/8\n")  # not the content that was checked: never used
    assert lst.held_text("datacenter") is None
    assert lst.held_text("crawlers") is None and lst.held_text("relay") is None


def test_a_hold_ends_when_the_source_goes_back_to_the_list_in_use(settings, net):
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    serve_list(responses, "datacenter", [*old, "21.0.0.0/8"])
    assert lst.update(["datacenter"])["datacenter"]["held"]
    serve_list(responses, "datacenter", old)  # the source reverted its change: identical to the list in use
    assert lst.update(["datacenter"])["datacenter"] == {"entries": len(old), "updated": False, "held_changed": True}
    assert "refused" not in lst.state()["datacenter"] and not os.path.exists(lst.refused_path("datacenter"))
    assert lst.held_text("datacenter") is None


def test_a_slash_1_never_reaches_a_list(settings, net):
    """0.0.0.0/1 in a download is dropped entry by entry (wider than /8, special space); the rest applies."""
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    serve_list(responses, "datacenter", [*old, "0.0.0.0/1", "128.0.0.0/1", "::/1"])
    assert lst.update(["datacenter"])["datacenter"]["updated"] is False  # nothing left to change
    assert lst.text("datacenter") == "".join(e + "\n" for e in old)


def test_age_caps_are_calibrated():
    """The allowance by age of the list in use (failed or no downloads; frozen during a hold), calibrated on the
    X4BNet datacenter list: gross added IPv4 at most 0.95 / 1.11 / 2.15 x /8 in 7 / 30 / 90 days, IPv6 0.74 / 1.56 x
    /24 in 7 / 30 days."""
    for days, v4, v6 in ((1, 1, 2), (7, 1, 2), (7.1, 2, 4), (30, 2, 4), (30.1, 3, 8), (90, 3, 8), (10000, 3, 8)):
        assert lists.space_cap(4, days * lists.DAY) == v4 * 2**24, days
        assert lists.space_cap(6, days * lists.DAY) == v6 * 2**104, days
    for days, seen4, seen6 in ((7, 0.95, 0.74), (30, 1.11, 1.56), (90, 2.15, 0)):
        assert (
            lists.space_cap(4, days * lists.DAY) > seen4 * 2**24
            and lists.space_cap(6, days * lists.DAY) > seen6 * 2**104
        )
    assert all(lists.space_cap(v, 10**9) <= lists.HARD_ADDED_SPACE_CAP[v] for v in (4, 6))


# ---------------------------------------------------------------- review of #52: holds that cannot be worn down
# A small list (the tor source: few entries needed) with the space of two /8s and a /21, so the caps - not the
# share of the list - decide. Free /8s for additions: 25, 26, 28, 29, 30, 33, 53, 55.
BASE = [
    *(f"{n}.0.0.0/9" for n in (40, 42, 44, 46)),
    *(f"198.51.102.{i}" for i in range(0, 256, 2)),  # not adjacent: 256 entries after merging
    *(f"192.0.4.{i}" for i in range(0, 256, 2)),
    "2a0c:8000::/21",
]
D = lists.DAY


def under_8(x: int) -> list[str]:
    """A /8 minus a /16 (just under the daily cap)."""
    return [f"{x}.0.0.0/9", f"{x}.128.0.0/10", f"{x}.192.0.0/11", f"{x}.224.0.0/12", f"{x}.240.0.0/13",
            f"{x}.248.0.0/14", f"{x}.252.0.0/15", f"{x}.254.0.0/16"]  # fmt: skip


class Clock:
    def __init__(self, monkeypatch):
        self.now = time.time()
        monkeypatch.setattr(lists.time, "time", lambda: self.now)

    def days(self, n: float) -> None:
        self.now += n * D


@pytest.fixture
def tor(settings, net, monkeypatch):
    """(Lists, serve(entries), clock) with BASE applied."""
    responses, _ = net
    clock = Clock(monkeypatch)

    def serve(entries):
        responses["torbulkexitlist"] = "\n".join(entries)

    lst = lists.Lists(settings.data_dir)
    serve(BASE)
    assert lst.update(["tor"])["tor"]["updated"]
    return lst, serve, clock


def v4_added(lst: lists.Lists) -> float:
    """IPv4 space of the list in use beyond BASE, in /8s."""
    now = lists._intervals((lst.text("tor") or "").split(), 4)
    return lists.added_space(lists._intervals(BASE, 4), now) / 2**24


def test_a_held_change_coming_back_in_parts_stays_held(tor):
    lst, serve, clock = tor
    clock.days(1)
    serve([*BASE, "25.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]
    clock.days(1)
    serve([*BASE, "25.0.0.0/9"])  # a part (half of a day's allowance): applies, the hold ends
    assert lst.update(["tor"])["tor"]["updated"]
    clock.days(1)
    serve([*BASE, "25.0.0.0/8"])  # the rest: the list would hold all of the held space - held
    again = lst.update(["tor"])["tor"]
    assert again["held"] and "holds /8 of the space held on" in again["error"], again
    clock.days(lists.COOLING_DAYS + 1)  # ... for COOLING_DAYS after the last hold
    serve([*BASE, "25.0.0.0/9", "203.0.99.0/24"])
    assert lst.update(["tor"])["tor"]["updated"]


def test_a_real_hold_with_routine_churn_resolves(settings, net):
    """A held update carries the day's routine churn too: when the source drops the abnormal part, the routine part
    must still apply (the held-space rule counts only large parts)."""
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    serve_list(responses, "datacenter", fixture_list("in-use"))
    lst.update(["datacenter"])
    serve_list(responses, "datacenter", [*fixture_list("refused"), "21.0.0.0/8"])  # routine churn + a /8
    assert lst.update(["datacenter"])["datacenter"]["held"]
    serve_list(responses, "datacenter", fixture_list("refused"))  # the source fixed itself
    assert lst.update(["datacenter"])["datacenter"]["updated"]
    assert hashlib.sha256((lst.text("datacenter") or "").encode()).hexdigest() == REAL_HELD_SHA256


def test_creep_is_bounded_by_the_rolling_budget(tor):
    """Each day just under a /8 (normal for one day): at most two /8s in WINDOW_DAYS, then held."""
    lst, serve, clock = tor
    entries = list(BASE)
    results = []
    for x in (25, 26, 28, 29, 30, 33, 53, 55):
        clock.days(1)
        entries += under_8(x)
        serve(entries)
        results.append(lst.update(["tor"])["tor"])
    assert [bool(r.get("updated")) for r in results] == [True, True] + [False] * 6
    assert "the 30-day budget" in results[2]["error"] and v4_added(lst) < 2
    clock.days(400)  # the budget hold does not wear down either
    assert lst.update(["tor"])["tor"]["held"] and v4_added(lst) < 2


def test_ipv6_creep_is_bounded_by_the_rolling_budget(tor):
    lst, serve, clock = tor
    entries = list(BASE)
    done = []
    for n in range(1, 9):  # 1.5 x /24 a day (the daily cap is a /23)
        clock.days(1)
        entries += [f"2c0f:{2 * n:x}00::/24", f"2c0f:{2 * n + 1:x}00::/25"]
        serve(entries)
        done.append(bool(lst.update(["tor"])["tor"].get("updated")))
    assert done == [True, True] + [False] * 6  # 3 x /24 applied; 4.5 would reach the /22 budget


def test_a_stale_list_gets_at_most_the_long_gap_allowance(tor, net):
    lst, serve, clock = tor
    responses, _ = net
    for _ in range(84):  # the source is unreachable for 12 weeks: every download fails (a network error)
        clock.days(1)
        responses["torbulkexitlist"] = OSError("network down")
        assert "network down" in lst.update(["tor"])["tor"]["error"]
    clock.days(1)
    serve([*BASE, *under_8(25), *under_8(26), *under_8(28), *under_8(29)])  # ~4 x /8
    assert "for a list in use 85 days old" in lst.update(["tor"])["tor"]["error"]
    serve([*BASE, "30.0.0.0/8", "33.0.0.0/8", "53.0.0.0/9"])  # 2.5 x /8 (not the held space): under the 90-day bound
    assert lst.update(["tor"])["tor"]["updated"]
    clock.days(1)  # the next day a normal update: not held by the 30-day budget (the gap is part of the window)
    serve([*BASE, "30.0.0.0/8", "33.0.0.0/8", "53.0.0.0/9", "203.0.99.0/24"])
    assert lst.update(["tor"])["tor"]["updated"]
    for _ in range(5):  # nor in the days after
        clock.days(1)
        serve([*BASE, "30.0.0.0/8", "33.0.0.0/8", "53.0.0.0/9", "203.0.99.0/24", f"203.0.{100 + _}.0/24"])
        assert lst.update(["tor"])["tor"]["updated"]


def test_a_forward_clock_gets_at_most_the_long_gap_allowance(tor):
    lst, serve, clock = tor
    clock.days(90)  # RTC / NTP glitch
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8", "30.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]


def test_a_hold_from_0_1_3_does_not_wear_down(tor):
    """0.1.3 recorded no `since` / `age`: the age is 0 - also in the rounds after the first (since is set then)."""
    lst, serve, clock = tor
    state = lst.state()
    state["tor"]["updated"] = int(clock.now - 90 * D)
    state["tor"]["refused"] = {"time": int(clock.now - D), "reason": "x", "sha256": "0" * 64}
    lst._save_state(state)
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8"])
    for _ in range(3):
        result = lst.update(["tor"])["tor"]
        assert result["held"] and "1 day old" in result["error"], result
        clock.days(30)
    assert lst.state()["tor"]["refused"]["age"] == 0 and v4_added(lst) == 0


@pytest.mark.parametrize("since, age", [("x", "y"), (-5, -1), (None, None), (10**12, 10**12)])
def test_a_hold_with_a_damaged_age_does_not_wear_down(tor, since, age):
    lst, serve, clock = tor
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]
    state = lst.state()
    state["tor"]["refused"].update(since=since, age=age)
    state["tor"]["updated"] = int(clock.now - 200 * D)
    lst._save_state(state)
    clock.days(60)
    assert lst.update(["tor"])["tor"]["held"] and v4_added(lst) == 0


def test_a_lost_state_never_widens_the_limit(tor):
    lst, serve, clock = tor
    old = clock.now - 70 * D
    os.utime(lst.path("tor"), (old, old))  # the list in use was written 70 days ago
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]
    for _ in range(2):
        os.remove(lst.state_file)  # lost / restored without it: age 0, never the file's age
        clock.days(30)
        assert lst.update(["tor"])["tor"]["held"] and v4_added(lst) == 0


@pytest.mark.parametrize("shape", [[], "x", {"tor": []}, {"tor": {"updated": 1, "refused": []}}])
def test_a_state_of_the_wrong_shape_is_ignored(tor, shape):
    lst, serve, _clock = tor
    with open(lst.state_file, "w") as f:
        json.dump(shape, f)
    assert lst.held_text("tor") is None and isinstance(lst.state(), dict)
    serve([*BASE, "203.0.99.0/24"])
    assert lst.update(["tor"])["tor"]["updated"]


def test_accept_starts_the_budget_afresh(tor):
    lst, serve, clock = tor
    clock.days(1)
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/9"])  # 1.5 x /8: held
    assert lst.update(["tor"])["tor"]["held"]
    assert accept(lst, "tor")["tor"]["updated"]
    clock.days(1)
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/9", *under_8(30)])  # the next day just under a /8 more: normal
    assert lst.update(["tor"])["tor"]["updated"]


def test_accept_applies_a_normal_download_when_the_held_list_is_gone(tor):
    lst, serve, _clock = tor
    serve([*BASE, "25.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]
    serve([*BASE, "203.0.99.0/24"])  # the source moved on: a normal update
    result = accept(lst, "tor")["tor"]
    assert result["updated"] and "the held list is gone" in result["note"]
    assert "refused" not in lst.state()["tor"] and "203.0.99.0/24" in (lst.text("tor") or "")
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8"])  # an abnormal one stays held, also on accept
    lst.update(["tor"])
    serve([*BASE, "25.0.0.0/8", "30.0.0.0/8"])
    result = accept(lst, "tor")["tor"]
    assert result["held"] and "changed since it was held" in result["error"]


def test_a_held_list_that_doubles_is_not_used_by_monitor_mode(tor):
    lst, serve, _clock = tor
    serve([*BASE, *(f"203.0.99.{i}" for i in range(0, 256, 2)), *(f"198.20.0.{i}" for i in range(0, 256, 2))])
    result = lst.update(["tor"])["tor"]
    assert result["held"] and "new entries" in result["error"]
    assert lst.state()["tor"]["refused"]["monitor"] is False and lst.held_text("tor") is None
    serve([*BASE, "25.0.0.0/8"])  # held for its space only: monitor mode may use it
    lst.update(["tor"])
    assert lst.state()["tor"]["refused"]["monitor"] is True and "25.0.0.0/8" in (lst.held_text("tor") or "")


def test_history_is_seeded_on_upgrade_and_pruned(tor):
    lst, serve, clock = tor
    shutil.rmtree(lst._history_dir("tor"))  # as installed by 0.1.3
    entries = list(BASE)
    for day in range(1, 41):
        clock.days(1)
        entries = [*entries, f"203.0.{day}.0/24"]
        serve(entries)
        assert lst.update(["tor"])["tor"]["updated"]
    times = [t for t, _p in lst._snapshots("tor")]
    assert len(times) <= lists.WINDOW_DAYS + 3 and min(times) <= clock.now - lists.WINDOW_DAYS * D


def test_one_update_at_a_time(tor):
    import fcntl

    lst, _serve, _clock = tor
    with open(lst.lock_file, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = lst.update(["tor", "vpn"])
    assert all("another list update is running" in r["error"] for r in result.values())
    assert lst.update(["tor"])["tor"]["updated"] is False  # free again


def test_a_damaged_history_holds_until_accepted(tor):
    lst, serve, clock = tor
    for _when_applied, path in lst._snapshots("tor"):
        with open(path, "wb") as f:
            f.write(b"not gzip")
    clock.days(1)
    serve([*BASE, "203.0.99.0/24"])
    result = lst.update(["tor"])["tor"]
    assert result["held"] and "not readable" in result["error"]
    assert accept(lst, "tor")["tor"]["updated"]  # accepting starts the history afresh
    clock.days(1)
    serve([*BASE, "203.0.99.0/24", "203.0.114.0/24"])
    assert lst.update(["tor"])["tor"]["updated"]


# owner decision (review of #52): an admin's explicit accept may go beyond the hard cap
REBUILD = [*BASE, "2a0d::/20", "2a0d:2000::/20"]  # two /20s of IPv6 more: beyond the /20 hard limit


def test_beyond_the_hard_cap_only_with_the_extra_flag_and_the_held_sha(tor):
    lst, serve, clock = tor
    serve(REBUILD)
    held = lst.update(["tor"])["tor"]
    assert held["held"] and lst.state()["tor"]["refused"]["beyond_hard_cap"] is True
    refused = accept(lst, "tor")["tor"]  # without the flag: refused, with the summary
    assert "also when accepted" in refused["error"] and "--beyond-hard-cap" in refused["error"]
    assert "IPv6: added 2 x /20" in refused["error"] and "2a0d" not in (lst.text("tor") or "")
    assert lst.state()["tor"]["refused"]["sha256"]  # still held
    serve([*REBUILD, "203.0.99.0/24"])  # the source changed: not the held bytes - held again, not applied
    changed = accept(lst, "tor", beyond_hard_cap=True)["tor"]
    assert changed["held"] and "changed since it was held" in changed["error"] and "2a0d" not in (lst.text("tor") or "")
    sha = lst.state()["tor"]["refused"]["sha256"]
    accepted = accept(lst, "tor", beyond_hard_cap=True)["tor"]  # the held bytes: applied
    assert accepted["updated"] and f"accepted sha256 {sha} beyond the hard limit" in accepted["note"]
    assert "IPv6: added 2 x /20" in accepted["note"] and "2a0d::/20" in (lst.text("tor") or "")
    for day in range(1, 6):  # afterwards routine updates apply by themselves (the budget starts afresh)
        clock.days(1)
        serve([*REBUILD, "203.0.99.0/24", f"203.0.{100 + day}.0/24"])
        assert lst.update(["tor"])["tor"]["updated"]


def test_beyond_the_hard_cap_keeps_the_entry_checks(tor):
    lst, serve, _clock = tor
    serve([*REBUILD, "0.0.0.0/1", "10.0.0.0/8"])  # dropped entry by entry, also for an accept beyond the cap
    lst.update(["tor"])
    assert accept(lst, "tor", beyond_hard_cap=True)["tor"]["updated"]
    entries = (lst.text("tor") or "").split()
    assert "2a0d::/20" in entries and "0.0.0.0/1" not in entries and "10.0.0.0/8" not in entries


# fixes #17: an accept applies only the held list the admin reviewed (its SHA-256)
def test_an_accept_is_bound_to_the_reviewed_sha256(tor):
    lst, serve, _clock = tor
    serve([*BASE, "25.0.0.0/8"])
    held = lst.update(["tor"])["tor"]
    reviewed = lst.state()["tor"]["refused"]["sha256"]
    assert f"--sha256 {reviewed}" in held["error"]  # the hold says how to accept exactly this list
    missing = lst.update(["tor"], accept_large_change=True)["tor"]  # no SHA-256: refused, says how to get it
    assert "needs the SHA-256 of the held list you reviewed" in missing["error"]
    assert "openwaf lists status" in missing["error"] and v4_added(lst) == 0
    wrong = lst.update(["tor"], accept_large_change=True, expected_sha256={"tor": "0" * 64})["tor"]
    assert "changed since you reviewed it" in wrong["error"] and v4_added(lst) == 0
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8"])  # a race: a new held list between the review and the accept
    lst.update(["tor"])
    stale = lst.update(["tor"], accept_large_change=True, expected_sha256={"tor": reviewed})["tor"]
    assert "changed since you reviewed it" in stale["error"] and "IPv4: added 2 x /8" in stale["error"]
    assert v4_added(lst) == 0
    now = lst.state()["tor"]["refused"]["sha256"]
    assert lst.update(["tor"], accept_large_change=True, expected_sha256={"tor": now.upper()})["tor"]["updated"]
    assert v4_added(lst) == 2


# fixes #65 (N2): only network failures age the list in use
def test_a_source_serving_junk_does_not_age_the_list(tor):
    lst, serve, clock = tor
    for _ in range(84):  # the source serves a list that fails the checks for 12 weeks
        clock.days(1)
        serve(BASE[:10])
        assert "only 10 entries" in lst.update(["tor"])["tor"]["error"]
    clock.days(1)
    serve([*BASE, "30.0.0.0/8", "33.0.0.0/8", "53.0.0.0/9"])  # 2.5 x /8: the limit of a list in use 1 day old
    assert "for a list in use 1 day old" in lst.update(["tor"])["tor"]["error"]


def test_a_damaged_not_aged_never_widens_the_limit(tor):
    lst, serve, clock = tor
    clock.days(60)
    state = lst.state()
    state["tor"]["not_aged"] = "x"
    lst._save_state(state)
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/9"])  # 1.5 x /8: allowed for a list in use 60 days old, not for age 0
    assert "for a list in use 1 day old" in lst.update(["tor"])["tor"]["error"]


# fixes #65 (N1): what the docs say about the cooling-off after a hold, exactly
def test_cooling_off_lets_a_part_under_a_days_allowance_apply_and_holds_the_rest(tor):
    lst, serve, clock = tor
    clock.days(1)
    serve([*BASE, "25.0.0.0/8", "26.0.0.0/9"])  # 1.5 x /8: held
    assert lst.update(["tor"])["tor"]["held"]
    clock.days(1)
    serve([*BASE, *under_8(25)])  # just under a day's allowance of the held space: applies at once
    assert lst.update(["tor"])["tor"]["updated"]
    for _ in range(3):  # the rest stays held for COOLING_DAYS after the last hold
        clock.days(1)
        serve([*BASE, "25.0.0.0/8"])
        assert lst.update(["tor"])["tor"]["held"]
    clock.days(lists.COOLING_DAYS + 1)
    assert lst.update(["tor"])["tor"]["updated"]  # then the 30-day budget applies as usual


# fixes #77: state saved per list, holds shown only with their held list, interrupted updates, snapshots
def test_upgrade_from_a_0_1_3_hold_persists_each_list_and_shows_no_stale_hold(settings, net, monkeypatch):
    """0.1.3 state: datacenter held (old reason, sha, no since / age), its held file present, no history. A round
    applies a normal datacenter update and then dies on a later list: the datacenter outcome is already in
    state.json, status shows no hold, the seed copy survives, and an accept with the old SHA-256 refuses."""
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    text = "".join(e + "\n" for e in [*old, "2a0d::/31"])  # what 0.1.3 held (its /32 IPv6 cap)
    with open(lst.refused_path("datacenter"), "w") as f:
        f.write(text)
    state = lst.state()
    stale = hashlib.sha256(text.encode()).hexdigest()
    state["datacenter"] = {"entries": len(old), "updated": int(time.time() - 5 * lists.DAY), "error": "held",
                           "refused": {"time": int(time.time() - 3600), "reason": "the new list changes too much",
                                       "sha256": stale}}  # fmt: skip
    shutil.rmtree(lst._history_dir("datacenter"), ignore_errors=True)
    lst._save_state(state)
    serve_list(responses, "datacenter", fixture_list("refused"))  # a normal update now

    real = lists.http_get

    def crawlers_hang(url, method="GET", timeout=0):
        if "googlebot" in url:
            raise Killed  # the round dies on a later list
        return real(url, method, timeout)

    monkeypatch.setattr(lists, "http_get", crawlers_hang)
    with pytest.raises(Killed):
        lst.update(["datacenter", "crawlers"])
    item = lst.state()["datacenter"]
    in_use = lst.text("datacenter") or ""
    assert "refused" not in item and item["entries"] == 54563 and not item["error"]  # persisted per list
    assert item["sha256"] == hashlib.sha256(in_use.encode()).hexdigest()
    assert "refused" not in lst.summary()["datacenter"] and not os.path.exists(lst.refused_path("datacenter"))
    snapshots = lst._snapshots("datacenter")
    assert len(snapshots) == 2  # the seed and the new copy (same second: a suffix, nothing overwritten)
    seed = lst._stem(snapshots[0][1])
    assert lst._confirmed("datacenter")[seed] >= time.time() - 60  # a 0.1.3 hold: confirmed recently (strict)
    r = lst.update(["datacenter"], accept_large_change=True, expected_sha256={"datacenter": stale})["datacenter"]
    assert "nothing is held" in r["error"]


def test_a_0_1_3_hold_is_migrated_once(tor):
    lst, serve, clock = tor
    state = lst.state()
    state["tor"]["refused"] = {"time": int(clock.now - D), "reason": "x", "sha256": "0" * 64}
    lst._save_state(state)
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/8"])
    lst.update(["tor"])
    refused = lst.state()["tor"]["refused"]
    assert refused["age"] == 0 and refused["legacy"] is True and refused["since"] == int(clock.now)
    clock.days(2)
    lst.update(["tor"])
    assert lst.state()["tor"]["refused"]["since"] == refused["since"]  # held since the migration


@pytest.mark.parametrize("damage", ["missing", "changed"])
def test_a_hold_is_shown_and_accepted_only_with_its_held_list(tor, capsys, damage):
    lst, serve, _clock = tor
    serve([*BASE, "25.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]
    assert lst.summary()["tor"]["refused"]["sha256"]
    if damage == "missing":
        os.remove(lst.refused_path("tor"))
    else:
        with open(lst.refused_path("tor"), "a") as f:
            f.write("26.0.0.0/8\n")
    shown = lst.summary()["tor"]
    assert "refused" not in shown and "nothing to accept" in shown["stale_hold"]
    result = accept(lst, "tor")["tor"]
    assert "nothing is held to accept any more" in result["error"] and v4_added(lst) == 0
    assert lst.state()["tor"]["refused"]["age"] == 0  # the record still freezes the age
    assert lst.update(["tor"])["tor"]["held"]  # the next download writes the held list again
    assert lst.summary()["tor"]["refused"]["sha256"]


class Killed(BaseException):
    pass


def boom(*args):
    raise Killed


@pytest.mark.parametrize("recorded", [True, False])
@pytest.mark.parametrize("kill_at", ["_add_snapshot", "_save_state"])
def test_an_update_interrupted_between_the_list_and_its_state_is_recorded(tor, recorded, kill_at):
    """The list in use is written first, its state entry after: an interruption in between leaves a list that passed
    every check without its entry - status and the next round record it (no list in use without its record, and the
    hold it replaced is over). `recorded` False: a state from before 0.1.6 (no SHA-256 of the list in use yet)."""
    lst, serve, clock = tor
    clock.days(1)
    serve([*BASE, "25.0.0.0/8"])
    assert lst.update(["tor"])["tor"]["held"]
    if not recorded:
        state = lst.state()
        del state["tor"]["sha256"]
        lst._save_state(state)
    clock.days(1)
    serve([*BASE, "203.0.99.0/24"])  # a normal update: applied, then the process dies before the state is saved
    real = getattr(lst, kill_at)

    def dies_after_the_list(*args, **kwargs):  # the backfill of the SHA-256 (recorded False) is saved; not the rest
        if "203.0.99.0/24" in (lst.text("tor") or ""):
            raise Killed
        real(*args, **kwargs)

    setattr(lst, kill_at, dies_after_the_list)  # _add_snapshot: the new copy is missing too
    with pytest.raises(Killed):
        lst.update(["tor"])
    old = clock.now - 100 * D  # restored from a backup that kept old mtimes: never the file's age
    os.utime(lst.path("tor"), (old, old))
    lst = lists.Lists(os.path.dirname(lst.dir))  # restarted
    assert lst.state()["tor"]["sha256"]
    in_use = lst.text("tor") or ""
    assert "203.0.99.0/24" in in_use and lst.state()["tor"].get("refused")  # the entry is behind the file
    shown = lst.summary()["tor"]  # status reads it as the files show it
    assert "refused" not in shown and shown["sha256"] == hashlib.sha256(in_use.encode()).hexdigest()
    assert lst.held_text("tor") is None  # monitor mode does not use the hold the update ended
    assert "nothing is held" in accept(lst, "tor")["tor"]["error"]  # (this round recorded it first)
    assert lst.state()["tor"]["updated"] == int(clock.now)  # confirmed now: the strict limits
    assert lst._snapshots("tor")[-1][0] == int(clock.now)
    assert lst.update(["tor"])["tor"]["updated"] is False  # the next round records it; the download is identical
    item = lst.state()["tor"]
    assert "refused" not in item and item["sha256"] == hashlib.sha256(in_use.encode()).hexdigest()
    assert not os.path.exists(lst.refused_path("tor"))
    assert (lst._snapshot_text(lst._snapshots("tor")[-1][1]) or "") == in_use  # its accepted copy too


def test_a_hold_interrupted_before_its_held_list_keeps_the_hold(tor):
    """A hold's record is saved first, its held list after: an interruption in between keeps the record (the age
    stays frozen, nothing is lost), nothing is shown as held and nothing can be accepted until the next download."""
    lst, serve, clock = tor
    clock.days(1)
    serve([*BASE, "25.0.0.0/8"])
    lst._write_held = boom
    with pytest.raises(Killed):
        lst.update(["tor"])
    lst = lists.Lists(os.path.dirname(lst.dir))  # restarted
    refused = lst.state()["tor"]["refused"]
    assert refused["sha256"] and not os.path.exists(lst.refused_path("tor"))
    assert "refused" not in lst.summary()["tor"] and "nothing is held" in accept(lst, "tor")["tor"]["error"]
    clock.days(40)
    again = lst.update(["tor"])["tor"]
    assert again["held"] and lst.state()["tor"]["refused"]["since"] == refused["since"]  # the same hold
    assert lst.summary()["tor"]["refused"]["sha256"] == refused["sha256"] and v4_added(lst) == 0


def test_the_state_is_saved_after_each_list(tor, monkeypatch):
    lst, serve, clock = tor
    clock.days(1)
    serve([*BASE, "203.0.99.0/24"])
    saved = []
    real = lst._save_state
    monkeypatch.setattr(lst, "_save_state", lambda state: saved.append(json.loads(json.dumps(state))) or real(state))
    lst.update(["tor", "vpn"])
    assert len(saved) == 2 and saved[0]["tor"]["updated"] == int(clock.now) and "vpn" not in saved[0]


def test_snapshots_are_never_overwritten(tor):
    lst, _serve, clock = tor
    when = int(clock.now)
    first = lst._snapshots("tor")
    assert [os.path.basename(p) for _t, p in first] == [f"{when}.txt.gz"]  # BASE, applied by the fixture
    for _ in range(3):
        lst._add_snapshot("tor", "198.51.102.0\n", when)
    names = [os.path.basename(p) for _t, p in lst._snapshots("tor")]
    assert names == [f"{when}.txt.gz", *(f"{when}-{n}.txt.gz" for n in (1, 2, 3))]
    assert (lst._snapshot_text(first[0][1]) or "").split() == lists.merge(BASE)  # the first copy is unchanged


def test_the_upgrade_seed_is_named_from_its_confirmation_time(tor):
    lst, serve, clock = tor
    shutil.rmtree(lst._history_dir("tor"))  # as installed by 0.1.3
    updated = lst.state()["tor"]["updated"]
    clock.days(3)
    serve([*BASE, "203.0.99.0/24"])
    assert lst.update(["tor"])["tor"]["updated"]
    (seed_time, seed), (new_time, _new) = lst._snapshots("tor")
    assert seed_time == updated and new_time == int(clock.now)
    assert lst._confirmed("tor")[lst._stem(seed)] == updated


# fixes #77 / #69: one deadline for the whole download, the real http_get against a local server
class SlowHeaders(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
            for _ in range(50):  # one header byte every 0.2 s: each read is quick, the whole answer is not
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.2)
        except OSError:
            pass

    def log_message(self, *args):
        pass


@pytest.fixture
def slow_server():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowHeaders)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_a_download_has_one_deadline_for_the_whole_request(slow_server):
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        REAL_HTTP_GET(slow_server + "/list", timeout=1.0)
    assert time.monotonic() - started < 2.5  # 50 x 0.2 s = 10 s without it


def test_the_deadline_covers_the_dns_lookup(monkeypatch):
    def slow_dns(*args, **kwargs):
        time.sleep(3)
        raise OSError("no DNS in tests")

    monkeypatch.setattr(socket, "getaddrinfo", slow_dns)
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        REAL_HTTP_GET("https://lists.example.invalid/x", timeout=0.5)
    assert time.monotonic() - started < 2


def test_a_list_download_past_the_deadline_is_a_network_failure(settings, slow_server, monkeypatch):
    monkeypatch.setattr(lists, "http_get", REAL_HTTP_GET)
    monkeypatch.setattr(lists, "DOWNLOAD_DEADLINE", 1.0)
    monkeypatch.setitem(lists.ANON_SOURCES["tor"], "urls", [slow_server + "/tor"])
    lst = lists.Lists(settings.data_dir)
    started = time.monotonic()
    result = lst.update(["tor"])["tor"]
    assert "timed out after 1 s" in result["error"] and time.monotonic() - started < 2.5
    assert "not_aged" not in lst.state()["tor"]


@pytest.mark.parametrize("damage", [float("inf"), float("nan")])
def test_a_non_finite_not_aged_neither_crashes_nor_widens(tor, damage):
    lst, serve, clock = tor
    state = lst.state()
    state["tor"]["not_aged"] = damage
    lst._save_state(state)  # json writes Infinity / NaN, and reads them back
    clock.days(60)
    serve(BASE[:10])  # a list failing the checks: the accounting runs
    assert "only 10 entries" in lst.update(["tor"])["tor"]["error"]
    serve([*BASE, "25.0.0.0/8", "28.0.0.0/9"])
    assert "for a list in use 1 day old" in lst.update(["tor"])["tor"]["error"]


# ---------------------------------------------------------------- 0.1.6: country database checks per country in use
def rows(code: str, octet: int, n: int, eol: str = "\n") -> str:
    """`n` consecutive /24 rows of `code` from <octet>.0.0.0."""
    return "".join(f"{octet}.{i // 256}.{i % 256}.0,{octet}.{i // 256}.{i % 256}.255,{code}{eol}" for i in range(n))


FILLER = rows("US", 20, 4000)  # a large country no rule uses (1,024,000 addresses)
GB = ({"GB"}, set())  # GB on an allow-only rule
GB_BLOCKED = (set(), {"GB"})


@pytest.fixture
def geo(settings, monkeypatch):
    """(Lists, run(csv, watch, days=1), clock): run serves `csv` as a new user-country version `days` later."""
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    clock = Clock(monkeypatch)
    served = {"csv": "", "v6": ""}

    def fake(url, method="GET", timeout=0):
        headers = {"Last-Modified": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(clock.now))}
        if method == "HEAD":
            return b"", headers
        body = served["v6" if "ipv6" in url else "csv"].encode()
        return (gzip.compress(body) if "dbip" in url else body), headers

    monkeypatch.setattr(lists, "http_get", fake)
    lst = lists.Lists(settings.data_dir)

    def run(csv, watch=(set(), set()), days=1.0, source="user", v6=""):
        clock.days(days)
        served["csv"], served["v6"] = csv, v6
        return lst.update(["geo"], geo_source=source, geo_watch=watch)["geo"]

    return lst, run, clock


def gb_addresses(lst) -> int:
    return lists._size(lists._intervals(lst.geo_nets("GB"), 4))


def test_geo_first_download_and_a_source_switch_are_never_held(geo):
    lst, run, _clock = geo
    assert run(FILLER + rows("GB", 81, 2000), GB)["updated"]
    assert len(lst._snapshots("geo")) == 1  # the first copy for the 30-day budget
    assert run(FILLER + rows("GB", 81, 100), GB, source="dbip")["updated"]  # another source: not compared
    assert lst.state()["geo"]["source"] == "dbip" and gb_addresses(lst) == 100 * 256
    assert len(lst._snapshots("geo")) == 1  # a new baseline: the history starts again


def test_geo_a_country_on_an_allow_rule_losing_much_is_held(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000), GB)
    assert run(FILLER + rows("GB", 81, 1900), GB)["updated"]  # -5%: normal
    held = FILLER + rows("GB", 81, 1500)
    result = run(held, GB)  # -21%
    held += "\n"  # the download: the IPv4 and the (here empty) IPv6 file
    assert result.get("held")
    assert "GB (on an allow-only rule) loses 102,400 IPv4 addresses (21% of its IPv4)" in result["error"]
    refused = lst.state()["geo"]["refused"]
    assert refused["sha256"] == hashlib.sha256(held.encode()).hexdigest() and refused["version"]
    assert gb_addresses(lst) == 1900 * 256  # the database in use is kept
    with open(lst.refused_path("geo"), newline="") as f:
        assert f.read() == held  # kept for review
    assert lst.summary()["geo"]["refused"]["problem"].startswith("GB (on an allow-only rule)")
    assert run(held[:-1], (set(), set()))["updated"]  # GB no longer in use: applied, the hold ends
    assert "refused" not in lst.state()["geo"] and not os.path.exists(lst.refused_path("geo"))


def test_geo_small_countries_need_an_absolute_change_too(geo):
    _lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 100), GB)
    assert run(FILLER + rows("GB", 81, 60), GB)["updated"]  # -40%, but only 10,240 addresses


def test_geo_a_blocked_country_gaining_much_is_held_and_accept_builds_the_held_download(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 1000), GB_BLOCKED)
    held = FILLER + rows("GB", 81, 1300, eol="\r\n")  # CRLF: the held file round-trips exactly
    assert "GB (on a block rule) gains 76,800" in run(held, GB_BLOCKED)["error"]
    sha = lst.state()["geo"]["refused"]["sha256"]
    assert lst.summary()["geo"]["refused"]["sha256"] == sha
    wrong = lst.update(["geo"], accept_large_change=True, expected_sha256={"geo": "ab" * 32})["geo"]
    assert "changed since you reviewed it" in wrong["error"] and gb_addresses(lst) == 1000 * 256
    result = accept(lst, "geo", geo_source="user")["geo"]  # builds geo.refused.txt: nothing is downloaded
    assert result["updated"] and result["note"] == f"accepted sha256 {sha}" and gb_addresses(lst) == 1300 * 256
    assert "refused" not in lst.state()["geo"] and not os.path.exists(lst.refused_path("geo"))
    assert len(lst._snapshots("geo")) == 1  # the 30-day budget starts again from the accepted database


def test_geo_accept_refused_for_a_changed_held_file_or_another_source(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 1000), GB_BLOCKED)
    run(FILLER + rows("GB", 81, 1300), GB_BLOCKED)
    assert "held" in lst.state()["geo"]["refused"]["reason"]
    assert "the country database source was switched" in accept(lst, "geo", geo_source="dbip")["geo"]["error"]
    with open(lst.refused_path("geo"), "a") as f:
        f.write("1.0.0.0,1.255.255.255,GB\n")
    assert "nothing is held to accept any more" in accept(lst, "geo", geo_source="user")["geo"]["error"]
    assert gb_addresses(lst) == 1000 * 256


def test_geo_a_slow_shift_is_held_by_the_30_day_budget(geo):
    _lst, run, _clock = geo
    n = 2000
    run(FILLER + rows("GB", 81, n), GB)
    held_on = 0
    for day in range(1, 11):
        n = int(n * 0.91)  # just under 10% a day: never held by the per-update rule
        result = run(FILLER + rows("GB", 81, n), GB)
        if result.get("held"):
            held_on = day
            break
    assert "compared with 30 days ago" in result["error"] and 0 < held_on <= 3


def test_geo_a_large_blocked_country_cannot_gain_a_slash8_at_once(geo):
    _lst, run, _clock = geo
    big = "36.0.0.0,39.255.255.255,CN\n40.0.0.0,43.255.255.255,CN\n44.0.0.0,47.255.255.255,CN\n"  # 12 /8s
    run(FILLER + big, (set(), {"CN"}))
    result = run(FILLER + big + "50.0.0.0,50.255.255.255,CN\n", (set(), {"CN"}))  # +1 /8: 8%, but a /8
    assert "CN (on a block rule) gains 16,777,216 IPv4 addresses (8% of its IPv4)" in result["error"]


def test_geo_an_equal_size_swap_between_countries_is_counted_16(geo):
    lst, run, _clock = geo
    filler = rows("US", 20, 16000)  # 4M addresses: the swap below moves 3.7% of all IPv4
    before = filler + rows("GB", 81, 300) + rows("RU", 82, 300)
    swapped = filler + rows("RU", 81, 300) + rows("GB", 82, 300)
    run(before, GB)
    old = lists._geo_nets(os.path.join(lst.geo_dir, "cc"))
    new = {4: {**old[4], "GB": old[4]["RU"], "RU": old[4]["GB"]}, 6: old[6]}
    assert lists._countries_moved(old[4], new[4]) == (153600, 4249600)  # counted range by range, not from the totals
    result = run(swapped, ({"GB"}, {"RU"}))
    assert "GB (on an allow-only rule) loses 76,800 IPv4 addresses (100% of its IPv4)" in result["error"]
    assert "RU (on a block rule) loses 76,800" in lists.geo_problem(old, new, (set(), {"RU"}), old)
    assert lists.geo_problem(old, new, (set(), set()), old) == ""  # unused countries: under the 10% / 5% limits


def test_geo_a_country_added_to_a_rule_is_checked_against_30_days_ago(geo):
    """A country no rule used lost 30% (applied, nothing watched it). Once a rule uses it, the 30-day budget sees that
    change: the next update is held, until the copy from before the change is more than 30 days old (or an
    accept)."""
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000))
    assert run(FILLER + rows("GB", 81, 1400))["updated"]  # GB not in use: applied
    now = FILLER + rows("GB", 81, 1401)
    assert "GB (on an allow-only rule) loses" in run(now, GB)["error"]  # (30%, compared with 30 days ago)
    assert "compared with 30 days ago" in lst.state()["geo"]["refused"]["problem"]
    assert run(now, GB, days=7).get("held")  # a copy of the database in use is kept (weekly), also while held
    assert run(now, GB, days=24).get("held")  # that copy is not 30 days old yet
    assert run(now, GB, days=7)["updated"]  # now it is: the update applies by itself
    assert gb_addresses(lst) == 1401 * 256


def test_geo_the_weekly_copy_is_the_database_installed(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000), GB)
    run(FILLER + rows("GB", 81, 1990), GB, days=8)
    snapshots = lst._snapshots("geo")
    assert len(snapshots) == 2
    last = (81 << 24) + 1990 * 256 - 1
    assert f"GB 4 {81 << 24:x} {last:x}\n" in (lst._snapshot_text(snapshots[-1][1]) or "")


def test_geo_a_failed_newer_dbip_month_keeps_the_hold(settings, monkeypatch):
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    lst = lists.Lists(settings.data_dir)
    newest, previous = lst._months()[:2]
    served: dict = {previous: FILLER + rows("GB", 81, 1000)}

    def fake(url, method="GET", timeout=0):
        for month, csv in served.items():
            if month in url:
                if isinstance(csv, Exception):
                    raise csv
                return gzip.compress(csv.encode()), {}
        raise OSError("not published yet")

    monkeypatch.setattr(lists, "http_get", fake)

    def update():
        return lst.update(["geo"], geo_source="dbip", geo_watch=GB_BLOCKED)["geo"]

    assert update()["version"] == previous  # the newest month is not there yet
    served[newest] = FILLER + rows("GB", 81, 1400)  # +40% (DB-IP: more than 30%)
    assert update().get("held")
    served[newest] = OSError("network down")
    result = update()  # back at the month in use only because the newest failed: still held
    assert result["updated"] is False and result["newer_failed"] is True
    assert lst.state()["geo"]["refused"]["version"] == newest and lst.summary()["geo"]["refused"]
    assert os.path.exists(lst.refused_path("geo"))


def test_geo_status_does_not_hash_an_unchanged_held_file(geo, monkeypatch):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 1000), GB_BLOCKED)
    run(FILLER + rows("GB", 81, 1300), GB_BLOCKED)
    calls = []
    real = lists._sha256

    def counting(text):
        calls.append(len(text))
        return real(text)

    monkeypatch.setattr(lists, "_sha256", counting)
    assert lst.summary()["geo"]["refused"]
    hashed = len(calls)
    assert lst.summary()["geo"]["refused"] and len(calls) == hashed  # unchanged: not hashed again
    with open(lst.refused_path("geo"), "a") as f:
        f.write("x")
    assert "stale_hold" in lst.summary()["geo"]  # changed: hashed again, and it no longer matches


def test_geo_a_blocked_country_dropped_from_the_database_is_held(geo):
    _lst, run, _clock = geo
    big = "36.0.0.0,39.255.255.255,CN\n40.0.0.0,43.255.255.255,CN\n44.0.0.0,47.255.255.255,CN\n"
    run(FILLER + big, (set(), {"CN"}))
    result = run(FILLER, (set(), {"CN"}))  # every CN row dropped
    assert "CN (on a block rule) loses 201,326,592 IPv4 addresses (100% of its IPv4)" in result["error"]


def test_geo_ranges_added_to_an_allowed_country_are_held_wherever_they_come_from(geo):
    _lst, run, _clock = geo
    us = rows("US", 30, 1000)
    run(FILLER + us + rows("GB", 81, 1000), GB)
    assert run(FILLER + rows("GB", 81, 1000), GB)["updated"]  # US ranges deleted: GB unchanged
    readded = run(FILLER + rows("GB", 81, 1000) + rows("GB", 30, 1000), GB)  # the next day: added to GB
    assert "GB (on an allow-only rule) gains 256,000 IPv4 addresses (100% of its IPv4)" in readded["error"]
    overlapping = FILLER + us + rows("GB", 81, 1000) + rows("GB", 30, 1000)  # kept in US and added to GB
    assert "GB (on an allow-only rule) gains 256,000" in run(overlapping, GB)["error"]


def test_geo_a_direct_move_into_an_allowed_country_is_held(geo):
    _lst, run, _clock = geo
    run(FILLER + rows("US", 30, 300) + rows("GB", 81, 1000), GB)
    moved = run(FILLER + rows("GB", 30, 300) + rows("GB", 81, 1000), GB)  # 5.7% of all IPv4
    assert "GB (on an allow-only rule) gains 76,800 IPv4 addresses (30% of its IPv4)" in moved["error"]


def test_geo_a_watched_country_without_addresses_gets_only_the_floor(geo):
    _lst, run, _clock = geo
    run(FILLER, (set(), {"GB"}))  # no GB yet
    assert run(FILLER + rows("GB", 81, 255), (set(), {"GB"}))["updated"]  # under a /16: applies
    result = run(FILLER + rows("GB", 81, 256), (set(), {"GB"}))  # a /16
    expected = "GB (on a block rule) gains 65,536 IPv4 addresses (it had no IPv4, compared with 30 days ago)"
    assert expected in result["error"]


def test_geo_ipv6_is_checked_per_country_too(geo):
    _lst, run, _clock = geo
    v6 = "2a0f:db8::,2a0f:db8:ffff:ffff:ffff:ffff:ffff:ffff,GB\n2a10::,2a10:0:ffff:ffff:ffff:ffff:ffff:ffff,US\n"
    run(FILLER, GB_BLOCKED, v6=v6)
    small = v6 + "2a0f:db9::,2a0f:db9:0:ffff:ffff:ffff:ffff:ffff,GB\n"  # a /48 more: under the /32 floor
    assert run(FILLER, GB_BLOCKED, v6=small)["updated"]
    moved = small.replace(",US", ",GB")  # the US /32 moves to GB
    assert "GB (on a block rule) gains /32 of IPv6 (100% of its IPv6)" in run(FILLER, GB_BLOCKED, v6=moved)["error"]
    gone = small.replace(",GB", ",US")
    assert "GB (on a block rule) loses" in run(FILLER, GB_BLOCKED, v6=gone)["error"]


def test_geo_a_damaged_history_holds(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000), GB)
    for _when, path in lst._snapshots("geo"):
        with open(path, "wb") as f:
            f.write(b"not gzip")
    assert "are missing or not readable (the 30-day budget)" in run(FILLER + rows("GB", 81, 1999), GB)["error"]


def test_geo_a_lost_history_holds_but_an_install_from_before_0_1_6_starts_one(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000), GB)
    shutil.rmtree(lst._history_dir("geo"))
    lost = run(FILLER + rows("GB", 81, 1999), GB)
    assert "are missing or not readable (the 30-day budget)" in lost["error"]
    assert "ranges instead of" in run(rows("US", 20, 2000), GB, days=8)["error"]  # held by the ranges check ...
    assert not lst._snapshots("geo")  # ... keeps no copy either
    assert "missing or not readable" in run(FILLER + rows("GB", 81, 1999), GB, days=8)["error"]  # no new copy meanwhile
    state = lst.state()
    del state["geo"]["history"]  # as written by 0.1.5: no copies yet
    del state["geo"]["refused"]
    lst._save_state(state)
    assert run(FILLER + rows("GB", 81, 1999), GB)["updated"]  # the database in use becomes the first copy
    assert len(lst._snapshots("geo")) == 1


def test_geo_an_install_from_before_0_1_6_records_its_history_also_when_the_round_holds(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000), GB)
    shutil.rmtree(lst._history_dir("geo"))
    state = lst.state()
    del state["geo"]["history"]  # as written by 0.1.5: no copies yet
    lst._save_state(state)
    assert "GB (on an allow-only rule) loses" in run(FILLER + rows("GB", 81, 1000), GB)["error"]  # held ...
    assert len(lst._snapshots("geo")) == 1 and lst.state()["geo"]["history"]  # ... with its first copy recorded
    shutil.rmtree(lst._history_dir("geo"))
    assert "missing or not readable" in run(FILLER + rows("GB", 81, 1999), GB)["error"]  # a lost copy holds


def test_geo_db_ip_limits(geo, monkeypatch):
    lst, run, _clock = geo
    month = iter(["2026-10", "2026-11", "2026-12"])
    monkeypatch.setattr(lst, "_months", lambda: [next(month)])  # one new release per round
    v6 = "2a0f:db8::,2a0f:db8:ffff:ffff:ffff:ffff:ffff:ffff,GB\n2a10::,2a10:0:ffff:ffff:ffff:ffff:ffff:ffff,US\n"
    run(FILLER + rows("GB", 81, 2000), GB, source="dbip", v6=v6)
    # GB loses 25% of its IPv4 (128,000: over the /16 floor, held with user-country's 10%) and doubles its IPv6
    assert run(FILLER + rows("GB", 81, 1500), GB, source="dbip", v6=v6.replace(",US", ",GB"))["updated"]
    held = run(FILLER + rows("GB", 81, 1000), GB, source="dbip")["error"]
    assert "GB (on an allow-only rule) loses 128,000 IPv4 addresses (33% of its IPv4)" in held


def test_geo_a_lost_history_holds_but_a_source_switch_starts_one(geo, monkeypatch):
    lst, run, _clock = geo
    monkeypatch.setattr(lst, "_months", lambda: ["2026-12"])
    run(FILLER + rows("GB", 81, 2000), GB)
    shutil.rmtree(lst._history_dir("geo"))
    assert "missing or not readable" in run(FILLER + rows("GB", 81, 1999), GB)["error"]
    assert run(FILLER + rows("GB", 81, 1999), GB, source="dbip")["updated"]  # a new baseline
    assert len(lst._snapshots("geo")) == 1


def test_geo_a_hold_from_0_1_5_is_shown_as_stale(geo):
    lst, run, _clock = geo
    run(FILLER + rows("GB", 81, 2000), GB)
    state = lst.state()
    state["geo"]["refused"] = {"time": 1, "since": 1, "reason": "x", "sha256": "2026-12-10"}  # its version, no file
    lst._save_state(state)
    summary = lst.summary()["geo"]
    assert "refused" not in summary and "nothing to accept" in summary["stale_hold"]
    result = lst.update(["geo"], accept_large_change=True, expected_sha256={"geo": "2026-12-10"})["geo"]
    assert "nothing is held to accept any more" in result["error"]


def test_watched_countries_are_the_union_of_every_rule():
    from openwaf import config, countries

    cfg = config.loads(
        "countries:\n"
        "  mode: block\n"
        "  list: [CN]\n"
        "  sites:\n"
        "    a.example.com: {setting: own, own_mode: allow, own_list: [GB, CN]}\n"
        "    b.example.com: {setting: changes, base_mode: block, add: [RU]}\n"
        '    c.example.com: {setting: "off"}\n'
    )
    assert countries.watched(cfg) == ({"GB", "CN"}, {"CN", "RU"})
    assert countries.watched(config.Config()) == (set(), set())
