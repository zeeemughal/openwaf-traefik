# SPDX-License-Identifier: Apache-2.0
import gzip
import hashlib
import json
import os
import time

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
    return (
        "\n".join(f"203.0.113.{i % 250}" if i < 250 else f"198.51.100.{i % 250}" for i in range(n))
        + "\n# comment\nbad\n"
    )


def test_parse_and_merge():
    assert lists.parse("lines", "192.0.2.1 # x\n\nnope\n192.0.2.1\n2001:db8::/32") == [
        "192.0.2.1",
        "2001:db8::/32",
    ]
    j = json.dumps({"prefixes": [{"ipv4Prefix": "198.51.100.64/27"}, {"ipv6Prefix": "2001:db8:4801:10::/64"}]})
    assert lists.parse("google_json", j) == ["198.51.100.64/27", "2001:db8:4801:10::/64"]
    assert lists.parse("first_csv_column", "203.0.113.32/27,GB,GB-EN,London,\n") == ["203.0.113.32/27"]
    assert lists.merge(["192.0.2.0/25", "192.0.2.128/25", "192.0.2.5", "2001:db8::/33", "2001:db8:8000::/33"]) == [
        "192.0.2.0/24",
        "2001:db8::/32",
    ]


def test_update_anon_and_keep_old_on_failure(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"192.0.2.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["tor"])
    assert r["tor"]["updated"] and lst.text("tor").startswith("192.0.2.1\n")
    responses["torbulkexitlist"] = "192.0.2.1\n"  # implausibly small -> keep the list in use
    r = lst.update(["tor"])
    assert "error" in r["tor"] and "keeping the previous list" in r["tor"]["error"]
    assert lst.text("tor").count("\n") > 1
    responses["torbulkexitlist"] = OSError("network down")
    assert "network down" in lst.update(["tor"])["tor"]["error"]
    assert lst.summary()["tor"]["available"]


def user_csv(v):
    """Documentation ranges split into /28 rows: 192.0.2.0/24 and 203.0.113.0/24 = GB, 198.51.100.0/24 = RU."""
    if v == 4:
        rows = [
            f"{net}.{i * 16},{net}.{i * 16 + 15},{cc}"
            for net, cc in (("192.0.2", "GB"), ("198.51.100", "RU"), ("203.0.113", "GB"))
            for i in range(16)
        ]
        return "\n".join(rows) + "\n192.0.2.1,bad,ZZ\n"
    return "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,GB\n"


def test_geo_user_country_build_and_lookup(settings, net, monkeypatch):
    responses, calls = net
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    lst = lists.Lists(settings.data_dir)
    r = lst.update(["geo"], geo_source="user")
    assert r["geo"]["updated"] and r["geo"]["version"] == "2026-12-09"
    # 16 /28 rows per network are merged back into one /24 per country file
    assert lst.geo_nets("GB") == ["192.0.2.0/24", "203.0.113.0/24", "2001:db8::/32"]
    assert lst.lookup("192.0.2.77") == "GB" and lst.lookup("198.51.100.5") == "RU" and lst.lookup("10.0.0.1") == "LAN"
    assert lst.lookup("2001:db8::1") == "GB" and lst.lookup("bogus") == ""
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
    ok = ["1.0.0.0/8", "203.0.113.7", "2001:db8::/20", "2a00:1450::/32"]
    assert lists.sane(ok) == (ok, [])


def test_update_anon_drops_and_logs_bad_entries(settings, net, caplog):
    responses, _ = net
    good = "\n".join(f"198.51.100.{i}" for i in range(1, 200))
    responses["torbulkexitlist"] = good + "\n0.0.0.0/0\n10.0.0.0/8\n172.17.0.0/16\n"
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]
    text = lst.text("tor")
    assert text and "0.0.0.0" not in text and "10.0.0.0" not in text and "172.17" not in text
    assert "tor: 3 entries rejected" in caplog.text and "0.0.0.0/0" in caplog.text


def test_exemption_lists_are_checked_too(settings, net):
    """crawlers / relay exempt their networks from the VPN / datacenter rules: a wide entry would exempt everyone."""
    responses, _ = net
    prefixes = [{"ipv4Prefix": f"203.0.113.{i}/32"} for i in range(20)] + [{"ipv4Prefix": "0.0.0.0/1"}]
    responses["googlebot.json"] = json.dumps({"prefixes": prefixes})
    responses["bingbot.json"] = json.dumps({"prefixes": []})
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["crawlers"])["crawlers"]["updated"]
    assert "0.0.0.0" not in (lst.text("crawlers") or "")


def test_update_anon_refuses_a_list_that_changes_too_much(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.100.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]  # the first download has nothing to compare with
    responses["torbulkexitlist"] = "\n".join(f"198.51.100.{i}" for i in range(1, 180))  # 20 of 199 gone: normal
    assert lst.update(["tor"])["tor"]["updated"]
    before = lst.text("tor")
    responses["torbulkexitlist"] = "\n".join(f"203.0.113.{i}" for i in range(1, 200))  # a different list
    result = lst.update(["tor"])["tor"]
    assert "update held" in result["error"] and "--accept-large-change tor" in result["error"]
    assert lst.text("tor") == before  # the list in use is kept
    assert lst.update(["tor"], accept_large_change=True)["tor"]["updated"]  # an admin can accept it
    assert (lst.text("tor") or "").startswith("203.0.113.")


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
    old = ["198.51.100.0/24", "2001:db8::/32"]
    assert not lists.too_different(old, ["198.51.100.0/25", "198.51.100.128/25", "2001:db8::/32"])  # same coverage
    assert not lists.too_different(old, ["198.51.100.0/25", "198.51.100.128/26", "2001:db8::/32"])  # 25% gone
    assert lists.too_different(old, ["198.51.100.0/26", "2001:db8::/32"])  # 75% gone
    assert not lists.too_different(old, ["198.51.100.0/24", "198.51.101.0/24", "2001:db8::/32"])  # +256: small
    assert lists.too_different(old, ["198.51.100.0/24"])  # every IPv6 address gone
    assert not lists.too_different([], ["0.0.0.0/0"])  # nothing to compare with (sane() handles width)


# review of #13, M3 / M4
def test_change_problem_counts_entries_addresses_and_new_versions():
    old = [f"198.51.100.{i}" for i in range(1, 101)] + ["203.0.0.0/16"]
    # bypass by weight (before): keep the big prefix, swap every small entry
    swapped = [f"192.0.2.{i}" for i in range(1, 101)] + ["203.0.0.0/16"]
    assert "new entries" in lists.change_problem(old, swapped)
    # bypass by version (before): an IPv4-only list gains a huge IPv6 range
    assert "IPv6: added /16" in lists.change_problem(old, [*old, "2a00::/16"])
    # added address space is capped absolutely (here: a /7 worth of new /16s)
    wide = [*old, *(f"{n}.0.0.0/8" for n in (11, 12))]
    assert "IPv4: added 2 x /8" in lists.change_problem(old, wide)
    # the false refusal (before): 1000 IPv6 /64s plus one new /44 is a normal update
    v6 = [f"2001:db8:{i:x}::/64" for i in range(1000)]
    assert lists.change_problem(v6, [*v6, "2001:db8:f000::/44"]) == ""
    assert lists.change_problem(old, old[10:]) == ""  # a few removed: fine
    assert "removed" in lists.change_problem(old, old[:20])
    assert lists.change_problem([], ["203.0.113.0/24"]) == ""  # the first download


def test_entries_that_merge_into_a_too_wide_range_refuse_the_update(settings, net):
    """sane() checks every entry before merging; two adjacent /8s merge into a /7, wider than MIN_PREFIX."""
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(["12.0.0.0/8", "13.0.0.0/8", *(f"198.51.100.{i}" for i in range(1, 200))])
    lst = lists.Lists(settings.data_dir)
    result = lst.update(["tor"])["tor"]
    assert "too wide ranges (12.0.0.0/7)" in result["error"] and lst.text("tor") is None


def test_accepting_a_large_change_is_separate_from_downloading_again(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.100.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]
    responses["torbulkexitlist"] = "\n".join(f"203.0.113.{i}" for i in range(1, 200))
    assert "--accept-large-change tor" in lst.update(["tor"], force=True)["tor"]["error"]  # force: no bypass
    assert lst.state()["tor"]["refused"]["reason"].startswith("tor: update held - ")
    assert lst.update(["tor"], accept_large_change=True)["tor"]["updated"]
    assert "refused" not in lst.state()["tor"]  # applied: the refusal is gone


# review of #13 (2), N3: the added space is relative to the list - an exemption list cannot grow by a /8 at once
def test_added_space_is_relative_to_the_list():
    crawlers = [f"66.249.{i}.0/27" for i in range(80)]  # ~2.5k addresses, like the real crawler list
    assert "IPv4: added 2 x /12, more than the limit of /16" in lists.change_problem(
        crawlers, [*crawlers, *(f"{n}.0.0.0/12" for n in (11, 12))]
    )
    assert lists.change_problem(crawlers, [*crawlers, "203.0.113.0/24"]) == ""  # a little growth: fine (floor /16)
    big = [f"{n}.0.0.0/8" for n in range(11, 41)]  # 30 /8s: half would be 15 /8s, the cap is one /8
    assert lists.added_space_allowed(4, lists._size(lists._intervals(big, 4))) == lists.ADDED_SPACE_CAP[4]


# review of #13 (2), N2: "accept" applies exactly the refused list, and never more than the hard cap
def test_accept_applies_only_the_refused_content(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.100.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["tor"])["tor"]["updated"]
    assert lst.update(["tor"], accept_large_change=True)["tor"]["updated"] is False  # nothing refused: ordinary
    responses["torbulkexitlist"] = "\n".join(f"203.0.113.{i}" for i in range(1, 200))
    lst.update(["tor"])  # refused, kept for review
    refused = lst.state()["tor"]["refused"]
    with open(lst.refused_path("tor")) as f:
        assert f.read().startswith("203.0.113.") and len(refused["sha256"]) == 64
    responses["torbulkexitlist"] = "\n".join(f"192.0.2.{i}" for i in range(1, 200))  # the source changed again
    result = lst.update(["tor"], accept_large_change=True)["tor"]
    assert "changed since it was held" in result["error"] and (lst.text("tor") or "").startswith("198.51.100.")
    assert lst.state()["tor"]["refused"]["sha256"] != refused["sha256"]  # the new content is up for review now
    assert lst.update(["tor"], accept_large_change=True)["tor"]["updated"]  # the reviewed content: applied
    assert (lst.text("tor") or "").startswith("192.0.2.") and not os.path.exists(lst.refused_path("tor"))


def test_accept_keeps_a_hard_space_cap(settings, net):
    responses, _ = net
    responses["torbulkexitlist"] = "\n".join(f"198.51.100.{i}" for i in range(1, 200))
    lst = lists.Lists(settings.data_dir)
    lst.update(["tor"])
    small = [f"198.51.100.{i}" for i in range(1, 200)]
    responses["torbulkexitlist"] = "\n".join([*small, *(f"{n}.0.0.0/8" for n in (20, 22, 24, 26, 28))])
    lst.update(["tor"])  # refused
    result = lst.update(["tor"], accept_large_change=True)["tor"]
    assert "also when accepted" in result["error"] and (lst.text("tor") or "").startswith("198.51.100.1\n")
    assert "20.0.0.0" not in (lst.text("tor") or "")  # the list in use is kept


def test_geo_refuses_countries_swapped(settings, net, monkeypatch):
    responses, _ = net
    monkeypatch.setattr(lists, "MIN_GEO_RANGES", 10)
    responses["user-country-ipv4"] = user_csv(4)
    responses["user-country-ipv6"] = user_csv(6)
    lst = lists.Lists(settings.data_dir)
    assert lst.update(["geo"], geo_source="user")["geo"]["updated"]
    swapped = user_csv(4).replace(",GB", ",XX").replace(",RU", ",GB").replace(",XX", ",RU")  # same ranges, swapped
    with pytest.raises(lists.ChangeRefused, match="changed country") as refused:
        lst.build_geo(swapped, min_ranges=10, previous=49, version="2026-12-10")
    assert refused.value.digest == "2026-12-10" and lst.geo_nets("RU") == ["198.51.100.0/24"]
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
    doubled = [*old, *(f"2001:db8:{i:x}::/48" for i in range(len(old)))]
    assert "new entries, more than half" in lists.change_problem(old, doubled, lists.DAY)
    # a swap: a hosting /8 removed and a broadband /8 added - the net change is zero, the gross added space a /8
    hosting = [*old, "21.0.0.0/8"]  # 21/8 and 25/8: no entries of the real list in them
    swapped = [*old, "25.0.0.0/8"]
    assert "IPv4: added /8" in lists.change_problem(hosting, swapped, lists.DAY)
    # IPv6: four /24s at once (a /22 - eight times the largest day seen) is more than one day of churn
    four = ["3fff:100::/24", "3fff:300::/24", "3fff:500::/24", "3fff:700::/24"]  # documentation space
    assert "IPv6: added 4 x /24, the limit is less than /22" in lists.change_problem(old, [*old, *four], lists.DAY)
    assert lists.change_problem(old, [*old, *four[:3]], lists.DAY) == ""
    # a list that empties out
    assert "removed" in lists.change_problem(old, old[: len(old) // 3], lists.DAY)


def test_readable_space():
    assert lists.describe_space(2**24, 4) == "/8"
    assert lists.describe_space(3 * 2**8, 4) == "3 x /24"
    assert lists.describe_space(2**99 + 2**97, 6, 29) == "~1.2 x /29"
    assert lists.describe_space(300 * 2**80, 6, 48) == "300 x /48"
    assert lists.describe_space(301 * 2**80 + 1, 6, 48) == "~301 x /48"
    change = lists.Change(["198.51.100.0/24", "2001:db8::/32"], ["198.51.100.0/25", "2001:db8::/32", "2001:db9::/32"])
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


def test_stale_baseline_applies(settings, net):
    """The allowance grows with the age of the list in use: weeks of normal churn are not an abnormal change."""
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    weeks = [*old, *(f"3fff:{n:x}00::/24" for n in range(1, 12, 2))]  # six /24s (documentation space)
    assert "IPv6: added 6 x /24" in lists.change_problem(old, weeks, lists.DAY)
    assert "IPv6: added 6 x /24" in lists.change_problem(old, weeks, 21 * lists.DAY)  # x1 for three weeks
    assert lists.change_problem(old, weeks, 35 * lists.DAY) == ""  # x1.67
    serve_list(responses, "datacenter", weeks)
    set_baseline_age(lst, "datacenter", 35)  # the downloads failed for five weeks (no hold): a stale baseline
    assert lst.update(["datacenter"])["datacenter"]["updated"]
    # the age never lifts the hard cap
    assert lists.added_space_allowed(6, 2**120, 10000 * lists.DAY) == lists.HARD_ADDED_SPACE_CAP[6]
    assert lists.added_space_allowed(4, 2**30, 0) == lists.ADDED_SPACE_CAP[4]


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


def test_age_factor_is_calibrated():
    """A list in use that is weeks old (failed or no downloads) is compared with weeks of churn (X4BNet datacenter,
    IPv4: at most 1.11 x /8 in 30 days, 2.15 x /8 in 90)."""
    assert lists.age_factor(lists.DAY) == lists.age_factor(21 * lists.DAY) == 1.0
    for days, seen in ((30, 1.11), (60, 1.80), (90, 2.15)):
        assert lists.space_cap(4, days * lists.DAY) > seen * 2**24
    assert lists.space_cap(4, 1000 * lists.DAY) == lists.HARD_ADDED_SPACE_CAP[4]  # never more than four /8s


def test_a_persistent_abnormal_list_is_never_applied_by_itself(settings, net, monkeypatch):
    """The age clock stops when a hold starts: a held update does not wear the hold down as time passes - only a
    normal download, the source going back, or an admin's accept end it."""
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    serve_list(responses, "datacenter", [*old, "21.0.0.0/8"])
    assert lst.update(["datacenter"])["datacenter"]["held"]
    now = time.time()
    for day in (1, 30, 90, 400):  # the same abnormal list every day for more than a year
        monkeypatch.setattr(lists.time, "time", lambda d=day: now + d * lists.DAY)
        result = lst.update(["datacenter"])["datacenter"]
        assert result["held"] and "for a list in use 1 day old" in result["error"], result
        assert "21.0.0.0" not in (lst.text("datacenter") or "")
    assert lst.update(["datacenter"], accept_large_change=True)["datacenter"]["updated"]  # an admin can
    assert "21.0.0.0/8" in (lst.text("datacenter") or "")


def test_a_held_update_ends_with_a_normal_download_at_the_frozen_allowance(settings, net, monkeypatch):
    responses, _ = net
    lst = lists.Lists(settings.data_dir)
    old = fixture_list("in-use")
    serve_list(responses, "datacenter", old)
    lst.update(["datacenter"])
    serve_list(responses, "datacenter", [*old, "21.0.0.0/8"])
    lst.update(["datacenter"])
    now = time.time()
    monkeypatch.setattr(lists.time, "time", lambda: now + 60 * lists.DAY)
    serve_list(responses, "datacenter", [*old, *(f"3fff:{n:x}00::/24" for n in range(1, 12, 2))])  # 6 x /24
    assert "for a list in use 1 day old" in lst.update(["datacenter"])["datacenter"]["error"]  # frozen: x1
    serve_list(responses, "datacenter", fixture_list("refused"))  # normal against the list in use: applied
    assert lst.update(["datacenter"])["datacenter"]["updated"]
