# SPDX-License-Identifier: Apache-2.0
"""Downloaded IP lists (each installation downloads them; nothing is bundled).

Country database - the user chooses the source (countries.database), there is no automatic fallback:
  user  "user-country" from ip-location-db (https://github.com/sapics/ip-location-db), public domain (PDDL), daily
  dbip  "IP to Country Lite" by DB-IP (https://db-ip.com), CC BY 4.0, monthly

Anonymous networks and exemptions: see ANON_SOURCES.

Every download goes through `http_get` (tests replace it): one deadline for the whole request (DOWNLOAD_DEADLINE).
A failed or implausibly small download keeps the list in use. Ranges are merged (adjacent / overlapping networks
collapsed) to keep Apache's memory and start-up time down.

Downloads are applied without review (daily, by `openwaf serve`), so they are checked first (`sane`): entries that
overlap private, loopback, link-local, multicast or otherwise special address space (Traefik's own network, the
LAN) and implausibly wide prefixes are dropped and logged (also after merging), and an update that changes far more
than normal churn (`change_problem`: more than half of the entries added or removed, more than half of the addresses
removed, or more GROSS address space added than added_space_allowed - calibrated, growing with the age of the list in
use) is held: the list in use is kept, the reason is recorded in the state (`openwaf status`, the UI), and the next
download is checked again - a normal one applies by itself. A category in monitor mode uses a held tor / vpn /
datacenter list (held_text), block mode never does. An admin can apply it: `openwaf lists update
--accept-large-change NAME`. `force` only means "download again".

A new country database from the same source is held (geo_problem) when far more ranges change, or IPv4 addresses
change country, than normal, or a country the rules use changes too much (per update and against the copy in use 30
days ago); the held download is kept in geo.refused.txt. The first download and a switch of the source are not
compared with anything.
"""

from __future__ import annotations

import bisect
import contextlib
import csv
import fcntl
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import logging
import math
import os
import shutil
import sqlite3
import time
import urllib.request
from collections.abc import Iterable, Iterator
from contextlib import closing
from functools import lru_cache
from typing import IO, Any, NoReturn, TypedDict

from .config import Config
from .util import atomic_write, fsync_dir, ip_address, ip_network, list_text_ok, net_str, norm_ip, run_with_deadline

log = logging.getLogger(__name__)

USER_AGENT = "openwaf-traefik"
DOWNLOAD_DEADLINE = 300.0  # seconds for one whole download: DNS, connect, TLS, headers and body (run_with_deadline)
SOCKET_TIMEOUT = 15.0  # each network operation (a connect attempt per address, the TLS handshake, a read)
CHUNK = 65536
DBIP_URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
DBIP_MONTHS_BACK = 3  # try this month and the previous ones (a new month appears a few days late)
UC_URL = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv{}.csv"
X4B = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/{}/{}.txt"
INSERT_BATCH = 50000  # rows per executemany while building the country database
MIN_GEO_RANGES = 100000  # sanity check: a real country database has several hundred thousand ranges
# Never in a downloaded list: special-purpose address space that is not globally reachable (the IANA IPv4 / IPv6
# Special-Purpose Address Registries, RFC 6890) and the transition prefixes that embed IPv4 addresses (6to4, Teredo,
# IPv4-compatible, SIIT). A block / VPN / datacenter rule on one of these would hit Traefik's own network, the LAN or
# loopback; an exemption list containing them would exempt them.
SPECIAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
              "192.0.0.0/29", "192.0.0.8/32", "192.0.0.170/31", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
              "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
              "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
              "100:0:0:1::/64", "2001::/32", "2001:2::/48", "2001:10::/28", "2001:db8::/32", "2002::/16", "3fff::/20",
              "5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8")
]  # fmt: skip
# Shortest prefix accepted per IP version (the real lists: datacenter /8 and /20, countries /7 - legacy US blocks)
MIN_PREFIX = {4: 8, 6: 16}
MIN_GEO_PREFIX = {4: 6, 6: 12}
MAX_CHANGE = 0.5  # share of the entries (added or removed) / addresses (removed) an update may change
MIN_ENTRY_CHANGE = 20  # ... but always this many entries (small lists, e.g. crawlers, change by a few)
# Address space an update may add, per IP version (a new IP version counts as added), counted GROSS: half of the
# list's addresses, at least ADDED_SPACE_FLOOR (small lists such as the crawler / relay exemptions grow a little), and
# always less than the cap of the row of AGE_CAPS for the age of the list in use. An admin-accepted update may add up
# to HARD_ADDED_SPACE_CAP, never more.
ADDED_SPACE_FLOOR = {4: 2**16, 6: 2**84}  # a /16, a /44
DAY = 86400
# Calibrated on the X4BNet datacenter + VPN lists (Dec 2025 - Dec 2026, one download a day; IPv6 changes daily only
# since 2026-10-30, so the IPv6 figures rest on 46 days). Largest gross added space of the datacenter list over
# 1 / 7 / 30 / 37 / 90 days: IPv4 0.92 / 0.95 / 1.11 / 1.27 / 2.15 x /8; IPv6 0.51 / 0.74 / 1.56 / 1.71 x /24.
# A /32 IPv6 cap (0.1.3) held a single provider's /29 allocation. Rows: (age below, caps, multiple of the
# relative part), up to and including that age; the last row has no limit on the age.
AGE_CAPS: tuple[tuple[float, dict[int, int], int], ...] = (
    (7 * DAY, {4: 2**24, 6: 2**105}, 1),  # a list in use up to a week old: a /8, a /23
    (30 * DAY, {4: 2 * 2**24, 6: 2**106}, 2),  # up to a month (failed downloads): two /8s, a /22
    (float("inf"), {4: 3 * 2**24, 6: 2**107}, 3),  # older: three /8s, a /21 - never more however old
)
ADDED_SPACE_CAP = AGE_CAPS[0][1]  # one day of churn
HARD_ADDED_SPACE_CAP = {4: 2**26, 6: 2**108}  # four /8s, a /20
# The rolling budget: an update is also compared with the list that was in use WINDOW_DAYS ago (an accepted copy in
# <lists>/history/<name>/) and may add less than the 30-day row of AGE_CAPS - so a change split over days ("creep")
# adds at most that much a month. For COOLING_DAYS after the last hold, an update is held when the new list contains a
# day's allowance or more of the space held updates added: a held change never comes back whole, but a part just under
# a day's allowance can apply at once (within the budget), the rest only after the cooling-off.
WINDOW_DAYS = 30
BUDGET_SLACK_DAYS = 7  # the copy compared with was last confirmed up to this long before the window (37 days: 1.27)
COOLING_DAYS = 30
HISTORY_DIR = "history"
# Lists whose held update a category in monitor mode uses (it cannot block anyone); never the exemption lists
MONITOR_HELD = ("tor", "vpn", "datacenter")
# Country database (geo_problem). All IPv4 changing country: at most 0.2% in 30 days (user-country), 1.9% in three
# months (DB-IP), measured from per-country totals (OpenWAF for aaPanel).
GEO_MAX_MOVED = 0.10  # share of all IPv4 addresses that change country in one update: held
GEO_MAX_MOVED_30D = 0.05  # ... compared with the database in use 30 days ago
COUNTRY_MIN_CHANGE = {4: 2**16, 6: 2**96}  # a country's change below a /16 / a /32 (a usual ISP allocation): normal


class CountryLimits(TypedDict):
    share: float  # a country a rule uses loses or gains more than this share of an IP version in one update ...
    share_30d: float  # ... or compared with the database in use 30 days ago (and at least COUNTRY_MIN_CHANGE) ...
    cap: dict[int, int]  # ... or this much or more at once ...
    cap_30d: dict[int, int]  # ... or in 30 days, whatever its size: held. IP versions not listed are not checked.


# Per source, replayed on public history (ip-location-db git history and npm), every country in use:
# - user-country, 60 daily updates and 33 30-day windows (October - December 2026): held only VG and SC (IPv4, small
#   offshore registrations that change often) and five small countries once each (IPv6); no large country.
# - DB-IP, 27 monthly releases (August 2024 - December 2026): releases move large parts of countries (GB -27% and CA
#   -26% of their IPv4, the US up to 3.1 /8s in one release). 30% and four /8s hold 5 of the 27 (VG twice, four small
#   countries once); 10% and one /8 held 19 (US 9, CA 10). Its IPv6 moves very large blocks between countries (DE, NL,
#   BE lose 87 - 99% in a month): no share or cap tells that from a wrong release (100% and a /8 still held 23 of
#   27), so DB-IP's IPv6 is checked by the ranges check only. One release a month: the 30-day limits are the same.
COUNTRY_LIMITS: dict[str, CountryLimits] = {
    "user": {"share": 0.10, "share_30d": 0.20, "cap": {4: 2**24, 6: 2**108}, "cap_30d": {4: 2 * 2**24, 6: 2 * 2**108}},
    "dbip": {"share": 0.30, "share_30d": 0.30, "cap": {4: 4 * 2**24}, "cap_30d": {4: 4 * 2**24}},
}
GEO_COPY_EVERY = 7 * DAY  # a copy of the database (every country, IPv4 + IPv6) for the 30-day budget, at most weekly
LOGGED_REJECTS = 10  # rejected entries named in the log (the rest are counted)


class Source(TypedDict):
    title: str
    credit: str
    license: str
    link: str


GEO_SOURCES: dict[str, Source] = {
    "dbip": {"title": "DB-IP Lite (monthly)", "credit": "IP Geolocation by DB-IP", "license": "CC BY 4.0",
             "link": "https://db-ip.com"},
    "user": {"title": "ip-location-db user-country (daily)", "credit": "ip-location-db (user-country)",
             "license": "public domain (PDDL)", "link": "https://github.com/sapics/ip-location-db"},
}  # fmt: skip


class AnonSource(Source):
    urls: list[str]
    parser: str
    min_entries: int


ANON_SOURCES: dict[str, AnonSource] = {
    "tor": {"title": "Tor exit nodes", "credit": "Tor Project", "license": "public",
            "link": "https://check.torproject.org/torbulkexitlist",
            "urls": ["https://check.torproject.org/torbulkexitlist"], "parser": "lines", "min_entries": 100},
    "vpn": {"title": "VPN networks", "credit": "X4BNet lists_vpn", "license": "MIT",
            "link": "https://github.com/X4BNet/lists_vpn",
            "urls": [X4B.format("vpn", "ipv4"), X4B.format("vpn", "ipv6")], "parser": "lines", "min_entries": 1000},
    "datacenter": {"title": "Datacenter / hosting networks", "credit": "X4BNet lists_vpn", "license": "MIT",
                   "link": "https://github.com/X4BNet/lists_vpn",
                   "urls": [X4B.format("datacenter", "ipv4"), X4B.format("datacenter", "ipv6")], "parser": "lines",
                   "min_entries": 5000},
    "crawlers": {"title": "Google and Bing crawlers (exemption)", "credit": "Google, Microsoft",
                 "license": "published IP ranges", "link": "https://developers.google.com/search/apis/ipranges/googlebot.json",
                 "urls": ["https://developers.google.com/search/apis/ipranges/googlebot.json",
                          "https://www.bing.com/toolbox/bingbot.json"], "parser": "google_json", "min_entries": 10},
    "relay": {"title": "Apple iCloud Private Relay (exemption)", "credit": "Apple", "license": "published IP ranges",
              "link": "https://mask-api.icloud.com/egress-ip-ranges.csv",
              "urls": ["https://mask-api.icloud.com/egress-ip-ranges.csv"], "parser": "first_csv_column",
              "min_entries": 10000},
}  # fmt: skip
# Lists whose held update is kept in <name>.refused.txt for review (the country database: its held download)
HELD_LISTS = ("geo", *ANON_SOURCES)


def _download(url: str, method: str, deadline: float) -> tuple[bytes, dict[str, str]]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method=method)
    with urllib.request.urlopen(request, timeout=SOCKET_TIMEOUT) as response:  # fixed https URLs above
        body = bytearray()
        while chunk := response.read1(CHUNK):  # what has arrived: the deadline is checked between reads
            body += chunk
            if time.monotonic() > deadline:  # the worker stops too (the caller stopped waiting already)
                raise TimeoutError("download deadline passed")
        return bytes(body), dict(response.headers.items())


def http_get(url: str, method: str = "GET", timeout: float = 0) -> tuple[bytes, dict[str, str]]:
    """Return (body bytes, headers); the whole request - DNS, connect, TLS, headers and body - within `timeout`
    seconds (default DOWNLOAD_DEADLINE; TimeoutError), each network operation within SOCKET_TIMEOUT. Replaced in
    tests."""
    seconds = timeout or DOWNLOAD_DEADLINE
    deadline = time.monotonic() + seconds
    return run_with_deadline(lambda: _download(url, method, deadline), seconds)


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


_net_str = net_str


def _valid_nets(entries: Iterable[str]) -> Iterator[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The networks of the entries that are valid IPs / CIDRs (only for comparing with a list in use, which may have
    been written by an older version - never for what is written)."""
    for entry in entries:
        try:
            yield ip_network(entry)
        except ValueError:
            continue


def _valid_lines(text: str) -> list[str]:
    """The lines of a stored list that are a plain IP / CIDR in canonical form."""
    return [line for line in text.split("\n") if line and norm_ip(line) == line]


def merge(entries: Iterable[str]) -> list[str]:
    """Collapse adjacent / overlapping ranges (same coverage, far fewer entries). Raises ValueError for an entry
    that is not a plain IP / CIDR (util.ip_network); the result is always in canonical form."""
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for entry in entries:
        net = ip_network(entry)
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    merged_v4 = [_net_str(n) for n in ipaddress.collapse_addresses(v4)]
    return merged_v4 + [_net_str(n) for n in ipaddress.collapse_addresses(v6)]


def parse(kind: str, text: str) -> list[str]:
    """Normalised IPs / CIDRs from one downloaded file (invalid lines are skipped, duplicates removed)."""
    raw: list[str] = []
    if kind == "lines":
        raw = [line.split("#")[0].strip() for line in text.splitlines()]
    elif kind == "google_json":  # {"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}]}
        raw = [p.get("ipv4Prefix") or p.get("ipv6Prefix") or "" for p in (json.loads(text).get("prefixes") or [])]
    elif kind == "first_csv_column":
        raw = [row[0] for row in csv.reader(io.StringIO(text)) if row]
    out, seen = [], set()
    for item in raw:
        normalised = norm_ip(item)
        if normalised and normalised not in seen:
            seen.add(normalised)
            out.append(normalised)
    return out


def special(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """The network overlaps special-purpose address space (private, loopback, link-local, multicast, ...)."""
    return any(net.version == other.version and net.overlaps(other) for other in SPECIAL_NETS)


def sane(entries: Iterable[str], min_prefix: dict[int, int] | None = None) -> tuple[list[str], list[str]]:
    """(accepted, rejected): entries that are not a plain IP / CIDR in canonical form (util.norm_ip), overlap special
    address space or are wider than `min_prefix` are rejected. Accepted entries are written to list files as they
    are."""
    min_prefix = min_prefix or MIN_PREFIX
    accepted: list[str] = []
    rejected: list[str] = []
    for entry in entries:
        try:
            net = ip_network(entry)
        except ValueError:
            rejected.append(repr(entry))
            continue
        if entry != net_str(net) or net.prefixlen < min_prefix[net.version] or special(net):
            rejected.append(entry)
        else:
            accepted.append(entry)
    return accepted, rejected


def log_rejected(name: str, rejected: list[str]) -> None:
    if rejected:
        more = f" and {len(rejected) - LOGGED_REJECTS} more" if len(rejected) > LOGGED_REJECTS else ""
        log.warning(
            "%s: %d entries rejected (not a plain IP / CIDR, special address space or prefix too wide): %s%s",
            name,
            len(rejected),
            ", ".join(rejected[:LOGGED_REJECTS]),
            more,
        )


def _intervals(entries: Iterable[str], version: int) -> list[tuple[int, int]]:
    nets = list(_valid_nets(entries))
    out: list[tuple[int, int]] = []
    for net in sorted(n for n in nets if n.version == version):
        first, last = int(net.network_address), int(net.broadcast_address)
        if out and first <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], last))
        else:
            out.append((first, last))
    return out


def _size(intervals: list[tuple[int, int]]) -> int:
    return sum(last - first + 1 for first, last in intervals)


def _overlap(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> int:
    total, i, j = 0, 0, 0
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            total += high - low + 1
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return total


def _covered(nets: list[str], intervals_by_version: dict[int, list[tuple[int, int]]]) -> int:
    """How many of `nets` are completely covered by the (merged, sorted) intervals - O(n log m)."""
    starts = {version: [first for first, _last in spans] for version, spans in intervals_by_version.items()}
    count = 0
    for net in _valid_nets(nets):
        spans = intervals_by_version[net.version]
        i = bisect.bisect_right(starts[net.version], int(net.network_address)) - 1
        if i >= 0 and spans[i][1] >= int(net.broadcast_address):  # merged intervals: one must hold it all
            count += 1
    return count


def _difference(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The parts of the (merged, sorted) intervals `a` that `b` does not cover."""
    out: list[tuple[int, int]] = []
    j = 0
    for first, last in a:
        start = first
        while j < len(b) and b[j][1] < start:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= last:
            if b[k][0] > start:
                out.append((start, b[k][0] - 1))
            start = max(start, b[k][1] + 1)
            if start > last:
                break
            k += 1
        if start <= last:
            out.append((start, last))
    return out


def _union(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merged, sorted union of two interval lists."""
    out: list[tuple[int, int]] = []
    for first, last in sorted([*a, *b]):
        if out and first <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], last))
        else:
            out.append((first, last))
    return out


def _widest_prefix(spans: list[tuple[int, int]], version: int) -> int:
    """Prefix length of the widest CIDR block inside the intervals (the unit a change is described in)."""
    bits = 32 if version == 4 else 128
    widest = bits
    for first, last in spans:
        while first <= last:  # the CIDR blocks of [first, last], left to right (like summarize_address_range)
            size = 1 << min((first & -first).bit_length() - 1 if first else bits, (last - first + 1).bit_length() - 1)
            widest = min(widest, bits - size.bit_length() + 1)
            first += size
    return widest


def describe_space(count: int, version: int, prefix: int | None = None) -> str:
    """`count` addresses in a readable unit: "~1.1 x /29", "3 x /24", "/8" (`prefix`: the unit; default: the largest
    block not larger than `count`)."""
    bits = 32 if version == 4 else 128
    if count <= 0:
        return "nothing"
    if prefix is None:
        prefix = bits - (count.bit_length() - 1)
        for narrower in range(prefix, min(bits, prefix + 3) + 1):  # "3 x /24" rather than "~1.5 x /23"
            if count % (1 << (bits - narrower)) == 0:
                prefix = narrower
                break
    unit = 1 << (bits - prefix)
    if count % unit == 0:
        times = count // unit
        return f"/{prefix}" if times == 1 else f"{times} x /{prefix}"
    ratio = count / unit
    shown = f"{ratio:.1f}".removesuffix(".0") if ratio < 10 else str(round(ratio))
    return f"~{shown} x /{prefix}"


def _share(part: int, whole: int) -> str:
    if not whole:
        return "new"
    share = 100 * part / whole
    return f"{share:.2g}% of the list" if share < 10 else f"{share:.0f}% of the list"


class Change:
    """What an update from `old` to `new` changes: entries (a new entry is one that adds coverage, so a different
    merge changes nothing) and GROSS address space per IP version - added space is counted even when as much is
    removed elsewhere (a swap of a hosting /8 for a broadband /8 is a change of two /8s, not zero)."""

    def __init__(self, old: Iterable[str], new: Iterable[str]) -> None:
        old, new = list(old), list(new)
        self.entries_old, self.entries_new = len(old), len(new)
        self.before = {v: _intervals(old, v) for v in (4, 6)}
        self.after = {v: _intervals(new, v) for v in (4, 6)}
        self.added_entries = len(new) - _covered(new, self.before)
        self.removed_entries = len(old) - _covered(old, self.after)
        self.size: dict[int, int] = {}
        self.added: dict[int, int] = {}
        self.removed: dict[int, int] = {}
        for v in (4, 6):
            common = _overlap(self.before[v], self.after[v])
            self.size[v] = _size(self.before[v])
            self.added[v] = _size(self.after[v]) - common
            self.removed[v] = self.size[v] - common

    def space(self, version: int, which: str) -> str:
        """The added / removed space of one IP version, in units of its widest block ("~1.1 x /29")."""
        if which == "added":
            count, spans = self.added[version], _difference(self.after[version], self.before[version])
        else:
            count, spans = self.removed[version], _difference(self.before[version], self.after[version])
        return describe_space(count, version, _widest_prefix(spans, version) if spans else None)

    def summary(self) -> str:
        """Readable: "IPv6: added ~1.1 x /29 (0.01% of the list), removed ~14 x /29 (0.1% of the list); IPv4: ...;
        entries: 26 added, 44 removed of 54581"."""
        parts = []
        for v in (4, 6):
            if not (self.added[v] or self.removed[v]):
                continue
            changes = []
            if self.added[v]:
                changes.append(f"added {self.space(v, 'added')} ({_share(self.added[v], self.size[v])})")
            if self.removed[v]:
                changes.append(f"removed {self.space(v, 'removed')} ({_share(self.removed[v], self.size[v])})")
            parts.append(f"IPv{v}: " + ", ".join(changes))
        parts.append(f"entries: {self.added_entries} added, {self.removed_entries} removed of {self.entries_old}")
        return "; ".join(parts)


def _age_row(age: float) -> tuple[float, dict[int, int], int]:
    for row in AGE_CAPS:
        if age <= row[0]:
            return row
    return AGE_CAPS[-1]


def space_cap(version: int, age: float = 0.0) -> int:
    """The absolute limit of the added space for a list in use `age` seconds old (the time since it was last
    confirmed current, frozen at the start of a hold): an update that adds this much or more is held (AGE_CAPS)."""
    return min(HARD_ADDED_SPACE_CAP[version], _age_row(age)[1][version])


def added_space_allowed(version: int, size: int, age: float = 0.0) -> int:
    """Addresses an unattended update may add to a list with `size` addresses of this IP version whose list in use is
    `age` seconds old: half of the list (at least ADDED_SPACE_FLOOR) times the row's multiple, at most space_cap."""
    _limit, _caps, times = _age_row(age)
    return int(min(space_cap(version, age), max(ADDED_SPACE_FLOOR[version], MAX_CHANGE * size) * times))


def added_space(before: list[tuple[int, int]], after: list[tuple[int, int]]) -> int:
    """Gross added addresses from the (merged, sorted) intervals `before` to `after`."""
    return _size(after) - _overlap(before, after)


def _days(age: float) -> str:
    days = max(1, round(age / DAY))
    return "1 day" if days == 1 else f"{days} days"


def hard_problem(old: Iterable[str], new: Iterable[str]) -> str:
    """What even an admin-accepted update may not do ("" = fine): add more than HARD_ADDED_SPACE_CAP."""
    change = Change(old, new)
    for version in (4, 6):
        if change.added[version] > HARD_ADDED_SPACE_CAP[version]:
            return (
                f"IPv{version}: added {change.space(version, 'added')}, more than "
                f"{describe_space(HARD_ADDED_SPACE_CAP[version], version)} (also when accepted)"
            )
    return ""


def change_problem(old: Iterable[str], new: Iterable[str], age: float = 0.0) -> str:
    """Why an update from `old` to `new` is too large to apply unattended ("" = fine), readable. Held: more than
    MAX_CHANGE of the entries added or removed (at least MIN_ENTRY_CHANGE), more than MAX_CHANGE of an IP version's
    addresses removed, or more GROSS added space than added_space_allowed (a new IP version is added space; `age`: of
    the list in use, in seconds)."""
    old, new = list(old), list(new)
    if not old:
        return ""  # the first download: nothing to compare with (sane() limits the width)
    change = Change(old, new)
    allowed = max(MAX_CHANGE * len(old), MIN_ENTRY_CHANGE)
    if change.added_entries > allowed:
        return f"{change.added_entries} new entries, more than half of the {len(old)} in use"
    if change.removed_entries > allowed:
        return f"{change.removed_entries} of the {len(old)} entries in use removed, more than half"
    for version in (4, 6):
        allowed_space = added_space_allowed(version, change.size[version], age)
        # reaching the cap is held too: a /8 swapped in (the cap is "less than a /8" for a list in use a day)
        cap = space_cap(version, age)
        if change.added[version] > allowed_space or change.added[version] >= cap:
            over = (
                f"the limit is less than {describe_space(cap, version)}"
                if change.added[version] >= cap
                else f"more than the limit of {describe_space(allowed_space, version)}"
            )
            return f"IPv{version}: added {change.space(version, 'added')}, {over} for a list in use {_days(age)} old"
        if change.size[version] and change.removed[version] > MAX_CHANGE * change.size[version]:
            return f"IPv{version}: removed {change.space(version, 'removed')}, more than half of the list"
    return ""


def too_different(old: Iterable[str], new: Iterable[str]) -> bool:
    return bool(change_problem(old, new))


CountryNets = dict[int, dict[str, list[tuple[int, int]]]]  # {IP version: {country: merged intervals}}


def _geo_nets(cc_dir: str) -> CountryNets:
    """The IPv4 and IPv6 intervals of every country of a cc/ directory."""
    out: CountryNets = {4: {}, 6: {}}
    for name in os.listdir(cc_dir):
        if name.endswith(".txt"):
            with open(os.path.join(cc_dir, name)) as f:
                lines = [line.strip() for line in f if line.strip()]
            for version in (4, 6):
                out[version][name.removesuffix(".txt")] = _intervals(lines, version)
    return out


def _countries_moved(old: dict[str, list[tuple[int, int]]], new: dict[str, list[tuple[int, int]]]) -> tuple[int, int]:
    """(addresses whose country changed, all addresses before) of one IP version - counted range by range, so a swap
    of equal-sized ranges between two countries counts in full."""
    before = sorted((first, last, code) for code, spans in old.items() for first, last in spans)
    after = sorted((first, last, code) for code, spans in new.items() for first, last in spans)
    moved, i, j = 0, 0, 0
    while i < len(before) and j < len(after):
        low, high = max(before[i][0], after[j][0]), min(before[i][1], after[j][1])
        if low <= high and before[i][2] != after[j][2]:
            moved += high - low + 1
        if before[i][1] < after[j][1]:
            i += 1
        else:
            j += 1
    return moved, sum(_size(spans) for spans in old.values())


def _country_problem(
    old: CountryNets, new: CountryNets, watch: tuple[set[str], set[str]], share: float, caps: dict[int, int], label: str
) -> str:
    """A country a rule uses changes too much ("" = fine): per IP version in `caps` it loses, or gains, more than
    `share` of its addresses and at least COUNTRY_MIN_CHANGE, or `caps` or more whatever its size. Losses and gains are
    the country's own addresses before and after: wherever they went or came from."""
    allow, block = watch
    for code in sorted(allow | block):
        if code in allow and code in block:
            rule = "on allow-only and block rules"
        else:
            rule = "on an allow-only rule" if code in allow else "on a block rule"
        for version in sorted(caps):
            before, after = old[version].get(code, []), new[version].get(code, [])
            size = _size(before)
            common = _overlap(before, after)
            for verb, count in (("loses", size - common), ("gains", _size(after) - common)):
                if count >= COUNTRY_MIN_CHANGE[version] and (count > share * size or count >= caps[version]):
                    part = f"{100 * count / size:.0f}% of its IPv{version}" if size else f"it had no IPv{version}"
                    return f"{code} ({rule}) {verb} {_addresses(count, version)} ({part}{label})"
    return ""


def _addresses(count: int, version: int) -> str:
    return f"{count:,} IPv4 addresses" if version == 4 else f"{describe_space(count, 6)} of IPv6"


def geo_problem(
    old: CountryNets, new: CountryNets, watch: tuple[set[str], set[str]], reference: CountryNets, source: str = "user"
) -> str:
    """Why a new country database is held ("" = fine), compared with the database in use (`old`) and with the copy
    in use about 30 days ago (`reference`, the 30-day budget): more than GEO_MAX_MOVED / GEO_MAX_MOVED_30D of all
    IPv4 addresses change country, or a watched country (countries.watched) changes too much (_country_problem with
    the COUNTRY_LIMITS of `source`)."""
    limits = COUNTRY_LIMITS[source]
    moved, total = _countries_moved(old[4], new[4])
    if total and moved > GEO_MAX_MOVED * total:
        return f"{moved:,} of {total:,} IPv4 addresses changed country"
    problem = _country_problem(old, new, watch, limits["share"], limits["cap"], "")
    if problem:
        return problem
    moved, total = _countries_moved(reference[4], new[4])
    if total and moved > GEO_MAX_MOVED_30D * total:
        return f"{moved:,} of {total:,} IPv4 addresses changed country compared with 30 days ago"
    return _country_problem(reference, new, watch, limits["share_30d"], limits["cap_30d"],
                            ", compared with 30 days ago")  # fmt: skip


class ChangeRefused(RuntimeError):
    """An update changes too much to be applied unattended (Lists.problem): it is held, the list in use is kept.
    `digest` identifies the held content (SHA-256 of the list; the country database: of its download); `problem` why it
    is held and `summary` what it changes (readable, for status / UI / audit); `held_changed`: the held content is new
    (rules that use held lists for monitoring must be generated again); `age`: the age of the list in use the check
    used (frozen for the rest of the hold); `monitor`: monitor mode may use the held list (it passed the entry rule)."""

    def __init__(
        self,
        message: str,
        digest: str = "",
        problem: str = "",
        summary: str = "",
        held_changed: bool = False,
        age: float = 0.0,
        monitor: bool = False,
        beyond_hard_cap: bool = False,
        text: str = "",
        version: str = "",
    ) -> None:
        super().__init__(message)
        self.digest = digest
        self.problem = problem
        self.summary = summary
        self.held_changed = held_changed
        self.age = age
        self.monitor = monitor
        self.beyond_hard_cap = beyond_hard_cap  # accepting it needs beyond_hard_cap as well
        self.text = text  # the held list (Lists.update writes it to <name>.refused.txt after the state)
        self.version = version  # the country database: the version of the held download


class DownloadFailed(RuntimeError):
    """A download of a list failed (network, TLS, HTTP error, timeout): only these failures age the list in use."""


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _when(value: Any, now: float) -> float:
    """A unix time from the state: 0 unless a positive number not in the future."""
    when = _number(value)
    return when if 0 < when <= now else 0.0


class Lists:
    """Lists stored under <data>/lists: <name>.txt (in use), <name>.refused.txt (held), history/<name>/<time>.txt.gz
    (accepted copies for the rolling budget), geo/geo.db (lookups), geo/cc/<CC>.txt, state.json."""

    def __init__(self, data_dir: str) -> None:
        self.dir = os.path.join(data_dir, "lists")
        self.geo_dir = os.path.join(self.dir, "geo")
        self.state_file = os.path.join(self.dir, "state.json")
        self.lock_file = os.path.join(self.dir, ".update.lock")
        self._held_hashes: dict[str, tuple[tuple[int, int, int], str]] = {}  # _held_ok: path -> (stat, SHA-256)

    # ---------------------------------------------------------------- state
    def state(self) -> dict[str, Any]:
        """The state, normalised: {} for a missing, damaged or non-object file; entries that are not objects are
        dropped, and so is a `refused` that is not an object."""
        try:
            with open(self.state_file) as f:
                raw = json.load(f)
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        state: dict[str, Any] = {}
        for name, item in raw.items():
            if isinstance(item, dict):
                if "refused" in item and not isinstance(item["refused"], dict):
                    item = {k: v for k, v in item.items() if k != "refused"}
                state[name] = item
        return state

    def _item(self, name: str) -> dict[str, Any]:
        item: dict[str, Any] = self.state().get(name) or {}
        return item

    def _save_state(self, state: dict[str, Any]) -> None:
        atomic_write(self.state_file, json.dumps(state, indent=1).encode())

    # ---------------------------------------------------------------- anonymous networks
    def path(self, name: str) -> str:
        return os.path.join(self.dir, name + ".txt")

    def text(self, name: str) -> str | None:
        """Content of a downloaded list, None if missing / empty."""
        try:
            with open(self.path(name)) as f:
                return f.read() or None
        except OSError:
            return None

    def refused_path(self, name: str) -> str:
        """The held (refused) update of a list, kept for review until a later update applies."""
        return os.path.join(self.dir, name + ".refused.txt")

    def held_text(self, name: str) -> str | None:
        """The held update of a MONITOR_HELD list (tor, vpn, datacenter) that monitor mode may use, None if there is
        none: exactly the content whose SHA-256 the state records (a leftover or changed file is never used), checked
        by sane() at download, and only when it passed the entry rule (`monitor` - a list that doubles or more is never
        loaded). The generator uses it only for a category in monitor mode - it cannot block anyone; block mode always
        uses the list in use (text), the last accepted one."""
        if name not in MONITOR_HELD:
            return None
        refused = self._reconciled(name, self._item(name)).get("refused") or {}  # not a hold an update ended
        digest = refused.get("sha256")
        if not digest or refused.get("monitor") is not True:
            return None
        try:
            with open(self.refused_path(name), newline="") as f:
                text = f.read()
        except OSError:
            return None
        if not text or _sha256(text) != digest:
            return None
        return text

    def _held_ok(self, name: str, item: dict[str, Any]) -> bool:
        """The hold record of a list has its held list: <name>.refused.txt exists with the recorded SHA-256. Without
        it nothing is shown as held and nothing can be accepted (the record still freezes the age)."""
        digest = (item.get("refused") or {}).get("sha256")
        path = self.refused_path(name)
        try:
            stat = os.stat(path)
            key = (stat.st_ino, stat.st_size, stat.st_mtime_ns)
            cached = self._held_hashes.get(path)
            if cached and cached[0] == key:  # unchanged since it was hashed (a status call must not hash it again)
                actual = cached[1]
            else:
                with open(path, newline="") as f:  # exactly the bytes written (CRLF too)
                    actual = _sha256(f.read())
                self._held_hashes[path] = (key, actual)
        except OSError:
            return False
        return bool(digest) and actual == digest

    def _reconciled(self, name: str, item: dict[str, Any]) -> dict[str, Any]:
        """The state entry of a list as the files show it. An update writes the list in use first and its state entry
        after: when the list in use does not match the recorded SHA-256, the update was interrupted in between - the
        list on disk passed every check before it was written, so it is the list in use, confirmed now (not its
        mtime: a restored backup keeps old mtimes, which would widen the allowance); a hold it replaced ended. (A hold
        is recorded first and its held list written after: an interrupted hold keeps its record - see _held_ok.)"""
        text = self.text(name)
        recorded = item.get("sha256")
        if not text or not recorded or _sha256(text) == recorded or not list_text_ok(text):
            return item  # (a list that is not clean was not written by an update: the checks compare without it)
        adopted = {"entries": len(text.split()), "updated": int(time.time()), "error": "", "sha256": _sha256(text)}
        if isinstance(item.get("cooling"), dict):
            adopted["cooling"] = item["cooling"]
        return adopted

    def _baseline_age(self, name: str) -> float:
        """Seconds since the list in use was last confirmed current (a download applied it or was identical to it):
        grows while downloads fail for network reasons or are not made (a stale baseline) - not while the source
        serves a list that fails the checks (`not_aged`). While an update is held, the age recorded when the hold
        started is used (frozen), so a held update never applies just because time passes. Never wider when unsure:
        0 for a hold without a valid recorded age (e.g. one from 0.1.3), 0 without a valid `updated` (a lost
        state.json) - never the file's age - and 0 for a damaged `not_aged`."""
        item = self._item(name)
        refused = item.get("refused")
        if refused:
            age = refused.get("age")
            return float(age) if isinstance(age, (int, float)) and 0 <= age < 10000 * DAY else 0.0
        now = time.time()
        when = _when(item.get("updated"), now)
        not_aged = item.get("not_aged", 0)
        if not when or isinstance(not_aged, bool) or not isinstance(not_aged, (int, float)):
            return 0.0
        if not math.isfinite(not_aged) or not_aged < 0:
            return 0.0
        return max(0.0, now - when - not_aged)

    # ---------------------------------------------------------------- accepted copies (rolling budget)
    def _history_dir(self, name: str) -> str:
        return os.path.join(self.dir, HISTORY_DIR, name)

    def _snapshots(self, name: str) -> list[tuple[int, str]]:
        """(time applied, path) of the accepted copies of a list, oldest first. A copy is <time>.txt.gz, or
        <time>-<n>.txt.gz when another copy has the same second."""
        directory = self._history_dir(name)
        found = []
        with contextlib.suppress(OSError):
            for file in os.listdir(directory):
                stem = file.removesuffix(".txt.gz")
                when, _, seq = stem.partition("-")
                if stem != file and when.isdigit() and (seq.isdigit() or stem == when):
                    found.append((int(when), int(seq or 0), os.path.join(directory, file)))
        return [(when, path) for when, _seq, path in sorted(found)]

    @staticmethod
    def _stem(path: str) -> str:
        return os.path.basename(path).removesuffix(".txt.gz")

    def _add_snapshot(self, name: str, text: str, when: int, reset: bool = False) -> None:
        """Keep an accepted copy (applied at `when`), never overwriting one: written to a temp file, then linked to a
        free name (O_EXCL semantics; a suffix when the second is taken). `reset` (an admin accepted it): the only copy
        from now on."""
        directory = self._history_dir(name)
        os.makedirs(directory, exist_ok=True)
        if reset:
            for _when_applied, path in self._snapshots(name):
                with contextlib.suppress(OSError):
                    os.remove(path)
            with contextlib.suppress(OSError):
                os.remove(self._confirmed_path(name))
        tmp = os.path.join(directory, f".{when}.tmp")
        with open(tmp, "wb") as f:
            f.write(gzip.compress(text.encode(), mtime=0))
            f.flush()
            os.fsync(f.fileno())
        try:
            for seq in range(1000):
                try:
                    os.link(tmp, os.path.join(directory, f"{when}-{seq}.txt.gz" if seq else f"{when}.txt.gz"))
                    break
                except FileExistsError:
                    continue
            else:
                raise OSError(f"{name}: no free name for an accepted copy at {when}")
        finally:
            os.remove(tmp)
        fsync_dir(directory)

    def _prune(self, name: str, keep_from: float) -> None:
        """Remove the copies older than the newest one applied at or before `keep_from`."""
        snapshots = self._snapshots(name)
        older = [s for s in snapshots if s[0] <= keep_from]
        for _when_applied, path in older[:-1]:
            with contextlib.suppress(OSError):
                os.remove(path)

    def _reference(self, name: str, at: float) -> tuple[int, str, dict[int, list[tuple[int, int]]]] | None:
        """(time applied, name, intervals) of the accepted copy that was in use at `at` (the newest applied at or
        before it; a younger history: the oldest copy). None without a readable copy."""
        snapshots = self._snapshots(name)
        if not snapshots:
            return None
        older = [s for s in snapshots if s[0] <= at]
        applied, path = older[-1] if older else snapshots[0]
        try:
            with gzip.open(path, "rt") as f:
                entries = f.read().split()
            return applied, self._stem(path), {v: _intervals(entries, v) for v in (4, 6)}
        except (OSError, ValueError, EOFError):
            log.warning("%s: the accepted copy %s is not readable", name, path)
            return None

    def problem(self, name: str, old: list[str], new: list[str]) -> tuple[str, float]:
        """(why the update from the list in use `old` to `new` is held - "" = fine, the age of the list in use the
        check used). Three checks:
        - against the list in use (change_problem, with its age - frozen during a hold);
        - the rolling budget: against the accepted copy in use WINDOW_DAYS ago, with the allowance of the time since
          that copy was last confirmed current (the 30-day row up to BUDGET_SLACK_DAYS beyond, then the long-gap
          row - so a list that caught up after a long outage is not held the next day);
        - for COOLING_DAYS after a hold: the new list may hold less than one day's allowance of the space held
          updates added (a held change does not come back whole or in large parts)."""
        age = self._baseline_age(name)
        problem = change_problem(old, new, age)
        if problem or not old:
            return problem, age
        item = self._item(name)
        now = time.time()
        held_since = _when((item.get("refused") or {}).get("since"), now)
        clock = held_since or now  # frozen during a hold: the reference does not move on
        before = {v: _intervals(old, v) for v in (4, 6)}
        after = {v: _intervals(new, v) for v in (4, 6)}
        if not self._snapshots(name):  # an install from before 0.1.4: the list in use is the first copy
            # named from its confirmation time (now - age: `updated`, or now for a hold from 0.1.3 / a lost state -
            # an older time would widen the 30-day budget, never a later one); the new copy gets another name
            self._add_snapshot(name, "".join(e + "\n" for e in old), int(now - age))
            self._set_confirmed(name, self._stem(self._snapshots(name)[0][1]), now - age)
        reference = self._reference(name, clock - WINDOW_DAYS * DAY)
        if reference is None:  # a damaged history never widens the limit: hold until an admin accepts
            return f"the accepted copies in {self._history_dir(name)} are not readable (the 30-day budget)", age
        applied, stem, ref = reference
        if ref != before:
            # unknown confirmation time: the strict (30-day) row
            confirmed = self._confirmed(name).get(stem, clock)
            elapsed = clock - confirmed
            window = WINDOW_DAYS * DAY if elapsed <= (WINDOW_DAYS + BUDGET_SLACK_DAYS) * DAY else elapsed
            for version in (4, 6):
                size = _size(ref[version])
                added = added_space(ref[version], after[version])
                allowed = added_space_allowed(version, size, window)
                if added > allowed or added >= space_cap(version, window):
                    since = time.strftime("%Y-%m-%d", time.gmtime(applied))
                    return (
                        f"IPv{version}: added {describe_space(added, version)} compared with the list in use "
                        f"{WINDOW_DAYS} days ago (in use since {since}), the limit is less than "
                        f"{describe_space(allowed or 1, version)} (the 30-day budget)",
                        age,
                    )
        suspect = self._suspect(name)  # a held change coming back, whole or in large parts, stays held
        for version in (4, 6):
            present = _overlap(after[version], suspect.get(version, []))
            allowed = added_space_allowed(version, _size(before[version]), 0.0)
            if present and (present > allowed or present >= space_cap(version, 0.0)):
                return (
                    f"IPv{version}: holds {describe_space(present, version)} of the space held on "
                    f"{time.strftime('%Y-%m-%d', time.gmtime(self._cooling(name)))}, the limit is less than "
                    f"{describe_space(allowed or 1, version)} (a held change does not come back in large parts for "
                    f"{COOLING_DAYS} days after the last hold)",
                    age,
                )
        return "", age

    def _confirmed_path(self, name: str) -> str:
        return os.path.join(self._history_dir(name), "confirmed.json")

    def _confirmed(self, name: str) -> dict[str, float]:
        """{copy name (its file name without .txt.gz): last confirmed current} of the accepted copies."""
        try:
            with open(self._confirmed_path(name)) as f:
                raw = json.load(f)
            return {str(k): float(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _set_confirmed(self, name: str, stem: str, confirmed: float) -> None:
        stems = {self._stem(path) for _when_applied, path in self._snapshots(name)}
        known = {k: c for k, c in self._confirmed(name).items() if k in stems}
        known[stem] = confirmed
        atomic_write(self._confirmed_path(name), json.dumps(known).encode())

    def _suspect_path(self, name: str) -> str:
        return os.path.join(self._history_dir(name), "held-space.json.gz")

    def _cooling(self, name: str) -> float:
        """The time of the last hold while it is less than COOLING_DAYS ago, else 0."""
        now = time.time()
        since = _when((self._item(name).get("cooling") or {}).get("since"), now)
        return since if since and now < since + COOLING_DAYS * DAY else 0.0

    def _suspect(self, name: str) -> dict[int, list[tuple[int, int]]]:
        """The space held updates added (beyond the list in use), while cooling off; {} otherwise."""
        if not self._cooling(name):
            return {}
        try:
            with gzip.open(self._suspect_path(name), "rt") as f:
                raw = json.load(f)
            return {int(v): [(int(a, 16), int(b, 16)) for a, b in spans] for v, spans in raw.items()}
        except (OSError, ValueError, EOFError, TypeError, AttributeError):
            return {}

    def _hold_space(self, name: str, old: list[str], new: list[str]) -> None:
        """Remember the space a held update adds (with what earlier holds added while cooling off)."""
        spans = self._suspect(name)
        for version in (4, 6):
            added = _difference(_intervals(new, version), _intervals(old, version))
            spans[version] = _union(spans.get(version, []), added)
        data = {str(v): [[f"{a:x}", f"{b:x}"] for a, b in spans[v]] for v in (4, 6)}
        atomic_write(self._suspect_path(name), gzip.compress(json.dumps(data).encode(), mtime=0))

    def _forget_holds(self, name: str) -> None:
        with contextlib.suppress(OSError):
            os.remove(self._suspect_path(name))

    def update_anon(
        self, name: str, accept_large_change: bool = False, beyond_hard_cap: bool = False
    ) -> tuple[int, bool, str]:
        """Download, check (`sane`, before and after merging) and merge one list. Returns (entries, changed, note): an
        unchanged list is not rewritten. Raises RuntimeError (the list in use is kept) for a list that is too small,
        too wide after merging or too different (Lists.problem; ChangeRefused: the held list is kept in
        <name>.refused.txt with its SHA-256 in the state, for an admin to look at). `accept_large_change` applies
        the held list stored now - a download with other content is checked like any update (normal: applied, with a
        `note`) - and one that adds more than HARD_ADDED_SPACE_CAP only with `beyond_hard_cap` as well (an admin's
        explicit decision, e.g. after a reorganisation of the source); it starts the history afresh."""
        source = ANON_SOURCES[name]
        entries: list[str] = []
        for url in source["urls"]:
            try:
                body, _ = http_get(url)
            except (OSError, http.client.HTTPException) as error:  # incl. timeouts and HTTP errors
                failed = f"{name}: download of {url} failed: {error} - keeping the previous list"
                raise DownloadFailed(failed) from error
            entries += parse(source["parser"], body.decode("utf-8", "replace"))
        entries, rejected = sane(entries)
        log_rejected(name, rejected)
        if len(entries) < source["min_entries"]:
            raise RuntimeError(f"{name}: only {len(entries)} entries - keeping the previous list")
        entries = merge(entries)
        _, too_wide = sane(entries)
        if too_wide:  # adjacent entries merged into a range wider than MIN_PREFIX: refuse the whole update
            raise RuntimeError(f"{name}: entries merge into too wide ranges ({', '.join(too_wide[:5])}) - keeping "
                               "the previous list")  # fmt: skip
        text = "".join(entry + "\n" for entry in entries)
        old_text = self.text(name)
        polluted = bool(old_text) and not list_text_ok(old_text or "")
        if polluted:  # written by an older version: compare with its plain, sane entries - every check still applies
            old_text = "".join(entry + "\n" for entry in sane(_valid_lines(old_text or ""))[0])
            log.warning("%s: the list in use has entries that are not plain IPs / CIDRs or are special address "
                        "space - compared without them and rewritten", name)  # fmt: skip
            if not old_text:
                raise RuntimeError(f"{name}: the list in use has no valid entries - remove {self.path(name)} to "
                                   "download a new one (the first download is not compared with anything)")  # fmt: skip
        if old_text == text:  # also ends a hold (the source went back to the list in use)
            if not polluted:
                return len(entries), False, ""
            self._write_list(name, text)  # the same entries, without the invalid lines (no new snapshot)
            return len(entries), True, "the list in use was rewritten without its invalid entries"
        old = old_text.split() if old_text else []
        digest = hashlib.sha256(text.encode()).hexdigest()
        refused = self._item(name).get("refused") or {}
        accepted, note, age = False, "", 0.0
        if accept_large_change and refused.get("sha256") == digest:  # exactly the held bytes (sane() checked)
            problem = hard_problem(old, entries)
            if problem and not beyond_hard_cap:
                raise RuntimeError(
                    f"{name}: {problem} - not applied. It changes: {Change(old, entries).summary()}. To accept it "
                    f"beyond the hard limit (e.g. after a reorganisation of the source), add --beyond-hard-cap"
                )
            accepted = True
            note = f"accepted sha256 {digest}" + (" beyond the hard limit" if problem else "")
            note += f": {Change(old, entries).summary()}"
        else:
            problem, age = self.problem(name, old, entries)
            if problem:
                if accept_large_change and refused.get("sha256"):
                    problem = f"the list changed since it was held - look at the new one: {problem}"
                self._refuse(name, text, digest, problem, old, entries, age)
            if accept_large_change and refused.get("sha256"):
                note = "the held list is gone (the source moved on); this download is normal and was applied"
        self._write_list(name, text)  # first the list, then (Lists.update) its state entry - see _reconciled
        now = int(time.time())
        snapshots = self._snapshots(name)
        if old and snapshots and not accepted:  # the copy being replaced was last confirmed current then
            self._set_confirmed(name, self._stem(snapshots[-1][1]), time.time() - age)  # age: network failures
        self._add_snapshot(name, text, now, reset=accepted or not old)  # (a polluted list in use never resets)
        if accepted:
            self._forget_holds(name)
        self._prune(name, now - (WINDOW_DAYS + 1) * DAY)
        return len(entries), True, note

    def _write_list(self, name: str, text: str) -> None:
        atomic_write(self.path(name), text.encode())

    def _write_held(self, name: str, text: str) -> None:
        atomic_write(self.refused_path(name), text.encode())

    def _refuse(
        self, name: str, text: str, digest: str, problem: str, old: list[str], new: list[str], age: float
    ) -> NoReturn:
        """Raise ChangeRefused with the held list: Lists.update records the hold in the state, then keeps the held list
        for review in <name>.refused.txt. The next download is checked again: a normal one applies by itself."""
        previous = (self._item(name).get("refused") or {}).get("sha256")
        self._hold_space(name, old, new)
        change = Change(old, new)
        monitor = name in MONITOR_HELD and change.added_entries <= max(MAX_CHANGE * len(old), MIN_ENTRY_CHANGE)
        used = " (monitor mode uses it; block mode keeps the list in use)" if monitor else ""
        raise ChangeRefused(
            f"{name}: update held - {problem} ({change.summary()}); the list in use is kept and the next download is "
            f"checked again. The held list (sha256 {digest}) is in {self.refused_path(name)}{used}; if the change is "
            f"expected, accept exactly that list with `openwaf lists update {name} --accept-large-change --sha256 "
            f"{digest}`",
            digest,
            problem,
            change.summary(),
            previous != digest,
            age,
            monitor,
            bool(hard_problem(old, new)),
            text,
        )

    # ---------------------------------------------------------------- country database
    @staticmethod
    def _months() -> list[str]:
        now = time.gmtime()
        year, month = now.tm_year, now.tm_mon
        out = []
        for _ in range(DBIP_MONTHS_BACK):
            out.append(f"{year:04d}-{month:02d}")
            month -= 1
            if month == 0:
                year, month = year - 1, 12
        return out

    def _download_dbip(self, have: str = "") -> tuple[str, str | None, bool]:
        """(version, csv text, False) of the newest DB-IP month, or (version, None, newer_failed) when that month is
        already built (`newer_failed`: a newer month could not be downloaded)."""
        newer_failed = False
        for month in self._months():
            if month == have:
                return month, None, newer_failed
            url = DBIP_URL.format(month)
            log.info("downloading %s", url)
            try:
                data, _ = http_get(url)
                if data:
                    return month, gzip.decompress(data).decode("utf-8"), False
            except (OSError, EOFError, ValueError) as error:  # try the previous month
                log.warning("%s failed: %s", url, error)
            newer_failed = True
        raise RuntimeError("could not download the DB-IP country database")

    def _download_user(self, have: str = "") -> tuple[str, str | None]:
        """(version, csv text) of ip-location-db user-country; version = file date. HEAD first: no download when
        nothing changed."""
        _, headers = http_get(UC_URL.format(4), method="HEAD")
        modified = {k.lower(): v for k, v in headers.items()}.get("last-modified", "")
        try:
            version = time.strftime("%Y-%m-%d", time.strptime(modified, "%a, %d %b %Y %H:%M:%S %Z"))
        except ValueError:
            version = time.strftime("%Y-%m-%d %H:%M")
        if version == have:
            return version, None
        parts = []
        for ip_version in (4, 6):
            url = UC_URL.format(ip_version)
            log.info("downloading %s", url)
            data, _ = http_get(url)
            parts.append(data.decode("utf-8"))
        return version, "\n".join(parts)

    def build_geo(
        self,
        text: str,
        min_ranges: int | None = None,
        previous: int = 0,
        accept_large_change: bool = False,
        version: str = "",
        source: str = "user",
        watch: tuple[set[str], set[str]] | None = None,
        history: bool = False,
    ) -> tuple[int, int]:
        """Build geo.db and per-country files from start,end,cc CSV. Returns (ranges, countries). Rows in special
        address space or wider than MIN_GEO_PREFIX are dropped. `previous`: the ranges of the database in use from the
        same `source` (0: the first download or a switch of the source - not compared with anything, a new baseline
        for the 30-day budget). Held unless `accept_large_change` (ChangeRefused with the SHA-256 of `text`, the
        database in use is kept): far fewer or far more ranges than the `previous` one, or geo_problem with the
        countries the rules use (`watch`: allow-only, block). Accepting starts the 30-day budget afresh. `history`:
        copies were kept before (the state says so) - none found then holds like a damaged history."""
        min_ranges = MIN_GEO_RANGES if min_ranges is None else min_ranges
        tmp_dir = self.geo_dir + ".new"
        shutil.rmtree(tmp_dir, ignore_errors=True)
        os.makedirs(tmp_dir + "/cc")
        handles: dict[str, IO[str]] = {}
        ranges = 0
        rejected: list[str] = []
        try:
            with closing(sqlite3.connect(tmp_dir + "/geo.db")) as conn:
                conn.executescript(
                    "CREATE TABLE v4(start INTEGER PRIMARY KEY, stop INTEGER, cc TEXT);"
                    "CREATE TABLE v6(start TEXT PRIMARY KEY, stop TEXT, cc TEXT);"
                )
                rows4: list[tuple[int, int, str]] = []
                rows6: list[tuple[str, str, str]] = []
                for row in csv.reader(io.StringIO(text)):
                    if len(row) < 3:
                        continue
                    start, end, code = row[0].strip(), row[1].strip(), row[2].strip().upper()
                    if len(code) != 2 or code == "ZZ" or not code.isalpha():
                        continue
                    try:
                        first, last = ip_address(start), ip_address(end)
                    except ValueError:
                        continue
                    if first.version != last.version or int(first) > int(last):
                        continue
                    nets = [_net_str(net) for net in ipaddress.summarize_address_range(first, last)]
                    accepted, bad = sane(nets, MIN_GEO_PREFIX)
                    if bad:  # the whole row: a lookup must not report a country for special address space either
                        rejected.append(f"{start}-{end} {code}")
                        continue
                    if first.version == 4:
                        rows4.append((int(first), int(last), code))
                    else:
                        rows6.append((f"{int(first):032x}", f"{int(last):032x}", code))
                    handle = handles.get(code)
                    if handle is None:
                        handle = handles[code] = open(f"{tmp_dir}/cc/{code}.txt", "w")
                    for entry in accepted:
                        handle.write(entry + "\n")
                    ranges += 1
                    if len(rows4) >= INSERT_BATCH:
                        conn.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
                        rows4 = []
                    if len(rows6) >= INSERT_BATCH:
                        conn.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
                        rows6 = []
                conn.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
                conn.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
                conn.commit()
        finally:
            for handle in handles.values():
                handle.close()
        log_rejected("geo", rejected)
        if ranges < min_ranges:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise RuntimeError(f"country database looks incomplete ({ranges} ranges) - keeping the one in use")
        refusal = ""
        if previous and not (1 - MAX_CHANGE) * previous <= ranges <= previous / (1 - MAX_CHANGE):
            refusal = f"{ranges} ranges instead of {previous}"
        for code in handles:  # merge adjacent / overlapping ranges per country
            path = f"{tmp_dir}/cc/{code}.txt"
            with open(path) as f:
                entries = [line.strip() for line in f if line.strip()]
            with open(path, "w") as f:
                f.write("".join(entry + "\n" for entry in merge(entries)))
        now = time.time()
        new_nets = _geo_nets(tmp_dir + "/cc")
        baseline = not previous or not self.geo_nets_available()
        summary = f"{ranges} ranges (in use: {previous})"
        old_nets: CountryNets | None = None
        damaged = False
        if not baseline and not accept_large_change:
            old_nets = _geo_nets(self.geo_dir + "/cc")
            if not self._snapshots("geo") and not history:  # an install from before 0.1.6: the database in use is
                self._keep_geo_copy(old_nets, source, now)  # the first copy (a lost history holds, see below)
            moved, total = _countries_moved(old_nets[4], new_nets[4])
            summary += f"; {moved:,} of {total:,} IPv4 addresses changed country"
            reference = self._geo_reference(source, now)
            damaged = reference is None  # a damaged or lost history never widens the limit: held until an admin
            if damaged and not refusal:  # accepts (and no copy is kept meanwhile, whatever else holds the update)
                refusal = f"the copies in {self._history_dir('geo')} are missing or not readable (the 30-day budget)"
            elif reference is not None and not refusal:
                refusal = geo_problem(old_nets, new_nets, watch or (set(), set()), reference, source)
        if refusal and not accept_large_change:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            # held: the database in use stays, and gets its weekly copy too - so a hold that only the 30-day budget
            # makes ends once that copy is 30 days old
            if old_nets is not None and not damaged:
                self._keep_geo_copy(old_nets, source, now)
            digest = _sha256(text)
            raise ChangeRefused(
                f"country database: update held - {refusal} ({summary}); the database in use is kept and the next "
                f"download is checked again. The held download ({version}, sha256 {digest}) is in "
                f"{self.refused_path('geo')}; if the change is expected, accept exactly that one with `openwaf lists "
                f"update geo --accept-large-change --sha256 {digest}`",
                digest,
                refusal,
                summary,
                text=text,
                version=version,
            )
        old = self.geo_dir + ".old"
        shutil.rmtree(old, ignore_errors=True)
        if os.path.exists(self.geo_dir):
            os.rename(self.geo_dir, old)
        os.rename(tmp_dir, self.geo_dir)
        shutil.rmtree(old, ignore_errors=True)
        _lookup_cached.cache_clear()
        self._keep_geo_copy(new_nets, source, now, reset=baseline or accept_large_change)
        return ranges, len(handles)

    def _keep_geo_copy(self, nets: CountryNets, source: str, now: float, reset: bool = False) -> None:
        """Keep a copy of a country database in use (every country's IPv4 and IPv6) for the 30-day budget in
        history/geo/, at most every GEO_COPY_EVERY; `reset` (a new baseline or an accepted database): the only copy
        from now on."""
        snapshots = self._snapshots("geo")
        if not reset and snapshots and now - snapshots[-1][0] < GEO_COPY_EVERY:
            return
        text = f"source {source}\n" + "".join(
            f"{code} {version} {a:x} {b:x}\n"
            for version in (4, 6)
            for code in sorted(nets[version])
            for a, b in nets[version][code]
        )
        self._add_snapshot("geo", text, int(now), reset=reset)
        self._prune("geo", now - (WINDOW_DAYS + 1) * DAY)

    def _geo_reference(self, source: str, now: float) -> CountryNets | None:
        """The copy of the country database in use about WINDOW_DAYS ago (the newest kept at or before then; a younger
        history: the oldest copy). None when it is not readable or of another source (never a wider limit)."""
        snapshots = self._snapshots("geo")
        older = [s for s in snapshots if s[0] <= now - WINDOW_DAYS * DAY]
        if not snapshots:
            return None
        text = self._snapshot_text((older[-1] if older else snapshots[0])[1]) or ""
        lines = text.split("\n")
        if lines[0] != f"source {source}":
            return None
        out: CountryNets = {4: {}, 6: {}}
        try:
            for line in filter(None, lines[1:]):
                code, version, first, last = line.split(" ")
                out[int(version)].setdefault(code, []).append((int(first, 16), int(last, 16)))
        except (ValueError, KeyError):
            return None
        return out

    def update_geo(
        self,
        source: str,
        force: bool = False,
        accept_large_change: bool = False,
        watch: tuple[set[str], set[str]] | None = None,
    ) -> dict[str, Any]:
        """Download and build the country database. `accept_large_change` builds the held download instead
        (geo.refused.txt, exactly the bytes whose SHA-256 the hold records - nothing is downloaded), only from the
        source it was held for."""
        if source not in GEO_SOURCES:
            raise RuntimeError("unknown country database: " + source)
        state = self.state().get("geo") or {}
        same = state.get("source") == source and self.geo_nets_available()
        previous = int(state.get("ranges") or 0) if same else 0
        if accept_large_change:
            refused = state.get("refused") or {}
            if not same:
                raise RuntimeError("geo: the country database source was switched since the hold - nothing to accept")
            try:
                with open(self.refused_path("geo"), newline="") as f:
                    text: str | None = f.read()
            except OSError:
                text = None
            if not text or _sha256(text) != refused.get("sha256"):
                raise RuntimeError(f"geo: the held database {self.refused_path('geo')} is missing or changed - "
                                   "nothing applied")  # fmt: skip
            version = str(refused.get("version") or "")
        else:
            have = state.get("version", "") if same and not force else ""
            newer_failed = False
            if source == "dbip":
                version, text, newer_failed = self._download_dbip(have)
            else:
                version, text = self._download_user(have)
            if text is None:  # the database in use is the newest (newer_failed: a newer one could not be downloaded)
                return {"source": source, "version": version, "updated": False, "newer_failed": newer_failed}
        ranges, count = self.build_geo(text, previous=previous, accept_large_change=accept_large_change,
                                       version=version, source=source, watch=watch,
                                       history=bool(state.get("history")))  # fmt: skip
        result: dict[str, Any] = {"source": source, "version": version, "updated": True, "ranges": ranges,
                                  "countries": count}  # fmt: skip
        if accept_large_change:
            result["note"] = f"accepted sha256 {_sha256(text)}"
        return result

    def geo_nets_available(self) -> bool:
        return os.path.isdir(os.path.join(self.geo_dir, "cc"))

    def geo_nets(self, code: str) -> list[str]:
        """CIDRs of a country ([] if the database or the country is missing)."""
        try:
            with open(os.path.join(self.geo_dir, "cc", code.upper() + ".txt")) as f:
                return [line.strip() for line in f if line.strip()]
        except OSError:
            return []

    def lookup(self, ip: str) -> str:
        """Country code of an IP ("" unknown, "LAN" private)."""
        path = os.path.join(self.geo_dir, "geo.db")
        try:
            stamp = os.stat(path).st_mtime_ns
        except OSError:
            return ""
        return _lookup_cached(path, stamp, ip)

    # ---------------------------------------------------------------- everything
    def update(
        self,
        names: Iterable[str] | None = None,
        geo_source: str = "user",
        force: bool = False,
        accept_large_change: bool = False,
        beyond_hard_cap: bool = False,
        expected_sha256: dict[str, str] | None = None,
        geo_watch: tuple[set[str], set[str]] | None = None,
    ) -> dict[str, Any]:
        """Update the given lists (default: all). Returns {name: result}; errors are reported per list. `force`:
        download even when unchanged (country database); `accept_large_change`: apply an update the change check
        held (an admin looked at it); `geo_watch`: the countries the rules use (countries.watched). A hold is kept in
        the state (`refused`) until a later update applies. One update at a time (a lock file in the lists
        directory): a second one meanwhile fails at once for every list."""
        names = list(names or ["geo", *ANON_SOURCES])
        os.makedirs(self.dir, exist_ok=True)
        with open(self.lock_file, "a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                busy = "another list update is running - try again when it is done"
                return {name: {"error": busy, "updated": False} for name in names}
            try:
                self._prepare(time.time())
                return self._update(names, geo_source, force, accept_large_change, beyond_hard_cap,
                                    expected_sha256 or {}, geo_watch)  # fmt: skip
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _prepare(self, now: float) -> None:
        """Under the lock, before a round: finish an update interrupted between the list and its state entry
        (_reconciled: its accepted copy too), remove held lists without a hold record, and migrate hold records from
        0.1.3 (no `since` / `age`): age 0 (the strictest limits), held since now, not used by monitor mode, `legacy`."""
        state = self.state()
        changed = False
        for name in ANON_SOURCES:
            item = state.get(name)
            if not item:
                continue
            text = self.text(name)
            if text and not item.get("sha256") and list_text_ok(text):  # an entry from before 0.1.6: record it now,
                item["sha256"] = _sha256(text)  # before this round writes any list (an interruption is then seen)
                changed = True
            fixed = self._reconciled(name, item)
            if fixed is not item:
                log.warning("%s: the list in use was written but its state entry was not (an interrupted update) - "
                            "recorded now", name)  # fmt: skip
                snapshots = self._snapshots(name)
                text = text or ""
                if not snapshots or self._snapshot_text(snapshots[-1][1]) != text:
                    self._add_snapshot(name, text, int(fixed["updated"]))
                item = state[name] = fixed
                changed = True
            refused = item.get("refused")
            if isinstance(refused, dict) and "age" not in refused and "since" not in refused:
                refused.update(age=0, since=int(now), monitor=False, legacy=True)
                changed = True
        if changed:
            self._save_state(state)
        for name in HELD_LISTS:
            if not (state.get(name) or {}).get("refused"):
                with contextlib.suppress(OSError):
                    os.remove(self.refused_path(name))

    @staticmethod
    def _snapshot_text(path: str) -> str | None:
        try:
            with gzip.open(path, "rt") as f:
                return f.read()
        except (OSError, ValueError, EOFError):
            return None

    def _update(
        self,
        names: list[str],
        geo_source: str,
        force: bool,
        accept_large_change: bool,
        beyond_hard_cap: bool,
        expected_sha256: dict[str, str],
        geo_watch: tuple[set[str], set[str]] | None = None,
    ) -> dict[str, Any]:
        """Each list's outcome is saved as soon as it is known (state.json written atomically after every list).
        Order: an applied list is written before its state entry (an interruption in between: Lists._prepare records
        it), a hold's record before its held list (an interruption in between: the record keeps the hold, nothing is
        shown as held or can be accepted until the next download writes the held list); a held list is removed after
        the state entry that ends its hold."""
        state = self.state()
        out: dict[str, Any] = {}
        for name in names:
            held_text = ""
            try:
                if accept_large_change:  # only the held list the admin reviewed (its SHA-256), checked first
                    self._check_reviewed(name, state.get(name) or {}, expected_sha256.get(name, ""))
                if name == "geo":
                    result = self.update_geo(geo_source, force, accept_large_change, geo_watch)
                    previous = state.get("geo") or {}
                    ranges = result.get("ranges") or previous.get("ranges")
                    state["geo"] = {"source": result["source"], "version": result["version"],
                                    "updated": int(time.time()), "error": "", "ranges": ranges,
                                    "history": bool(result["updated"] or previous.get("history"))}  # fmt: skip
                    out[name] = result
                    if previous.get("refused") and result.get("newer_failed"):  # not checked again: still held
                        state["geo"]["refused"] = previous["refused"]
                    elif previous.get("refused"):  # the hold ended (an update applied, or the source went back)
                        out[name]["held_changed"] = True
                elif name in ANON_SOURCES:
                    count, changed, note = self.update_anon(name, accept_large_change, beyond_hard_cap)
                    previous = state.get(name) or {}
                    now = int(time.time())
                    state[name] = {"entries": count, "updated": now, "error": "",
                                   "sha256": _sha256(self.text(name) or "")}  # fmt: skip
                    cooling = _when((previous.get("cooling") or {}).get("since"), now)
                    accepted = accept_large_change and changed and note.startswith("accepted")
                    if cooling and now < cooling + COOLING_DAYS * DAY and not accepted:
                        state[name]["cooling"] = {"since": int(cooling)}  # a hold ended: parts of it stay held
                    out[name] = {"entries": count, "updated": changed}
                    if note:
                        out[name]["note"] = note
                    if previous.get("refused"):  # the hold ended: rules that used the held list change too
                        out[name]["held_changed"] = True
                else:
                    raise RuntimeError(f"unknown list {name!r} (known: geo, {', '.join(ANON_SOURCES)})")
                log.info("%s: %s", name, out[name])
            except (OSError, RuntimeError, ValueError) as error:  # keep the list in use, report the error
                item = state.setdefault(name, {})
                item["error"] = str(error)
                out[name] = {"error": str(error), "updated": False}
                now = int(time.time())
                if isinstance(error, ChangeRefused):
                    previous = item.get("refused") or {}
                    since = _when(previous.get("since"), now) or now  # held since (until an update applies)
                    if previous:  # still held: the age stays frozen (0 for a hold without one, e.g. from 0.1.3)
                        age = previous.get("age")
                        age = age if isinstance(age, (int, float)) and age >= 0 else 0
                    else:
                        age = int(error.age)
                    item["refused"] = {"time": now, "since": int(since), "age": age, "reason": str(error),
                                       "sha256": error.digest, "problem": error.problem,
                                       "summary": error.summary, "monitor": error.monitor,
                                       "beyond_hard_cap": error.beyond_hard_cap}  # fmt: skip
                    if previous.get("legacy"):
                        item["refused"]["legacy"] = True
                    if error.version:
                        item["refused"]["version"] = error.version
                    if name == "geo" and self._snapshots("geo"):  # copies are kept now (an install from before
                        item["history"] = True  # 0.1.6: its first one), so a lost history later holds
                    if name in ANON_SOURCES:
                        item["cooling"] = {"since": now}  # the last hold: cooling off from here
                    held_text = error.text
                    out[name].update(held=True, held_changed=error.held_changed)
                elif name in ANON_SOURCES and not accept_large_change and not item.get("refused"):
                    # only network failures age the list in use: a source that serves a list failing the checks
                    # does not widen the allowance (the time since the last attempt is set aside)
                    last = max(_when(item.get("attempted"), now), _when(item.get("updated"), now))
                    not_aged = item.get("not_aged", 0)
                    valid = isinstance(not_aged, (int, float)) and math.isfinite(not_aged)  # damaged: stays (age 0)
                    if last and not isinstance(error, DownloadFailed) and valid:
                        item["not_aged"] = int(not_aged + now - last)
                    item["attempted"] = now
                log.error("%s: %s", name, error)
            self._save_state(state)
            if held_text:
                self._write_held(name, held_text)
            elif name in HELD_LISTS and not (state.get(name) or {}).get("refused"):
                with contextlib.suppress(OSError):
                    os.remove(self.refused_path(name))
        return out

    def _check_reviewed(self, name: str, item: dict[str, Any], expected: str) -> None:
        """An accept applies only the held list the admin reviewed: `expected` must be its recorded SHA-256, and the
        held list (the country database: its held download) must still be there with that SHA-256. Raises
        RuntimeError (nothing is applied) otherwise."""
        refused = item.get("refused") or {}
        held = str(refused.get("sha256") or "")
        if not held:
            raise RuntimeError(f"{name}: nothing is held to accept (a held update may have been applied by itself)")
        if name in HELD_LISTS and not self._held_ok(name, item):
            raise RuntimeError(f"{name}: nothing is held to accept any more - the held list {self.refused_path(name)} "
                               "is missing or changed; the next download checks the list again")  # fmt: skip
        how = f"`openwaf lists status` shows it; accept with `--accept-large-change {name} --sha256 {held}`"
        if not expected:
            raise RuntimeError(f"{name}: an accept needs the SHA-256 of the held list you reviewed - {how}")
        if expected.strip().lower() != held.lower():
            raise RuntimeError(
                f"{name}: the held list changed since you reviewed it (or the SHA-256 is wrong) - nothing applied. "
                f"Held now: {refused.get('summary') or refused.get('reason', '')}; sha256 {held}. Review it again; "
                f"{how}"
            )

    def summary(self, geo_source: str = "user") -> dict[str, Any]:
        """State of every list plus its source and credit. A list's hold is shown only with its held list
        (_held_ok); a record without it is reported as `stale_hold` (nothing to accept)."""
        state = self.state()
        out: dict[str, Any] = {}
        geo = self._shown_hold("geo", dict(state.get("geo") or {}))
        geo["available"] = self.geo_nets_available()
        geo["source_info"] = GEO_SOURCES.get(geo.get("source") or geo_source)
        out["geo"] = geo
        for name, source in ANON_SOURCES.items():
            item = self._shown_hold(name, dict(self._reconciled(name, state.get(name) or {})))
            item["available"] = bool(self.text(name))
            item["source_info"] = {k: source[k] for k in ("title", "credit", "license", "link")}  # type: ignore[literal-required]
            out[name] = item
        return out

    def _shown_hold(self, name: str, item: dict[str, Any]) -> dict[str, Any]:
        """A hold is shown only with its held list (_held_ok); a record without it becomes `stale_hold`."""
        if item.get("refused") and not self._held_ok(name, item):
            since = _when(item.pop("refused").get("since"), time.time())
            when = f" since {time.strftime('%Y-%m-%d %H:%M', time.gmtime(since))} UTC" if since else ""
            item["stale_hold"] = (f"{name}: a hold is recorded{when}, but its held list is missing or changed - "
                                  "nothing to accept; the next download checks the list again")  # fmt: skip
        return item


_PRIVATE = [
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
              "::1/128", "fc00::/7", "fe80::/10")
]  # fmt: skip


@lru_cache(maxsize=50000)
def _lookup_cached(db_path: str, _stamp: int, ip: str) -> str:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if any(address in n for n in _PRIVATE if n.version == address.version):
        return "LAN"
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)) as conn:
            if address.version == 4:
                key: int | str = int(address)
                row = conn.execute(
                    "SELECT stop, cc FROM v4 WHERE start<=? ORDER BY start DESC LIMIT 1", (key,)
                ).fetchone()
            else:
                key = f"{int(address):032x}"
                row = conn.execute(
                    "SELECT stop, cc FROM v6 WHERE start<=? ORDER BY start DESC LIMIT 1", (key,)
                ).fetchone()
            return str(row[1]) if row and key <= row[0] else ""
    except sqlite3.Error:
        return ""


def needed(cfg: Config) -> list[str]:
    """The lists the config uses (to update only those)."""
    out = []
    countries = cfg.countries
    if countries.mode != "off" or any(s.setting in ("own", "changes") for s in countries.sites.values()):
        out.append("geo")
    cats = [c for c in ("tor", "vpn", "datacenter") if getattr(cfg.anon, c) != "off"]
    out += cats
    if cats and cfg.anon.allow_crawlers:
        out.append("crawlers")
    if cats and cfg.anon.allow_relay:
        out.append("relay")
    return out
