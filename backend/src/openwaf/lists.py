# SPDX-License-Identifier: Apache-2.0
"""Downloaded IP lists (each installation downloads them; nothing is bundled).

Country database - the user chooses the source (countries.database), there is no automatic fallback:
  user  "user-country" from ip-location-db (https://github.com/sapics/ip-location-db), public domain (PDDL), daily
  dbip  "IP to Country Lite" by DB-IP (https://db-ip.com), CC BY 4.0, monthly

Anonymous networks and exemptions: see ANON_SOURCES.

Every download goes through `http_get` (tests replace it). A failed or implausibly small download keeps the list in
use. Ranges are merged (adjacent / overlapping networks collapsed) to keep Apache's memory and start-up time down.

Downloads are applied without review (daily, by `openwaf serve`), so they are checked first (`sane`): entries that
overlap private, loopback, link-local, multicast or otherwise special address space (Traefik's own network, the
LAN) and implausibly wide prefixes are dropped and logged (also after merging), and an update that changes far more
than normal churn (`change_problem`: more than half of the entries added or removed, more than half of the addresses
removed, or more GROSS address space added than added_space_allowed - calibrated, growing with the age of the list in
use) is held: the list in use is kept, the reason is recorded in the state (`openwaf status`, the UI), and the next
download is checked again - a normal one applies by itself. A category in monitor mode uses a held tor / vpn /
datacenter list (held_text), block mode never does. An admin can apply it: `openwaf lists update
--accept-large-change NAME`. `force` only means "download again".
"""

from __future__ import annotations

import bisect
import contextlib
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import logging
import os
import shutil
import sqlite3
import time
import urllib.request
from collections.abc import Iterable
from contextlib import closing
from functools import lru_cache
from typing import IO, Any, NoReturn, TypedDict

from .config import Config
from .util import norm_ip

log = logging.getLogger(__name__)

USER_AGENT = "openwaf-traefik"
HTTP_TIMEOUT = 180
DBIP_URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
DBIP_MONTHS_BACK = 3  # try this month and the previous ones (a new month appears a few days late)
UC_URL = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv{}.csv"
X4B = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/{}/{}.txt"
INSERT_BATCH = 50000  # rows per executemany while building the country database
MIN_GEO_RANGES = 100000  # sanity check: a real country database has several hundred thousand ranges
# Never in a downloaded list: special-purpose address space (RFC 6890). A block / VPN / datacenter rule on one of these
# would hit Traefik's own network, the LAN or loopback; an exemption list containing them would exempt them.
SPECIAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
              "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96",
              "fc00::/7", "fe80::/10", "ff00::/8")
]  # fmt: skip
# Shortest prefix accepted per IP version (the real lists: datacenter /8 and /20, countries /7 - legacy US blocks)
MIN_PREFIX = {4: 8, 6: 16}
MIN_GEO_PREFIX = {4: 6, 6: 12}
MAX_CHANGE = 0.5  # share of the entries (added or removed) / addresses (removed) an update may change
MIN_ENTRY_CHANGE = 20  # ... but always this many entries (small lists, e.g. crawlers, change by a few)
# address space an update may add (per IP version; a new IP version counts as added): half of the list's addresses,
# at least ADDED_SPACE_FLOOR (small lists such as the crawler / relay exemptions grow a little), at most
# ADDED_SPACE_CAP. An admin-accepted update may add up to HARD_ADDED_SPACE_CAP, never more.
ADDED_SPACE_FLOOR = {4: 2**16, 6: 2**84}  # a /16, a /44
# Calibrated on the X4BNet datacenter + VPN lists (Dec 2025 - Dec 2026, one download a day). IPv4: the largest day
# added 0.92 x /8 (p99 0.54 x /8) - the /8 cap has little margin. IPv6 (steady only since 2026-10-30, 46 days): the
# largest day 0.51 x /24, 14 / 30 days 1.03 / 1.56 x /24 - a /22 still holds a month of churn before age_factor starts.
# A /32 cap (0.1.3) held a single provider's /29 allocation.
ADDED_SPACE_CAP = {4: 2**24, 6: 2**106}  # a /8, a /22
HARD_ADDED_SPACE_CAP = {4: 2**26, 6: 2**108}  # four /8s, a /20
# The allowance grows with the age of the list in use (age_factor): x1 up to AGE_STEP_DAYS days, then in proportion.
# Calibrated like the cap: the gross added IPv4 space of the datacenter list over 14 / 30 / 60 / 90 days was at most
# 0.98 / 1.11 / 1.80 / 2.15 x /8 (factor at those ages: 1 / 1.43 / 2.86 / 4 - the hard cap).
AGE_STEP_DAYS = 21
DAY = 86400
# Lists whose held update a category in monitor mode uses (it cannot block anyone); never the exemption lists
MONITOR_HELD = ("tor", "vpn", "datacenter")
GEO_MAX_MOVED = 0.1  # share of the country database's IPv4 addresses that may change country in one update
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


def http_get(url: str, method: str = "GET", timeout: float = HTTP_TIMEOUT) -> tuple[bytes, dict[str, str]]:
    """Return (body bytes, headers). Replaced in tests."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # fixed https URLs above
        return response.read(), dict(response.headers.items())


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _net_str(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def merge(entries: Iterable[str]) -> list[str]:
    """Collapse adjacent / overlapping ranges (same coverage, far fewer entries)."""
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for entry in entries:
        net = ipaddress.ip_network(entry, strict=False)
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
    """(accepted, rejected): entries overlapping special address space or wider than `min_prefix` are rejected."""
    min_prefix = min_prefix or MIN_PREFIX
    accepted: list[str] = []
    rejected: list[str] = []
    for entry in entries:
        net = ipaddress.ip_network(entry, strict=False)
        if net.prefixlen < min_prefix[net.version] or special(net):
            rejected.append(entry)
        else:
            accepted.append(entry)
    return accepted, rejected


def log_rejected(name: str, rejected: list[str]) -> None:
    if rejected:
        more = f" and {len(rejected) - LOGGED_REJECTS} more" if len(rejected) > LOGGED_REJECTS else ""
        log.warning(
            "%s: %d entries rejected (special address space or prefix too wide): %s%s",
            name,
            len(rejected),
            ", ".join(rejected[:LOGGED_REJECTS]),
            more,
        )


def _intervals(entries: Iterable[str], version: int) -> list[tuple[int, int]]:
    nets = [ipaddress.ip_network(e, strict=False) for e in entries]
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
    for entry in nets:
        net = ipaddress.ip_network(entry, strict=False)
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


def age_factor(age: float) -> float:
    """How much more space an update may add to a list in use that is `age` seconds old (the time since it was last
    confirmed current): 1 for up to AGE_STEP_DAYS days, then in proportion - a list that stayed in use for weeks
    (failed or no downloads) is compared with a download that holds weeks of normal churn. The age stops at the start
    of a hold (Lists._baseline_age)."""
    return max(1.0, age / (AGE_STEP_DAYS * DAY))


def space_cap(version: int, age: float = 0.0) -> int:
    """The absolute limit of the added space for a list in use `age` seconds old: an update that adds this much or
    more is held (ADDED_SPACE_CAP times age_factor, never more than HARD_ADDED_SPACE_CAP)."""
    return int(min(HARD_ADDED_SPACE_CAP[version], ADDED_SPACE_CAP[version] * age_factor(age)))


def added_space_allowed(version: int, size: int, age: float = 0.0) -> int:
    """Addresses an unattended update may add to a list with `size` addresses of this IP version whose list in use is
    `age` seconds old: half of the list, at least ADDED_SPACE_FLOOR, at most ADDED_SPACE_CAP - times age_factor, but
    never more than HARD_ADDED_SPACE_CAP."""
    base = min(ADDED_SPACE_CAP[version], max(ADDED_SPACE_FLOOR[version], MAX_CHANGE * size))
    return int(min(HARD_ADDED_SPACE_CAP[version], base * age_factor(age)))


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


def _v4_sizes(cc_dir: str) -> dict[str, int]:
    """IPv4 addresses per country of a cc/ directory."""
    out: dict[str, int] = {}
    for name in os.listdir(cc_dir):
        with open(os.path.join(cc_dir, name)) as f:
            nets = (ipaddress.ip_network(line.strip(), strict=False) for line in f if line.strip() and ":" not in line)
            out[name.removesuffix(".txt")] = sum(net.num_addresses for net in nets)
    return out


def _countries_moved(old_dir: str, new_dir: str) -> tuple[int, int]:
    """(IPv4 addresses that changed country - estimated from the per-country totals, all IPv4 addresses before)."""
    old, new = _v4_sizes(old_dir), _v4_sizes(new_dir)
    moved = sum(abs(new.get(cc, 0) - old.get(cc, 0)) for cc in old.keys() | new.keys()) // 2
    return moved, sum(old.values())


class ChangeRefused(RuntimeError):
    """An update changes too much to be applied unattended (change_problem): it is held, the list in use is kept.
    `digest` identifies the held content (SHA-256 of the list; the country database: its version); `problem` why it is
    held and `summary` what it changes (readable, for status / UI / audit); `held_changed`: the held content is new
    (rules that use held lists for monitoring must be generated again)."""

    def __init__(
        self, message: str, digest: str = "", problem: str = "", summary: str = "", held_changed: bool = False
    ) -> None:
        super().__init__(message)
        self.digest = digest
        self.problem = problem
        self.summary = summary
        self.held_changed = held_changed


class Lists:
    """Lists stored under <data>/lists: <name>.txt, geo/geo.db (lookups), geo/cc/<CC>.txt, state.json."""

    def __init__(self, data_dir: str) -> None:
        self.dir = os.path.join(data_dir, "lists")
        self.geo_dir = os.path.join(self.dir, "geo")
        self.state_file = os.path.join(self.dir, "state.json")

    # ---------------------------------------------------------------- state
    def state(self) -> dict[str, Any]:
        try:
            with open(self.state_file) as f:
                state: dict[str, Any] = json.load(f)
                return state
        except (OSError, ValueError):
            return {}

    def _save_state(self, state: dict[str, Any]) -> None:
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f, indent=1)
        os.replace(tmp, self.state_file)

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
        """The held update of a MONITOR_HELD list (tor, vpn, datacenter), None if there is none: exactly the content
        whose SHA-256 the state records (a leftover or changed file is never used). The generator uses it only for a
        category in monitor mode - it cannot block anyone; block mode always uses the list in use (text), the last
        accepted one."""
        if name not in MONITOR_HELD:
            return None
        digest = ((self.state().get(name) or {}).get("refused") or {}).get("sha256")
        try:
            with open(self.refused_path(name)) as f:
                text = f.read()
        except OSError:
            return None
        if not text or not digest or hashlib.sha256(text.encode()).hexdigest() != digest:
            return None
        return text

    def _baseline_age(self, name: str) -> float:
        """Seconds since the list in use was last confirmed current (a download applied it or was identical to it):
        grows while downloads fail or are not made (a stale baseline). The clock stops when a hold starts: while an
        update is held the age - and so the allowance - stays as it was at the hold, so a held update never applies
        just because time passes (only a normal download, the source going back to the list in use, or an admin's
        accept end a hold). Missing state: the file's age."""
        item = self.state().get(name) or {}
        when = _number(item.get("updated"))
        if not when:
            try:
                when = os.path.getmtime(self.path(name))
            except OSError:
                return 0.0
        held_since = _number((item.get("refused") or {}).get("since"))
        return max(0.0, (held_since or time.time()) - when)

    def update_anon(self, name: str, accept_large_change: bool = False) -> tuple[int, bool]:
        """Download, check (`sane`, before and after merging) and merge one list. Returns (entries, changed): an
        unchanged list is not rewritten. Raises RuntimeError (the list in use is kept) for a list that is too small,
        too wide after merging or too different from the one in use (ChangeRefused: the refused list is kept in
        <name>.refused.txt with its SHA-256 in the state, for an admin to look at). `accept_large_change` applies
        exactly that refused list - a download with other content is refused again - and never one that adds more
        than HARD_ADDED_SPACE_CAP."""
        source = ANON_SOURCES[name]
        entries: list[str] = []
        for url in source["urls"]:
            body, _ = http_get(url)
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
        if old_text == text:  # also ends a hold (the source went back to the list in use)
            with contextlib.suppress(OSError):
                os.remove(self.refused_path(name))
            return len(entries), False
        old = old_text.split() if old_text else []
        digest = hashlib.sha256(text.encode()).hexdigest()
        refused = (self.state().get(name) or {}).get("refused") or {}
        if accept_large_change and refused.get("sha256"):  # nothing refused: an ordinary update
            if refused["sha256"] != digest:
                self._refuse(name, text, digest, "the list changed since it was held - look at the new one", old,
                             entries)  # fmt: skip
            problem = hard_problem(old, entries)
            if problem:
                raise RuntimeError(f"{name}: {problem} - not applied")
        else:
            problem = change_problem(old, entries, self._baseline_age(name))
            if problem:
                self._refuse(name, text, digest, problem, old, entries)
        with contextlib.suppress(OSError):
            os.remove(self.refused_path(name))
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.path(name) + ".tmp"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, self.path(name))
        return len(entries), True

    def _refuse(self, name: str, text: str, digest: str, problem: str, old: list[str], new: list[str]) -> NoReturn:
        """Keep the held list for review and raise ChangeRefused (Lists.update records it in the state). The next
        download is checked again: a normal one applies by itself."""
        previous = ((self.state().get(name) or {}).get("refused") or {}).get("sha256")
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.refused_path(name) + ".tmp"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, self.refused_path(name))
        summary = Change(old, new).summary()
        used = " (monitor mode uses it; block mode keeps the list in use)" if name in MONITOR_HELD else ""
        raise ChangeRefused(
            f"{name}: update held - {problem} ({summary}); the list in use is kept and the next download is checked "
            f"again. The held list is in {self.refused_path(name)}{used}; if the change is expected, accept exactly "
            f"that list with `openwaf lists update --accept-large-change {name}`",
            digest,
            problem,
            summary,
            previous != digest,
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

    def _download_dbip(self, have: str = "") -> tuple[str, str | None]:
        """(version, csv text) of the newest DB-IP month, or (version, None) when that month is already built."""
        for month in self._months():
            if month == have:
                return month, None
            url = DBIP_URL.format(month)
            log.info("downloading %s", url)
            try:
                data, _ = http_get(url)
                if data:
                    return month, gzip.decompress(data).decode("utf-8")
            except (OSError, EOFError, ValueError) as error:  # try the previous month
                log.warning("%s failed: %s", url, error)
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
    ) -> tuple[int, int]:
        """Build geo.db and per-country files from start,end,cc CSV. Returns (ranges, countries). Rows in special
        address space or wider than MIN_GEO_PREFIX are dropped. Refused unless `accept_large_change` (ChangeRefused
        with `version`, the database in use is kept): far fewer or far more ranges than the `previous` one, or more
        than GEO_MAX_MOVED of the IPv4 addresses changing country (a source that swaps countries)."""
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
                        first, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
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
        if previous and not refusal and self.geo_nets_available():
            moved, total = _countries_moved(self.geo_dir + "/cc", tmp_dir + "/cc")
            if moved > GEO_MAX_MOVED * total:
                refusal = f"{moved} of {total} IPv4 addresses changed country"
        if refusal and not accept_large_change:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise ChangeRefused(
                f"country database: {refusal} - keeping the one in use; check it and accept this version ({version}) "
                "with `openwaf lists update --accept-large-change geo`",
                version,
            )
        old = self.geo_dir + ".old"
        shutil.rmtree(old, ignore_errors=True)
        if os.path.exists(self.geo_dir):
            os.rename(self.geo_dir, old)
        os.rename(tmp_dir, self.geo_dir)
        shutil.rmtree(old, ignore_errors=True)
        _lookup_cached.cache_clear()
        return ranges, len(handles)

    def update_geo(self, source: str, force: bool = False, accept_large_change: bool = False) -> dict[str, Any]:
        if source not in GEO_SOURCES:
            raise RuntimeError("unknown country database: " + source)
        state = self.state().get("geo") or {}
        current = state.get("source") == source and not force and self.geo_nets_available()
        have = state.get("version", "") if current else ""
        version, text = (self._download_dbip if source == "dbip" else self._download_user)(have)
        if text is None:
            return {"source": source, "version": version, "updated": False}
        previous = int(state.get("ranges") or 0) if state.get("source") == source and self.geo_nets_available() else 0
        if accept_large_change:  # only the version that was refused (an admin looked at that one)
            refused = (state.get("refused") or {}).get("sha256", "")
            if not refused:
                raise RuntimeError("geo: no refused update to accept")
            if refused != version:
                raise ChangeRefused(f"country database: version {version} is not the refused {refused} - check the "
                                    "new one, then accept it", version)  # fmt: skip
        ranges, count = self.build_geo(text, previous=previous, accept_large_change=accept_large_change,
                                       version=version)  # fmt: skip
        return {"source": source, "version": version, "updated": True, "ranges": ranges, "countries": count}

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
    ) -> dict[str, Any]:
        """Update the given lists (default: all). Returns {name: result}; errors are reported per list. `force`:
        download even when unchanged (country database); `accept_large_change`: apply an update the change check
        refuses (an admin looked at it). A refusal is kept in the state (`refused`) until a later update applies."""
        names = list(names or ["geo", *ANON_SOURCES])
        state = self.state()
        out: dict[str, Any] = {}
        for name in names:
            try:
                if name == "geo":
                    result = self.update_geo(geo_source, force, accept_large_change)
                    ranges = result.get("ranges") or (state.get("geo") or {}).get("ranges")
                    state["geo"] = {"source": result["source"], "version": result["version"],
                                    "updated": int(time.time()), "error": "", "ranges": ranges}  # fmt: skip
                    out[name] = result
                elif name in ANON_SOURCES:
                    count, changed = self.update_anon(name, accept_large_change)
                    was_held = bool((state.get(name) or {}).get("refused"))
                    state[name] = {"entries": count, "updated": int(time.time()), "error": ""}
                    out[name] = {"entries": count, "updated": changed}
                    if was_held:  # the hold ended: rules that used the held list for monitoring change too
                        out[name]["held_changed"] = True
                else:
                    raise RuntimeError(f"unknown list {name!r} (known: geo, {', '.join(ANON_SOURCES)})")
                log.info("%s: %s", name, out[name])
            except (OSError, RuntimeError, ValueError) as error:  # keep the list in use, report the error
                state.setdefault(name, {})["error"] = str(error)
                out[name] = {"error": str(error), "updated": False}
                if isinstance(error, ChangeRefused):
                    now = int(time.time())
                    since = (state[name].get("refused") or {}).get("since") or now  # held since (until applied)
                    state[name]["refused"] = {"time": now, "since": since, "reason": str(error),
                                              "sha256": error.digest, "problem": error.problem,
                                              "summary": error.summary}  # fmt: skip
                    out[name].update(held=True, held_changed=error.held_changed)
                log.error("%s: %s", name, error)
        self._save_state(state)
        return out

    def summary(self, geo_source: str = "user") -> dict[str, Any]:
        """State of every list plus its source and credit."""
        state = self.state()
        out: dict[str, Any] = {}
        geo = dict(state.get("geo") or {})
        geo["available"] = self.geo_nets_available()
        geo["source_info"] = GEO_SOURCES.get(geo.get("source") or geo_source)
        out["geo"] = geo
        for name, source in ANON_SOURCES.items():
            item = dict(state.get(name) or {})
            item["available"] = bool(self.text(name))
            item["source_info"] = {k: source[k] for k in ("title", "credit", "license", "link")}  # type: ignore[literal-required]
            out[name] = item
        return out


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
