# SPDX-License-Identifier: Apache-2.0
"""Downloaded IP lists (ported from OpenWAF for aaPanel `geo.py` and `anon.py`).

Country database - the user chooses the source (countries.database), there is no automatic fallback:
  user  "user-country" from ip-location-db (https://github.com/sapics/ip-location-db), public domain (PDDL), daily
  dbip  "IP to Country Lite" by DB-IP (https://db-ip.com), CC BY 4.0, monthly

Anonymous networks and exemptions:
  tor         Tor Project bulk exit list            https://check.torproject.org/torbulkexitlist
  vpn         X4BNet lists_vpn (MIT)                https://github.com/X4BNet/lists_vpn  output/vpn/
  datacenter  X4BNet lists_vpn (MIT)                output/datacenter/
  crawlers    Google + Bing published crawler IP ranges (exemption)
  relay       Apple iCloud Private Relay egress ranges (exemption)

Every download goes through `http_get` (tests replace it). A failed or implausibly small download keeps the list in
use. Ranges are merged (adjacent / overlapping networks collapsed) to keep Apache's memory and start-up time down.
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import os
import shutil
import sqlite3
import sys
import time
import urllib.request
from functools import lru_cache

from .util import norm_ip

USER_AGENT = "openwaf-traefik"
DBIP_URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
UC_URL = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv{}.csv"
X4B = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/{}/{}.txt"

GEO_SOURCES = {
    "dbip": {
        "name": "DB-IP Lite",
        "credit": "IP Geolocation by DB-IP",
        "link": "https://db-ip.com",
        "license": "CC BY 4.0",
        "updates": "monthly",
    },
    "user": {
        "name": "ip-location-db user-country",
        "credit": "ip-location-db (user-country)",
        "link": "https://github.com/sapics/ip-location-db",
        "license": "public domain (PDDL)",
        "updates": "daily",
    },
}
ANON_SOURCES = {
    "tor": {
        "title": "Tor exit nodes",
        "urls": ["https://check.torproject.org/torbulkexitlist"],
        "parser": "lines",
        "credit": "Tor Project",
    },
    "vpn": {
        "title": "VPN networks",
        "urls": [X4B.format("vpn", "ipv4"), X4B.format("vpn", "ipv6")],
        "parser": "lines",
        "credit": "X4BNet lists_vpn (MIT)",
    },
    "datacenter": {
        "title": "Datacenter / hosting networks",
        "urls": [X4B.format("datacenter", "ipv4"), X4B.format("datacenter", "ipv6")],
        "parser": "lines",
        "credit": "X4BNet lists_vpn (MIT)",
    },
    "crawlers": {
        "title": "Google and Bing crawlers",
        "parser": "google_json",
        "credit": "Google, Microsoft",
        "urls": [
            "https://developers.google.com/search/apis/ipranges/googlebot.json",
            "https://www.bing.com/toolbox/bingbot.json",
        ],
    },
    "relay": {
        "title": "Apple iCloud Private Relay",
        "urls": ["https://mask-api.icloud.com/egress-ip-ranges.csv"],
        "parser": "first_csv_column",
        "credit": "Apple",
    },
}
MIN_ENTRIES = {"tor": 100, "vpn": 1000, "datacenter": 5000, "crawlers": 10, "relay": 10000}
MIN_GEO_RANGES = 100000


def log(msg):
    print(f"[{time.strftime('%F %T')}] {msg}", file=sys.stderr, flush=True)


def http_get(url, method="GET", timeout=180):
    """Return (body bytes, headers dict). Replaced in tests."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https URLs above
        return r.read(), dict(r.headers.items())


class Lists:
    """Lists stored under <data>/lists."""

    def __init__(self, data_dir):
        self.dir = os.path.join(data_dir, "lists")
        self.geo_dir = os.path.join(self.dir, "geo")
        self.state_file = os.path.join(self.dir, "state.json")

    # ---- state ----
    def state(self):
        try:
            with open(self.state_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_state(self, st):
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f, indent=1)
        os.replace(tmp, self.state_file)

    # ---- anonymous networks ----
    def path(self, name):
        return os.path.join(self.dir, name + ".txt")

    def text(self, name):
        try:
            with open(self.path(name)) as f:
                t = f.read()
            return t or None
        except OSError:
            return None

    @staticmethod
    def parse(kind, text):
        raw = []
        if kind == "lines":
            raw = [line.split("#")[0].strip() for line in text.splitlines()]
        elif kind == "google_json":  # {"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}]}
            for p in json.loads(text).get("prefixes") or []:
                raw.append(p.get("ipv4Prefix") or p.get("ipv6Prefix") or "")
        elif kind == "first_csv_column":
            raw = [row[0] for row in csv.reader(io.StringIO(text)) if row]
        out, seen = [], set()
        for r in raw:
            n = norm_ip(r)
            if n and n not in seen:
                seen.add(n)
                out.append(n)
        return out

    @staticmethod
    def merge(entries):
        nets = [ipaddress.ip_network(e, strict=False) for e in entries]
        out = []
        for v in (4, 6):
            for n in ipaddress.collapse_addresses(x for x in nets if x.version == v):
                out.append(str(n.network_address) if n.num_addresses == 1 else str(n))
        return out

    def update_anon(self, name):
        src = ANON_SOURCES[name]
        entries = []
        for url in src["urls"]:
            body, _ = http_get(url)
            entries += self.parse(src["parser"], body.decode("utf-8", "replace"))
        if len(entries) < MIN_ENTRIES.get(name, 1):
            raise RuntimeError(f"{name}: only {len(entries)} entries - keeping the previous list")
        entries = self.merge(entries)
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.path(name) + ".tmp"
        with open(tmp, "w") as f:
            f.write("".join(e + "\n" for e in entries))
        os.replace(tmp, self.path(name))
        return len(entries)

    # ---- country database ----
    @staticmethod
    def _months():
        t = time.gmtime()
        y, m = t.tm_year, t.tm_mon
        out = []
        for _ in range(3):
            out.append(f"{y:04d}-{m:02d}")
            m -= 1
            if m == 0:
                y, m = y - 1, 12
        return out

    def _download_dbip(self, have=""):
        for ym in self._months():
            if ym == have:
                return ym, None
            url = DBIP_URL.format(ym)
            log("Downloading " + url)
            try:
                data, _ = http_get(url)
                if data:
                    return ym, gzip.decompress(data).decode("utf-8")
            except Exception as e:  # noqa: BLE001 - try the previous month
                log(f"  failed: {e}")
        raise RuntimeError("could not download the DB-IP country database")

    def _download_user(self, have=""):
        _, headers = http_get(UC_URL.format(4), method="HEAD")
        modified = {k.lower(): v for k, v in headers.items()}.get("last-modified", "")
        try:
            version = time.strftime("%Y-%m-%d", time.strptime(modified, "%a, %d %b %Y %H:%M:%S %Z"))
        except ValueError:
            version = time.strftime("%Y-%m-%d %H:%M")
        if version == have:
            return version, None
        parts = []
        for v in (4, 6):
            url = UC_URL.format(v)
            log("Downloading " + url)
            data, _ = http_get(url)
            parts.append(data.decode("utf-8"))
        return version, "\n".join(parts)

    def build_geo(self, version, text, source, min_ranges=MIN_GEO_RANGES):
        tmp_dir = self.geo_dir + ".new"
        shutil.rmtree(tmp_dir, ignore_errors=True)
        os.makedirs(tmp_dir + "/cc")
        db = sqlite3.connect(tmp_dir + "/geo.db")
        db.executescript(
            "CREATE TABLE v4(start INTEGER PRIMARY KEY, stop INTEGER, cc TEXT);"
            "CREATE TABLE v6(start TEXT PRIMARY KEY, stop TEXT, cc TEXT);"
        )
        handles = {}
        rows4, rows6, n = [], [], 0
        for row in csv.reader(io.StringIO(text)):
            if len(row) < 3:
                continue
            s, e, cc = row[0].strip(), row[1].strip(), row[2].strip().upper()
            if len(cc) != 2 or cc == "ZZ" or not cc.isalpha():
                continue
            try:
                a, b = ipaddress.ip_address(s), ipaddress.ip_address(e)
            except ValueError:
                continue
            if a.version != b.version or int(a) > int(b):
                continue
            if a.version == 4:
                rows4.append((int(a), int(b), cc))
            else:
                rows6.append((f"{int(a):032x}", f"{int(b):032x}", cc))
            f = handles.get(cc)
            if f is None:
                f = handles[cc] = open(f"{tmp_dir}/cc/{cc}.txt", "w")  # noqa: SIM115 - closed below
            for net in ipaddress.summarize_address_range(a, b):
                f.write((str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)) + "\n")
            n += 1
            if len(rows4) > 50000:
                db.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
                rows4 = []
            if len(rows6) > 50000:
                db.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
                rows6 = []
        db.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
        db.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
        db.commit()
        db.close()
        for f in handles.values():
            f.close()
        for cc in handles:  # merge adjacent / overlapping ranges per country
            path = f"{tmp_dir}/cc/{cc}.txt"
            with open(path) as f:
                nets = [ipaddress.ip_network(x.strip()) for x in f if x.strip()]
            with open(path, "w") as f:
                for v in (4, 6):
                    for net in ipaddress.collapse_addresses(x for x in nets if x.version == v):
                        f.write((str(net.network_address) if net.num_addresses == 1 else str(net)) + "\n")
        if n < min_ranges:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise RuntimeError(f"country database looks incomplete ({n} ranges) - keeping the one in use")
        old = self.geo_dir + ".old"
        shutil.rmtree(old, ignore_errors=True)
        if os.path.exists(self.geo_dir):
            os.rename(self.geo_dir, old)
        os.rename(tmp_dir, self.geo_dir)
        shutil.rmtree(old, ignore_errors=True)
        _lookup_cached.cache_clear()
        return n, len(handles)

    def update_geo(self, source, force=False):
        if source not in GEO_SOURCES:
            raise RuntimeError("unknown country database: " + source)
        st = self.state().get("geo") or {}
        have = st.get("version", "") if (st.get("source") == source and not force and self.geo_nets_available()) else ""
        version, text = (self._download_dbip if source == "dbip" else self._download_user)(have)
        if text is None:
            return {"source": source, "version": version, "updated": False}
        ranges, ccs = self.build_geo(version, text, source)
        return {"source": source, "version": version, "updated": True, "ranges": ranges, "countries": ccs}

    def geo_nets_available(self):
        return os.path.isdir(os.path.join(self.geo_dir, "cc"))

    def geo_nets(self, cc):
        try:
            with open(os.path.join(self.geo_dir, "cc", cc.upper() + ".txt")) as f:
                return [x.strip() for x in f if x.strip()]
        except OSError:
            return []

    def lookup(self, ip):
        db = os.path.join(self.geo_dir, "geo.db")
        try:
            st = os.stat(db)
        except OSError:
            return ""
        return _lookup_cached(db, st.st_mtime_ns, ip)

    # ---- update everything that is needed ----
    def update(self, names=None, geo_source="user", force=False):
        """Update the given lists (default: all). Returns {name: result}; errors are reported per list."""
        names = list(names or (["geo"] + list(ANON_SOURCES)))
        st = self.state()
        out = {}
        for name in names:
            try:
                if name == "geo":
                    r = self.update_geo(geo_source, force)
                    st["geo"] = {
                        "source": r["source"],
                        "version": r["version"],
                        "updated": int(time.time()),
                        "error": "",
                    }
                    out[name] = r
                elif name in ANON_SOURCES:
                    n = self.update_anon(name)
                    st[name] = {"entries": n, "updated": int(time.time()), "error": ""}
                    out[name] = {"entries": n, "updated": True}
                else:
                    raise RuntimeError("unknown list " + name)
                log(f"{name}: ok {out[name]}")
            except Exception as e:  # noqa: BLE001 - keep the list in use, report the error
                st.setdefault(name, {})["error"] = str(e)
                out[name] = {"error": str(e), "updated": False}
                log(f"{name}: ERROR {e}")
        self._save_state(st)
        return out

    def summary(self):
        st = self.state()
        out = {}
        for name in ["geo"] + list(ANON_SOURCES):
            s = dict(st.get(name) or {})
            if name == "geo":
                s["available"] = self.geo_nets_available()
            else:
                s["available"] = bool(self.text(name))
            out[name] = s
        return out


_PRIVATE = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


@lru_cache(maxsize=50000)
def _lookup_cached(db_path, _stamp, ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if any(a in n for n in _PRIVATE if n.version == a.version):
        return "LAN"
    try:
        db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
        try:
            if a.version == 4:
                r = db.execute(
                    "SELECT stop, cc FROM v4 WHERE start<=? ORDER BY start DESC LIMIT 1", (int(a),)
                ).fetchone()
                return r[1] if r and int(a) <= r[0] else ""
            k = f"{int(a):032x}"
            r = db.execute("SELECT stop, cc FROM v6 WHERE start<=? ORDER BY start DESC LIMIT 1", (k,)).fetchone()
            return r[1] if r and k <= r[0] else ""
        finally:
            db.close()
    except sqlite3.Error:
        return ""


def needed(cfg):
    """Which lists the config uses (to update only those, e.g. on a schedule)."""
    out = []
    c = cfg.get("countries") or {}
    if c.get("mode", "off") != "off" or any(
        (s or {}).get("setting") in ("own", "changes") for s in (c.get("sites") or {}).values()
    ):
        out.append("geo")
    a = cfg.get("anon") or {}
    cats = [x for x in ("tor", "vpn", "datacenter") if a.get(x, "off") != "off"]
    out += cats
    if cats and a.get("allow_crawlers", True):
        out.append("crawlers")
    if cats and a.get("allow_relay", True):
        out.append("relay")
    return out
