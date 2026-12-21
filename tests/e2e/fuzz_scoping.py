# SPDX-License-Identifier: Apache-2.0
"""App scoping fuzz through the real stack (90-apps-scoping.sh; runs in the backend container).

Seeded random requests - hosts in any case, with a port, one or two trailing dots; paths with prefixes that are and
are not path segments, other case, %XX, dot segments, `//`, `;`, trailing slashes - on both WAF entrypoints (web,
websecure). For every request:
- Traefik's pick: the X-Route header the picked router's middleware adds (none: 404 / blocked - skipped);
- the engine's settings: the custom rule 1000 logs them (no log entry with the request passed = the engine was off).
Checks:
1. NEVER LOOSER: per setting, the engine's settings are at least as strict as those of the app of the route Traefik
   picked (mode block > monitor > off, paranoia higher, threshold / body / args lower);
2. the engine == the model (openwaf.scoping.effective with the applied plan) for every logged request.
Usage: python fuzz_scoping.py SEED COUNT [--fixed] [--no-rv7] [--min-off N]  ->  JSON summary on stdout, exit 1 on
any violation. --no-rv7: rv7's routers were removed (no request to it); --min-off N: at least N requests must have
been answered with the engine off (an app in mode off really switches the engine off).
"""

import http.client
import json
import random
import socket
import ssl
import sys
import time

from openwaf import apps, collector, config, scoping

AUDIT_LOG = "/var/log/modsec/audit.log"
CONFIG = "/data/openwaf.yml"
STATE = "/data/state"
TRAEFIK = "traefik"
HOSTS = ["s1.fuzz.localhost", "s2.fuzz.localhost", "s3.fuzz.localhost", "s4.fuzz.localhost", "rv1.rv.localhost",
         "rv2.rv.localhost", "rv6.rv.localhost", "rv8.rv.localhost", "rv9a.rv.localhost",
         "rv9b.rv.localhost"]  # fmt: skip
BARE_HOSTS = ["rv5.rv.localhost", "rv10.rv.localhost"]  # a router-level WAF on the bare entrypoint (no entrypoint WAF)
STREAM_HOSTS = ["rv7.rv.localhost"]  # the stream entrypoint (WAF): a HostRegexp OpenWAF cannot evaluate
PREFIXES = ["", "/api", "/API", "/api/admin", "/api/adminx", "/apiary", "/pub", "/pubx", "/Pub", "/x", "/x/yy",
            "/x/yyz", "/X/yy", "/xy", "/zzz"]  # fmt: skip
SUFFIXES = ["", "/", "/a", "//b", "/../api", "/./c", "/%2e%2e/api", "%2Fd", ";e=1", "/f;g", "/%61pi", "/..",
            "/x/../yy", "?q=1", "/%7e", "//", "/h/../../api/admin", "/%2e", "/.;", "/%00", "/%3b", "/%2561",
            "\\", "/;", "?x=/../"]  # fmt: skip
HOST_SUFFIXES = [".", "..", ":80", ":443", ":", ":abc", ".:80", ":080", ":99999", ":80:80"]
# fixed cases: each would catch a scoping mistake (case-folded prefixes, no unclean check, prefix length instead of
# priority, entrypoints merged the wrong way, two trailing dots, a port)
FIXED = [
    ("s1.fuzz.localhost", "/API/admin", "web"),
    ("s1.fuzz.localhost", "/api/ADMIN", "web"),
    ("s1.fuzz.localhost", "//api/admin", "web"),
    ("s1.fuzz.localhost", "/api/x/../admin", "web"),
    ("s1.fuzz.localhost", "/%61pi/admin", "websecure"),
    ("s1.fuzz.localhost", "/api/adminx", "web"),
    ("s1.fuzz.localhost", "/api;x/admin", "web"),
    ("S1.FUZZ.LOCALHOST:443", "/api/admin/x", "websecure"),
    ("s1.fuzz.localhost.", "/api/x", "web"),
    ("s1.fuzz.localhost..", "/api/admin", "web"),
    ("s2.fuzz.localhost", "/pub/x", "web"),
    ("s2.fuzz.localhost", "/pub/x", "websecure"),
    ("s2.fuzz.localhost", "/x", "websecure"),
    ("s3.fuzz.localhost", "/x/yy/1", "web"),
    ("s3.fuzz.localhost", "/x/yy", "websecure"),
    ("s3.fuzz.localhost", "/x/yyz", "web"),
    ("s4.fuzz.localhost", "/api/x", "web"),
    ("s4.fuzz.localhost", "/x", "websecure"),
    # review of #68, one per finding
    ("rv1.rv.localhost", "/pub/x", "websecure"),  # F1: HTTPS /pub goes to the TLS root (block p4)
    ("rv2.rv.localhost", "/x", "web"),  # F2: the catch-all on web (the host's own settings)
    ("rv5.rv.localhost", "/api/x", "bare"),  # F3: stripPrefix before a router-level WAF
    ("rv5.rv.localhost", "/api/api/x", "bare"),
    ("rv6.rv.localhost", "/x", "web"),  # F12: a HostRegexp with parentheses outranks Host()
    ("rv7.rv.localhost", "/x", "stream"),  # F12: a POSIX class
    ("rv8.rv.localhost", "/x", "web"),  # F11: a catch-all with the same priority
    ("rv9b.rv.localhost", "/x", "web"),  # F13: an automatic member
    ("rv10.rv.localhost", "/x", "bare"),  # review of #74 F1: a catch-all inspected through a chain
    ("rv10.rv.localhost", "/api/x", "bare"),
]
MODE_OFF = "off"


class SniConnection(http.client.HTTPSConnection):
    """HTTPS to Traefik with the SNI of the tested host (Traefik answers 421 when SNI and Host differ)."""

    def __init__(self, sni: str) -> None:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(TRAEFIK, 443, context=context, timeout=10)
        self.sni = sni

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.sni)  # type: ignore[attr-defined]


def send(host: str, path: str, entrypoint: str, marker: str) -> tuple[int, str]:
    target = path + ("&" if "?" in path else "?") + "fz=" + marker
    sni = host.split(":")[0].rstrip(".").lower() or "x"
    port = {"bare": 81, "stream": 82}.get(entrypoint, 80)
    conn = SniConnection(sni) if entrypoint == "websecure" else http.client.HTTPConnection(TRAEFIK, port, timeout=10)
    try:
        conn.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("User-Agent", "openwaf-scoping-fuzz")
        conn.endheaders()
        response = conn.getresponse()
        response.read()
        return response.status, response.getheader("X-Route") or ""
    finally:
        conn.close()


def random_case(rng: random.Random) -> tuple[str, str, str]:
    special = rng.choice(["bare", "stream"] if STREAM_HOSTS else ["bare"]) if rng.random() < 0.12 else ""
    host = rng.choice({"bare": BARE_HOSTS, "stream": STREAM_HOSTS}.get(special, HOSTS))
    if rng.random() < 0.2:
        host = "".join(c.upper() if rng.random() < 0.5 else c for c in host)
    if rng.random() < 0.15:
        host += rng.choice(HOST_SUFFIXES)
    path = rng.choice(PREFIXES) + rng.choice(SUFFIXES) + rng.choice(["", "", rng.choice(SUFFIXES)])
    if not path.startswith("/"):
        path = "/" + path
    return host, path, special or rng.choice(["web", "websecure"])


def probes() -> dict[str, dict[str, str]]:
    """marker -> {m, p, t, b, a, uri, host, raw} from the engine's audit log (rule 1000)."""
    out: dict[str, dict[str, str]] = {}
    with open(AUDIT_LOG, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "scoping probe" not in line or "fz=" not in line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            request = entry.get("request") or {}
            parts = str(request.get("request_line") or "").split(" ")
            uri = parts[1] if len(parts) > 1 else ""
            marker = uri.rsplit("fz=", 1)[-1]
            headers = request.get("headers") or {}
            host = next((str(v) for k, v in headers.items() if k.lower() == "host"), "")
            raw = next((str(v) for k, v in headers.items() if k.lower() == "x-openwaf-raw-path"), "")
            for message in collector.parse_messages((entry.get("audit_data") or {}).get("messages")):
                if message["id"] == "1000":
                    values = dict(part.split("=", 1) for part in message["data"].split() if "=" in part)
                    out[marker] = {**values, "uri": uri, "host": host, "raw": raw}
    return out


def engine_settings(values: dict[str, str] | None) -> dict[str, object]:
    if values is None:
        return {"mode": MODE_OFF}
    return {
        "mode": "monitor" if values["m"] == "1" else "block",
        "paranoia": int(values["p"]),
        "inbound_threshold": int(values["t"]),
        "body_bytes": int(values["b"]),
        "args": int(values["a"]),
    }


def looser(engine: dict[str, object], want: dict[str, object]) -> list[str]:
    if engine["mode"] == MODE_OFF or want["mode"] == MODE_OFF:
        return ["mode"] if apps.stricter("mode", want["mode"], engine["mode"]) else []
    out = [k for k in ("mode", "paranoia", "body_bytes", "args") if apps.stricter(k, want[k], engine[k])]
    if engine["mode"] == "block" and apps.stricter("inbound_threshold", want["inbound_threshold"],
                                                   engine["inbound_threshold"]):  # fmt: skip
        out.append("inbound_threshold")
    return out


def main() -> int:
    seed, count = int(sys.argv[1]), int(sys.argv[2])
    rng = random.Random(seed)
    no_rv7 = "--no-rv7" in sys.argv
    if no_rv7:
        STREAM_HOSTS.clear()
    min_off = int(sys.argv[sys.argv.index("--min-off") + 1]) if "--min-off" in sys.argv else 0
    cases = [c for c in FIXED if not (no_rv7 and c[0].startswith("rv7."))] if "--fixed" in sys.argv else []
    cases += [random_case(rng) for _ in range(count)]
    cfg = config.load(CONFIG)
    plan = scoping.load_applied(STATE)
    assert plan and plan["hosts"], "no applied app plan"
    route_settings = {}
    for name, app in cfg.apps.items():
        for route in app.routes:
            route_settings[route.key] = apps.app_settings(cfg, name)
    sent = []
    run = f"{seed}-{int(time.time())}"
    for n, (host, path, entrypoint) in enumerate(cases):
        marker = f"{run}-{n}"
        try:
            status, picked = send(host, path, entrypoint, marker)
        except (OSError, http.client.HTTPException, ValueError):  # a request Traefik or the client refuses
            status, picked = 0, ""
        sent.append({"host": host, "path": path, "entrypoint": entrypoint, "marker": marker, "status": status,
                     "picked": picked})  # fmt: skip
    time.sleep(2)
    logged = probes()
    stats = {"seed": seed, "requests": len(sent), "routed": 0, "skipped": 0, "engine_off": 0, "violations": [],
             "model_mismatches": [], "picked": {}}  # fmt: skip
    for case in sent:
        if not case["picked"] or case["status"] != 200:
            stats["skipped"] += 1
            continue
        stats["routed"] += 1
        stats["picked"][case["picked"]] = stats["picked"].get(case["picked"], 0) + 1
        values = logged.get(case["marker"])
        engine = engine_settings(values)
        stats["engine_off"] += engine["mode"] == MODE_OFF
        picked = case["picked"]
        # a router without a fixed host (catch:<host>): not an app - the host's own settings
        want = apps.host_settings(cfg, picked[6:]) if picked.startswith("catch:") else route_settings[picked]
        bad = looser(engine, want)
        if bad:
            stats["violations"].append({**case, "engine": engine, "route": want, "looser": bad})
        if values is not None:
            model = scoping.effective(plan, values["host"], values["uri"], values["raw"] == "clean")
            if model is not None:
                expect = {k: model[k] for k in ("mode", "paranoia", "body_bytes", "args")}
                got = {k: engine[k] for k in ("mode", "paranoia", "body_bytes", "args")}
                if expect != got:
                    stats["model_mismatches"].append({**case, "engine": engine, "model": model, "uri": values["uri"]})
    stats["violations"] = stats["violations"][:20]
    stats["model_mismatches"] = stats["model_mismatches"][:20]
    print(json.dumps(stats, indent=1))
    ok = not stats["violations"] and not stats["model_mismatches"] and stats["routed"] >= len(sent) // 3
    ok = ok and stats["engine_off"] >= min_off
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
