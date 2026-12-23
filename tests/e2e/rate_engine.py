# SPDX-License-Identifier: Apache-2.0
"""Rate limits under concurrent requests, at the engine (40-labels-rate.sh, "rate limits: concurrent requests").

Runs in a container that shares the engine's network namespace and talks to the inner ModSecurity vhost
127.0.0.1:8081, which takes the client address from X-Real-Ip: every check uses its own client address, and a
request can be held open (headers sent, body later) to be in progress while other requests are counted.

Expects these rules per collection C (resource, session, user), all for Host rate.localhost:
  /rlx-C/p/  limit 40, window 120          (counting)
  /rlx-C/a/  limit 1000, window 120        (another rule in the same record)
  /rlx-C/b/  limit 5, window 120, penalty 600
  /rlx-C/w/  limit 5, window 10            (window boundary)
  /rlx-C/f/  limit 1, window 120, penalty 600   (many simultaneous first hits)
  /rlx-C/v/  limit 2, window 10, penalty 30     (a ban across a window boundary)
  /rlx-C/k/  limit 15, window 10               (a steady client below the limit, across several windows)
Usage: python3 rate_engine.py [collection,...]  - prints PASS/FAIL lines, then a JSON line with the measurements.
"""

import http.client
import json
import socket
import sys
import threading
import time

H, PORT, HOST = "127.0.0.1", 8081, "rate.localhost"
_ip = [0]


def new_ip(c: str) -> str:
    _ip[0] += 1
    return f"10.{200 + 'rsu'.index(c[0])}.{_ip[0] // 250}.{_ip[0] % 250 + 1}"


def req(path: str, ip: str, method: str = "GET") -> tuple[int, int | None]:
    conn = http.client.HTTPConnection(H, PORT, timeout=60)
    conn.request(
        method,
        path,
        body=b"a" if method == "POST" else None,
        headers={"Host": HOST, "X-Real-Ip": ip, "Content-Type": "application/x-www-form-urlencoded"},
    )
    r = conn.getresponse()
    r.read()
    conn.close()
    ra = r.getheader("Retry-After")
    return r.status, int(ra) if ra and ra.lstrip("-").isdigit() else None


def held(path: str, ip: str) -> socket.socket:
    """Headers now (phase 1 runs and loads the record), the body later: the request is stored when it ends."""
    s = socket.create_connection((H, PORT), timeout=60)
    s.sendall(
        f"POST {path} HTTP/1.1\r\nHost: {HOST}\r\nX-Real-Ip: {ip}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\nConnection: close\r\n\r\n".encode()
    )
    return s


def finish(s: socket.socket) -> int:
    s.sendall(b"a")
    data = b""
    while b"\r\n" not in data:
        chunk = s.recv(200)
        if not chunk:
            break
        data += chunk
    s.close()
    return int(data.split(b" ")[1]) if data else 0


def parallel(n: int, fn, *args) -> list:
    out: list = []
    lock = threading.Lock()

    def run() -> None:
        r = fn(*args)
        with lock:
            out.append(r)

    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def allowed_before_429(path: str, ip: str, cap: int = 60) -> int:
    for i in range(cap):
        if req(path, ip)[0] == 429:
            return i
    return cap


results: dict[str, dict] = {}
fails = 0


def check(name: str, ok: bool, detail: object) -> None:
    global fails
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'} {name} ({detail})", flush=True)


def run(c: str) -> None:
    p, a, b, w, f, v = (f"/rlx-{c}/{x}/" for x in "pabwfv")
    m: dict = results.setdefault(c, {})

    # 1. N plain concurrent requests count N: 30 at once on a limit of 40 leave exactly 10
    rounds, answers = [], []
    for _ in range(3):
        ip = new_ip(c)
        answers.append(sorted(status for status, _ in parallel(30, req, p, ip, "POST")))
        rounds.append(allowed_before_429(p, ip))
    m["burst30_then_allowed"] = rounds
    # with the burst's answers: a round that allowed more is told apart from one whose burst was not all answered 200
    detail = {"allowed": rounds, "burst answers": [{s: a.count(s) for s in set(a)} for a in answers]}
    check(f"{c}: 30 concurrent requests count 30 (limit 40: 10 more allowed, 3 rounds)", rounds == [10] * 3, detail)

    # 2. requests in progress on another rule of the same record do not undo this rule's counting
    ip = new_ip(c)
    for _ in range(5):
        req(p, ip)
    socks = [held(a, ip) for _ in range(5)]
    time.sleep(0.5)
    for _ in range(20):
        req(p, ip)
    [finish(s) for s in socks]
    m["other_rule_in_progress_then_allowed"] = k = allowed_before_429(p, ip)
    check(f"{c}: requests in progress on another rule keep this rule's count (15 more allowed)", k == 15, k)

    ip = new_ip(c)
    socks = [held(a, ip) for _ in range(5)]
    time.sleep(0.5)
    for _ in range(20):
        req(p, ip)
    [finish(s) for s in socks]
    m["other_rule_before_counter_then_allowed"] = k = allowed_before_429(p, ip)
    check(f"{c}: requests in progress since before the counter existed keep it (20 more allowed)", k == 20, k)

    # 3. another rule's burst at the same time as this rule's burst
    ip = new_ip(c)
    both = threading.Thread(target=parallel, args=(30, req, a, ip, "POST"))
    both.start()
    parallel(30, req, p, ip, "POST")
    both.join()
    m["burst_with_other_rule_burst_then_allowed"] = k = allowed_before_429(p, ip)
    check(f"{c}: a burst next to another rule's burst counts 30 (10 more allowed)", k == 10, k)

    # 4. a request in progress since before the counter existed ends after the limit tripped: still blocked
    ip = new_ip(c)
    s = held(p, ip)
    time.sleep(0.5)
    seq = [req(p, ip)[0] for _ in range(42)]
    finish(s)
    after = req(p, ip)
    m["held_before_counter"] = {"first_429_at": seq.index(429) + 1 if 429 in seq else None, "after": after}
    check(f"{c}: blocked after a request in progress since before the counter ends", after[0] == 429, after)

    # 5. ban: a request in progress when the ban starts; the block holds at least until the window ends, and the
    # next blocked request sets the ban's end to the penalty again (sliding)
    ip = new_ip(c)
    for _ in range(3):
        req(b, ip)
    s = held(b, ip)
    time.sleep(0.5)
    seq = [req(b, ip) for _ in range(4)]
    finish(s)
    first, second = req(b, ip), req(b, ip)
    m["ban_in_progress"] = {"seq": seq, "after": [first, second]}
    check(
        f"{c}: ban + a request in progress: still blocked, until at least the window end",
        first[0] == 429 and (first[1] or 0) >= 100,
        first,
    )
    check(
        f"{c}: the next blocked request re-arms the ban (Retry-After about the penalty)",
        second[0] == 429 and 590 <= (second[1] or 0) <= 600,
        second,
    )

    # 6. many simultaneous first hits (all over the limit, none saw the episode logged): the stored counter must not
    # overflow - the client stays blocked
    ip = new_ip(c)
    req(f, ip)
    got = parallel(300, req, f, ip, "POST")
    time.sleep(0.3)
    after = [req(f, ip) for _ in range(5)]
    m["first_hits_300"] = {"refused": sum(1 for st, _ in got if st == 429), "after": after}
    check(
        f"{c}: 300 simultaneous first hits: still blocked, Retry-After about the penalty",
        all(st == 429 and 590 <= (ra or 0) <= 600 for st, ra in after),
        after,
    )

    # 7. a request in progress on another rule of the record does not keep a counter (or a block) past its window
    ip1, ip2 = new_ip(c), new_ip(c)
    socks = [held(a, ip1), held(a, ip2)]
    time.sleep(0.5)
    for _ in range(5):
        req(w, ip1)
    tripped = [req(w, ip2)[0] for _ in range(6)]
    [finish(s) for s in socks]
    time.sleep(11)  # the window (10 s) has ended
    k, released = allowed_before_429(w, ip1, 10), req(w, ip2)
    m["other_rule_then_window_end"] = {"allowed_after": k, "tripped": tripped, "released": released}
    check(f"{c}: a counter ends with its window after a request in progress on another rule (5 allowed)", k == 5, k)
    check(
        f"{c}: a block ends with its window after a request in progress on another rule",
        tripped[-1] == 429 and released[0] == 200,
        (tripped, released),
    )

    # 8. requests in progress across the end of a window (window 10 s) do not end the new window's block, and make it
    # only a little longer: each adds 2 s, however long it ran past (3 requests here: Retry-After at most 25, while
    # + window each would give about 40; 10. checks the flat 2 s with a long overrun). Timed to the clock: expiries
    # are whole seconds.
    # "crossing": the held requests end a second or more after the old window's end; "same second": they end in the
    # second the old window ends (an expiry equal to now is already expired for ModSecurity)
    for case, start, until in (("crossing", 0.4, 10.8), ("same second", 0.05, 10.05)):
        ip, ipb = new_ip(c), new_ip(c)
        time.sleep((start - time.time() % 1) % 1)
        t0 = time.time()
        req(w, ip)
        req(v, ipb)
        time.sleep(max(0.0, t0 + 9.3 - time.time()))
        socks = [held(w, ip) for _ in range(3)] + [held(v, ipb)]
        time.sleep(max(0.0, t0 + until - time.time()))  # the old window has ended
        seq = [req(w, ip)[0] for _ in range(7)]
        seqb = [req(v, ipb) for _ in range(3)]
        [finish(s) for s in socks]
        after, ban_after = req(w, ip), req(v, ipb)
        m[f"window_end_{case}"] = {"seq": seq, "after": after, "ban_seq": seqb, "ban_after": ban_after}
        check(
            f"{c}: requests in progress across a window end ({case}) do not end the block, nor stretch it",
            after[0] == 429 and after[1] is not None and after[1] <= 25,
            (seq, after),
        )
        check(
            f"{c}: requests in progress across a window end ({case}) do not end a ban",
            ban_after[0] == 429 and (ban_after[1] or 0) >= 25,
            (seqb, ban_after),
        )


def steady(c: str, out: dict) -> None:
    """One request every 0.8 s for 36 s (more than 3 windows of 10 s): at most 13 per window, below the limit of 15.
    A fixed window must reset at its end, so such a client is never refused (a rule that moved the window's end
    forward on every request near it would keep counting and refuse it)."""
    k, ip = f"/rlx-{c}/k/", new_ip(c)
    start, codes = time.time(), []
    while time.time() - start < 36:
        codes.append(req(k, ip)[0])
        time.sleep(max(0.0, start + 0.8 * len(codes) - time.time()))
    out[c] = codes


def overrun(c: str, out: dict) -> None:
    """A request held about 8.5 s past its window's end (window 10 s): the new window's block ends about 2 s after
    that window would have ended (a flat 2 s, however long the request ran past), never earlier, never by the
    overrun (about 9 s later)."""
    w, ip = f"/rlx-{c}/w/", new_ip(c)
    time.sleep((0.4 - time.time() % 1) % 1)
    t0 = time.time()
    req(w, ip)  # the window: expiry at the whole second t0 + 10 (rounded down)
    time.sleep(max(0.0, t0 + 9.3 - time.time()))
    s = held(w, ip)
    time.sleep(max(0.0, t0 + 10.8 - time.time()))  # the old window has ended: a new one starts
    seq = [req(w, ip)[0] for _ in range(6)]  # limit 5: the 6th is refused; the new window ends at about t0 + 21
    time.sleep(max(0.0, t0 + 19.0 - time.time()))  # the held request ends 8-9 s after the old window's end
    finish(s)
    released = None
    while time.time() - t0 < 40:
        if req(w, ip)[0] == 200:
            released = round(time.time() - t0, 1)
            break
        time.sleep(0.25)
    out[c] = {"seq": seq, "released_after": released}


colls = (sys.argv[1] if len(sys.argv) > 1 else "resource,session,user").split(",")
for coll in colls:
    run(coll)
# 9. a steady client below the limit, across several windows (the three collections at once, each its own client)
steady_codes: dict = {}
threads = [threading.Thread(target=steady, args=(c, steady_codes)) for c in colls]
for t in threads:
    t.start()
for t in threads:
    t.join()
for coll in colls:
    codes = steady_codes.get(coll, [])
    results.setdefault(coll, {})["steady_below_limit"] = {"requests": len(codes), "refused": codes.count(429)}
    check(
        f"{coll}: a steady client below the limit (1 request / 0.8 s, limit 15 per 10 s) is never refused",
        len(codes) >= 40 and 429 not in codes,
        f"{len(codes)} requests, {codes.count(429)} refused, first at {codes.index(429) + 1 if 429 in codes else '-'}",
    )
# 10. a request held about 8.5 s past its window's end (the three collections at once, each its own client)
overrun_res: dict = {}
threads = [threading.Thread(target=overrun, args=(c, overrun_res)) for c in colls]
for t in threads:
    t.start()
for t in threads:
    t.join()
for coll in colls:
    r = overrun_res.get(coll, {})
    results.setdefault(coll, {})["held_8s_past_window_end"] = r
    rel = r.get("released_after")
    check(
        f"{coll}: a request held 8.5 s past the window's end adds 2 s, not its overrun (block released 21-24.5 s)",
        r.get("seq", [0])[-1:] == [429] and rel is not None and 21 <= rel <= 24.5,
        r,
    )
print(json.dumps(results))
sys.exit(1 if fails else 0)
