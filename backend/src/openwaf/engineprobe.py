# SPDX-License-Identifier: Apache-2.0
"""Check that the running engine enforces engine authentication: requests without the engine key must get the key
gate's refusal (511 with X-OpenWAF-Engine-Auth: refused), a request with the key must not.

A safety net, not the primary control (that is the key gate in engine/waf-vhosts.conf, outside ModSecurity, where no
rule can reach it): run after every apply (a failure rolls the rules back) and by `openwaf status`. It catches what
the gate cannot: a missing or stale openwaf-gate.conf, an old engine/waf-vhosts.conf without the gate, a digest that
does not match the key file. It is not predictable: every check uses a random host name (under .invalid) and a
random path, a random X-Real-Ip, and also the Host of configured sites - like a forged request - so a rule cannot
answer 511 to "the check" alone.
"""

from __future__ import annotations

import http.client
import secrets
import time
import urllib.parse
from collections.abc import Callable

from .choices import ENGINE_AUTH_STATUS
from .enginekey import HEADER

TIMEOUT = 3.0  # per request
BUDGET = 15.0  # the whole check, retries included (it runs under the apply lock)
PAUSE = 0.5
ENFORCED, NOT_ENFORCED, UNKNOWN = "enforced", "not enforced", "unknown"
GATE_HEADER = "X-OpenWAF-Engine-Auth"  # "refused": only the key gate sets it (the plugin requires it too)
Result = tuple[str, str]  # (ENFORCED | NOT_ENFORCED | UNKNOWN, why - never the key)


def random_host() -> str:
    return f"{secrets.token_hex(8)}.openwaf-check.invalid"


def random_forged_ip() -> str:
    return f"198.51.100.{secrets.randbelow(254) + 1}"  # documentation range, like a forged X-Real-Ip


def random_path() -> str:
    return f"/{secrets.token_hex(6)}/{secrets.token_hex(4)}"


def _status(url: str, host: str, path: str, key: str, timeout: float) -> tuple[int, str]:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"invalid engine URL {url!r} (OPENWAF_ENGINE_URL)")
    cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = cls(parts.hostname, parts.port, timeout=timeout)
    try:
        # like a request forged by another container: a visitor address in X-Real-Ip, a browser's User-Agent
        headers = {"Host": host, "User-Agent": "Mozilla/5.0", "X-Real-Ip": random_forged_ip()}
        if key:
            headers[HEADER] = key
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        response.read(65536)
        return response.status, response.getheader(GATE_HEADER, "") or ""
    finally:
        conn.close()


def check_once(url: str, key: str, hosts: list[str], timeout: float = TIMEOUT) -> Result:
    """One round: a keyless request for a random host and for each of `hosts` (random paths), one keyed request."""
    try:
        for host in [random_host(), *hosts]:
            got, gate = _status(url, host, random_path(), "", timeout)
            if (got, gate) != (ENGINE_AUTH_STATUS, "refused"):
                return NOT_ENFORCED, (
                    f"a request without the engine key (Host {host}) got {got} ({GATE_HEADER}: {gate or '-'}), not "
                    f"the key gate's refusal ({ENGINE_AUTH_STATUS}, refused): the engine does not refuse "
                    "unauthenticated requests (engine/waf-vhosts.conf without the gate, openwaf-gate.conf edited?)"
                )
        if key and _status(url, random_host(), random_path(), key, timeout) == (ENGINE_AUTH_STATUS, "refused"):
            return (
                NOT_ENFORCED,
                "the engine refuses the backend's own engine key: openwaf-gate.conf does not hold its digest",
            )
    except (OSError, http.client.HTTPException, ValueError) as error:
        return UNKNOWN, f"cannot reach the engine at {url}: {error} (OPENWAF_ENGINE_URL)"
    return ENFORCED, ""


def check(
    url: str,
    key: str,
    hosts: list[str] | None = None,
    budget: float | None = None,
    once: Callable[..., Result] | None = None,
) -> Result:
    """check_once, retried within `budget` seconds (default BUDGET; right after a graceful reload an old Apache child
    may still answer)."""
    once = once or check_once
    end = time.monotonic() + (BUDGET if budget is None else budget)
    while True:
        left = end - time.monotonic()
        result = once(url, key, list(hosts or []), timeout=max(0.5, min(TIMEOUT, left)))
        if result[0] == ENFORCED or time.monotonic() + PAUSE >= end:
            return result
        time.sleep(PAUSE)
