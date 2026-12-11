# SPDX-License-Identifier: Apache-2.0
"""Prove that the engine enforces engine authentication: a request without the engine key must get 511, a request
with the key must not.

Checked after every apply (a failure rolls the rules back) and by `openwaf status`. It does not depend on knowing how
the protection could be undone - a custom rule that removes or rewrites the refusal, an engine running with
SecRuleEngine DetectionOnly, a hand-edited rule file, a digest that does not match the key file: whatever the cause,
the engine's answer shows it.
"""

from __future__ import annotations

import http.client
import time
import urllib.parse
from collections.abc import Callable

from .choices import ENGINE_AUTH_STATUS
from .enginekey import HEADER

PATH = "/.well-known/openwaf-auth-check"
HOST = "openwaf-auth-check.invalid"  # never a configured site
TIMEOUT = 3.0
ATTEMPTS = 12  # right after a graceful reload an old Apache child may still answer: retry for a few seconds
PAUSE = 0.5


def _status(url: str, key: str, timeout: float) -> int:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"invalid engine URL {url!r} (OPENWAF_ENGINE_URL)")
    cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = cls(parts.hostname, parts.port, timeout=timeout)
    try:
        headers = {"Host": HOST, "User-Agent": "openwaf-auth-check"}
        if key:
            headers[HEADER] = key
        conn.request("GET", PATH, headers=headers)
        response = conn.getresponse()
        response.read(65536)
        return response.status
    finally:
        conn.close()


def check_once(url: str, key: str, timeout: float = TIMEOUT) -> str:
    """Empty = enforced; otherwise why not (never contains the key)."""
    try:
        keyless = _status(url, "", timeout)
        keyed = _status(url, key, timeout) if key else ENGINE_AUTH_STATUS
    except (OSError, http.client.HTTPException, ValueError) as error:
        return f"cannot reach the engine at {url} to check its authentication: {error} (OPENWAF_ENGINE_URL)"
    if keyless != ENGINE_AUTH_STATUS:
        return (
            f"a request without the engine key got {keyless} from the engine, not {ENGINE_AUTH_STATUS}: the engine "
            "does not refuse unauthenticated requests (a custom rule that removes or changes the refusal, "
            "MODSEC_RULE_ENGINE other than On, hand-edited rule files?)"
        )
    if key and keyed == ENGINE_AUTH_STATUS:
        return "the engine refuses the backend's own engine key: the rules do not hold its digest"
    return ""


def check(
    url: str,
    key: str,
    attempts: int = ATTEMPTS,
    pause: float = PAUSE,
    once: Callable[[str, str], str] | None = None,
) -> str:
    """check_once, retried for a few seconds (graceful reload); returns the last problem ("" = enforced)."""
    once = once or check_once
    problem = ""
    for attempt in range(max(1, attempts)):
        problem = once(url, key)
        if not problem:
            return ""
        if attempt + 1 < attempts:
            time.sleep(pause)
    return problem
