# SPDX-License-Identifier: Apache-2.0
"""Update notice: `openwaf serve` asks GitHub at most once a day (plus a random delay) whether a newer OpenWAF for
Traefik release exists; the admin can also ask now ("Check now": check_now, at most once a minute). It only TELLS the
admin (status, CLI, REST, MCP, web UI) and names the host command that upgrades (deploy/upgrade.sh, run by the admin) -
the backend never downloads or installs anything.

What is sent: one HTTPS GET to api.github.com (TLS verified, no redirects followed, one 10 s deadline for the whole
request - DNS, connect, TLS, headers and body) with a generic User-Agent - no install id, host name, version, config,
cookie or ETag. GitHub sees the server's IP address. `update_check: false` in openwaf.yml = no request at all.

What is kept from the answer: only the version, after a strict check (`vX.Y.Z`), and the publication date when it is
a plain timestamp. The release-notes link is built here from that version - the answer's URLs and text are never used.
Whether an update is available is decided when the status is read (an upgrade clears the notice at once). The state
is <data>/state/update-check.json; a damaged state file never breaks the status and never stops the checks.
"""

from __future__ import annotations

import fcntl
import json
import logging
import math
import os
import random
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from .util import run_with_deadline

log = logging.getLogger(__name__)

REPO = "zeeemughal/openwaf-traefik"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES = f"https://github.com/{REPO}/releases/tag/v"
USER_AGENT = "openwaf-update-check"
TIMEOUT = 10.0  # seconds for the whole request: DNS, connect, TLS, headers and the body
MAX_BYTES = 64 * 1024  # a real answer is ~20 KB; anything larger is refused
CHUNK = 8192
INTERVAL = 86400.0  # at most one request a day
JITTER = 3600.0  # random extra delay per round, so installations do not all ask at the same minute
FIRST_RUN = (300.0, 3600.0)  # never checked: the first request 5-60 minutes after the start
RECHECK_CONFIG = 600.0  # off or an invalid openwaf.yml: read the setting again after this many seconds
MAX_TIME = 2.0**53  # larger "timestamps" in the state file are damage, not time
STATE_FILE = "update-check.json"
LOCK_FILE = "update-check.lock"  # one check at a time (serve, CLI, REST, MCP), and the state written by one of them
COOLDOWN = 60.0  # "Check now": at most one request a minute (GitHub's unauthenticated rate limit is per IP address)
UPGRADE_COMMAND = "cd <checkout>/deploy && sudo ./upgrade.sh v"  # the backend does not know where the checkout is

_NUM = r"(0|[1-9][0-9]{0,5})"
VERSION_RE = re.compile(rf"\A{_NUM}\.{_NUM}\.{_NUM}\Z", re.ASCII)
TAG_RE = re.compile(rf"\Av{_NUM}\.{_NUM}\.{_NUM}\Z", re.ASCII)
PUBLISHED_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z", re.ASCII)
CONFIG_INVALID = "config_invalid"


class CheckError(Exception):
    """A check that did not give an answer: the message is ours (never text from the server)."""


@dataclass
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


Fetcher = Callable[[str, dict[str, str]], Response]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # a 3xx becomes an HTTPError (= could not check)
        return None


def _set_timeout(response: Any, seconds: float) -> None:
    """Lower the socket timeout of a response to what is left of the deadline (best effort: http.client internals)."""
    sock = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
    if sock is not None:
        try:
            sock.settimeout(max(0.05, seconds))
        except OSError:
            pass


def _read_capped(response: Any, cap: int, deadline: float) -> bytes:
    """The body, at most `cap` bytes, finished before `deadline` (time.monotonic): a server that sends one byte at a
    time cannot hold the check open beyond it."""
    length = response.headers.get("Content-Length")
    if length and length.strip().isdigit() and int(length) > cap:
        raise CheckError("answer too large")
    body = bytearray()
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise CheckError("timed out")
        _set_timeout(response, left)
        try:
            chunk: bytes = response.read1(CHUNK)  # one receive at most: the deadline is checked between them
        except TimeoutError:  # the socket timeout was lowered to the time left
            raise CheckError("timed out") from None
        if not chunk:
            return bytes(body)
        body += chunk
        if len(body) > cap:
            raise CheckError("answer too large")


def https_get(url: str, headers: dict[str, str], timeout: float = TIMEOUT, cap: int = MAX_BYTES) -> Response:
    """GET `url` over verified TLS, no redirects, body capped at `cap` bytes, the whole request (DNS lookup, connect,
    TLS, headers, body) within `timeout` seconds: it runs in a worker the caller stops waiting for at the deadline
    (util.run_with_deadline). HTTP errors (403, 429, ...) come back as a Response; network / TLS problems raise.
    Tests pass their own fetcher to UpdateCheck (and block this one)."""
    try:
        return run_with_deadline(lambda: _get(url, headers, timeout, cap), timeout)
    except TimeoutError:
        raise CheckError("timed out") from None


def _get(url: str, headers: dict[str, str], timeout: float, cap: int) -> Response:
    deadline = time.monotonic() + timeout
    tls = urllib.request.HTTPSHandler(context=ssl.create_default_context())  # verifies the certificate and host name
    opener = urllib.request.build_opener(_NoRedirect(), tls)
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            return Response(response.status, dict(response.headers.items()), _read_capped(response, cap, deadline))
    except urllib.error.HTTPError as error:
        with error:
            return Response(error.code)


def parse_version(text: Any) -> tuple[int, int, int] | None:
    """`X.Y.Z` -> (X, Y, Z); anything else (`0+unknown`, `1.2`, `1.2.3-rc1`, `01.2.3`) -> None."""
    match = VERSION_RE.match(text) if isinstance(text, str) else None
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _published(value: Any) -> str:
    return value if isinstance(value, str) and PUBLISHED_RE.match(value) else ""


def parse_answer(body: bytes) -> dict[str, str]:
    """The release JSON -> {"latest": "X.Y.Z", "published_at": "..." or ""}; CheckError when it is not a plain,
    published release with a `vX.Y.Z` tag."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise CheckError("invalid answer (not JSON)") from None
    if not isinstance(data, dict):
        raise CheckError("invalid answer (not a release)")
    if data.get("draft") or data.get("prerelease"):
        raise CheckError("invalid answer (draft or pre-release)")
    tag = data.get("tag_name")
    match = TAG_RE.match(tag) if isinstance(tag, str) else None
    if not match:
        raise CheckError("invalid answer (the tag is not vX.Y.Z)")
    return {
        "latest": f"{int(match[1])}.{int(match[2])}.{int(match[3])}",
        "published_at": _published(data.get("published_at")),
    }


def release_url(version: str) -> str:
    """The release notes of `version` (validated): built here, never taken from GitHub's answer."""
    if not parse_version(version):
        raise ValueError(f"not a version: {version!r}")
    return RELEASES + version


def request_headers() -> dict[str, str]:
    """Always the same: nothing that could tell installations apart."""
    return {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}


def _number(value: Any) -> float:
    """A timestamp from the state file: finite, 0 <= t < 2**53, else 0 (Infinity / NaN / 1e400 / a list = damage)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0.0
    number = float(value)
    return number if math.isfinite(number) and 0 <= number < MAX_TIME else 0.0


def check(state: dict[str, Any], fetcher: Fetcher, now: float) -> dict[str, Any]:
    """One request; returns the new state. Never raises. A failed check keeps the last version found."""
    known = str(state["latest"]) if parse_version(state.get("latest")) else ""
    new: dict[str, Any] = {
        "checked_at": int(now),
        "ok": False,
        "error": "",
        "latest": known,
        "published_at": _published(state.get("published_at")) if known else "",
        "last_ok_at": int(_number(state.get("last_ok_at"))),
    }
    try:
        response = fetcher(API_URL, request_headers())
        if response.status == 200:
            new.update(parse_answer(response.body))
        elif response.status in (403, 429):
            raise CheckError(f"GitHub refused the request (HTTP {response.status}, probably its rate limit)")
        elif response.status == 404:
            raise CheckError("no release found (HTTP 404)")
        else:
            raise CheckError(f"unexpected answer (HTTP {int(response.status)})")
    except CheckError as error:
        new["error"] = str(error)
    except (OSError, ValueError) as error:  # URLError, timeouts, TLS errors, http.client errors
        reason = getattr(error, "reason", None) or error  # only the class: a proxy's reason text is not ours
        new["error"] = f"network error ({type(reason).__name__})"
    except Exception as error:  # keep the serve loop alive, whatever the fetcher did
        new["error"] = f"check failed: {type(error).__name__}"
    else:
        new["ok"] = True
        new["last_ok_at"] = int(now)
    return new


def state_path(state_dir: str) -> str:
    return os.path.join(state_dir, STATE_FILE)


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def read_state(state_dir: str) -> dict[str, Any]:
    """The last check; {} when missing or damaged (Infinity / NaN, not an object, ...)."""
    try:
        with open(state_path(state_dir), encoding="utf-8") as f:
            state = json.load(f, parse_constant=_no_constant)
    except (OSError, ValueError, RecursionError):
        return {}
    return state if isinstance(state, dict) else {}


@contextmanager
def _locked(state_dir: str) -> Iterator[None]:
    """Only one check (and state write) at a time, across processes: `openwaf serve`'s schedule and "Check now"."""
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, LOCK_FILE), "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _log_result(state: dict[str, Any]) -> None:
    if state["ok"]:
        log.info("update check: latest release %s", state["latest"] or "-")
    else:
        log.info("update check: could not check: %s", state["error"])


def check_now(state_dir: str, fetcher: Fetcher | None = None, clock: Callable[[], float] = time.time) -> dict[str, Any]:
    """The "Check now" button: one request without waiting for the daily schedule - unless the last check (by anyone)
    was less than COOLDOWN seconds ago. The caller has already read `update_check` (off: no request). Returns
    {"checked": True} or {"checked": False, "retry_after": seconds}; the result is in the state (status). The daily
    schedule is not moved."""
    with _locked(state_dir):
        state = read_state(state_dir)
        now = clock()
        since = now - _number(state.get("checked_at"))
        if 0 <= since < COOLDOWN:  # a checked_at in the future (the clock went back) does not block the button
            return {"checked": False, "retry_after": max(1, math.ceil(COOLDOWN - since))}
        new = check(state, fetcher or https_get, now)
        if _number(state.get("next_check")):
            new["next_check"] = int(_number(state.get("next_check")))
        save_state(state_dir, new)
    _log_result(new)
    return {"checked": True}


def save_state(state_dir: str, state: dict[str, Any]) -> None:
    os.makedirs(state_dir, exist_ok=True)
    path = state_path(state_dir)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)


class UpdateCheck:
    """One per `openwaf serve` process. `enabled` reads openwaf.yml's `update_check` (False or an unreadable config:
    no request). The schedule runs on `monotonic` (a wall-clock jump does not move it); `clock` only dates the
    checks. `fetcher`, `clock`, `monotonic` and `jitter_fn` are replaced in tests - there is no setting for another
    URL."""

    def __init__(
        self,
        state_dir: str,
        enabled: Callable[[], bool],
        fetcher: Fetcher | None = None,
        clock: Callable[[], float] = time.time,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.state_dir = state_dir
        self.enabled = enabled
        self.fetcher = fetcher
        self.clock = clock
        self.jitter_fn = jitter_fn
        self.monotonic = monotonic
        self._skipped = ""  # the last reason a due check was skipped (logged once per change)
        now = clock()
        # a checked_at in the future (the clock was ahead) counts as now: it must not silence the checks for a year
        last = min(_number(read_state(state_dir).get("checked_at")), now)
        # after a restart keep the rhythm (a restart loop must not ask more often); never checked: a little later
        wait = max(0.0, last + self._delay() - now) if last else jitter_fn(*FIRST_RUN)
        self.next_run = monotonic() + wait

    def _delay(self) -> float:
        return INTERVAL + self.jitter_fn(0.0, JITTER)

    def _skip(self, reason: str) -> None:
        if reason != self._skipped:
            log.info("update check skipped: %s", reason)
            self._skipped = reason
        self.next_run = self.monotonic() + RECHECK_CONFIG

    def tick(self) -> dict[str, Any] | None:
        """Run the check if it is due and allowed; returns the new state, else None."""
        if self.monotonic() < self.next_run:
            return None
        try:
            allowed = self.enabled()
        except Exception as error:  # an invalid openwaf.yml: we do not know the admin's choice -> no request
            self._skip(f"openwaf.yml is invalid ({type(error).__name__})")
            return None
        if not allowed:
            self._skip("update_check: false")
            return None
        self._skipped = ""
        with _locked(self.state_dir):
            state = check(read_state(self.state_dir), self.fetcher or https_get, self.clock())
            delay = self._delay()
            self.next_run = self.monotonic() + delay
            state["next_check"] = int(self.clock() + delay)
            save_state(self.state_dir, state)
        _log_result(state)
        return state


def status(state_dir: str, enabled: bool, current: str, reason: str = "") -> dict[str, Any]:
    """For `openwaf status`, REST and MCP: the last check and whether a newer release than `current` exists. Off:
    only that (`reason` = CONFIG_INVALID when openwaf.yml could not be read)."""
    out: dict[str, Any] = {"enabled": enabled, "current": current}
    if not enabled:
        if reason:
            out["reason"] = reason
        return out
    state = read_state(state_dir)
    latest = str(state["latest"]) if parse_version(state.get("latest")) else ""
    running, newest = parse_version(current), parse_version(latest)
    available = bool(running and newest and newest > running)
    out.update(
        {
            "latest": latest,
            "update_available": available,
            "release_url": release_url(latest) if available else "",
            "upgrade_command": UPGRADE_COMMAND + latest if available else "",
            "published_at": _published(state.get("published_at")) if latest else "",
            "checked_at": int(_number(state.get("checked_at"))),
            "next_check": int(_number(state.get("next_check"))),
            "ok": state.get("ok") is True,
            "error": str(state.get("error") or "")[:200],
        }
    )
    if not running:
        out["note"] = "the running version is unknown (a development build): no comparison"
    return out
