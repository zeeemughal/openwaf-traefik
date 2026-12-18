# SPDX-License-Identifier: Apache-2.0
"""Update notice: `openwaf serve` asks GitHub at most once a day (plus a random delay) whether a newer OpenWAF for
Traefik release exists. It only TELLS the admin (status, CLI, REST, MCP, web UI) - it never downloads or installs
anything.

What is sent: one HTTPS GET to api.github.com (TLS verified, no redirects followed) with a generic User-Agent and,
after the first answer, the ETag GitHub gave (If-None-Match). No install id, host name, version or config. GitHub sees
the server's IP address. `update_check: false` in openwaf.yml = no request at all.

What is kept from the answer: only the version, after a strict check (`vX.Y.Z`), and the publication date when it is
a plain timestamp. The release-notes link is built here from that version - the answer's URLs and text are never used.
Whether an update is available is decided when the status is read (an upgrade clears the notice at once). The state
is <data>/state/update-check.json.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger(__name__)

REPO = "zeeemughal/openwaf-traefik"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES = f"https://github.com/{REPO}/releases/tag/v"
USER_AGENT = "openwaf-update-check"
TIMEOUT = 10.0
MAX_BYTES = 64 * 1024  # a real answer is a few KB; anything larger is refused unread
INTERVAL = 86400.0  # at most one request a day
JITTER = 3600.0  # random extra delay per round, so installations do not all ask at the same minute
FIRST_RUN = (300.0, 3600.0)  # never checked: the first request 5-60 minutes after the start
STATE_FILE = "update-check.json"

_NUM = r"(0|[1-9][0-9]{0,5})"
VERSION_RE = re.compile(rf"\A{_NUM}\.{_NUM}\.{_NUM}\Z", re.ASCII)
TAG_RE = re.compile(rf"\Av{_NUM}\.{_NUM}\.{_NUM}\Z", re.ASCII)
ETAG_RE = re.compile(r'\A(W/)?"[\x21\x23-\x7e]{1,128}"\Z', re.ASCII)
PUBLISHED_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z", re.ASCII)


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


def _read_capped(response: Any, cap: int) -> bytes:
    length = response.headers.get("Content-Length")
    if length and length.strip().isdigit() and int(length) > cap:
        raise CheckError("answer too large")
    body: bytes = response.read(cap + 1)
    if len(body) > cap:
        raise CheckError("answer too large")
    return body


def https_get(url: str, headers: dict[str, str], timeout: float = TIMEOUT, cap: int = MAX_BYTES) -> Response:
    """GET `url` over verified TLS, no redirects, body capped at `cap` bytes. HTTP errors (304, 403, ...) come back
    as a Response; network / TLS problems raise. Tests pass their own fetcher to UpdateCheck (and block this one)."""
    tls = urllib.request.HTTPSHandler(context=ssl.create_default_context())  # verifies the certificate and host name
    opener = urllib.request.build_opener(_NoRedirect(), tls)
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            return Response(response.status, dict(response.headers.items()), _read_capped(response, cap))
    except urllib.error.HTTPError as error:
        with error:
            return Response(error.code, dict(error.headers.items()) if error.headers else {})


def parse_version(text: Any) -> tuple[int, int, int] | None:
    """`X.Y.Z` -> (X, Y, Z); anything else (`0+unknown`, `1.2`, `1.2.3-rc1`, `01.2.3`) -> None."""
    match = VERSION_RE.match(text) if isinstance(text, str) else None
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def parse_answer(body: bytes) -> dict[str, str]:
    """The release JSON -> {"latest": "X.Y.Z", "published_at": "..." or ""}; CheckError when it is not a plain,
    published release with a `vX.Y.Z` tag."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise CheckError("invalid answer (not JSON)") from None
    if not isinstance(data, dict):
        raise CheckError("invalid answer (not a release)")
    if data.get("draft") is True or data.get("prerelease") is True:
        raise CheckError("invalid answer (draft or pre-release)")
    tag = data.get("tag_name")
    match = TAG_RE.match(tag) if isinstance(tag, str) else None
    if not match:
        raise CheckError("invalid answer (the tag is not vX.Y.Z)")
    published = data.get("published_at")
    return {
        "latest": f"{int(match[1])}.{int(match[2])}.{int(match[3])}",
        "published_at": published if isinstance(published, str) and PUBLISHED_RE.match(published) else "",
    }


def release_url(version: str) -> str:
    """The release notes of `version` (validated): built here, never taken from GitHub's answer."""
    if not parse_version(version):
        raise ValueError(f"not a version: {version!r}")
    return RELEASES + version


def request_headers(state: dict[str, Any]) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    etag = state.get("etag")
    if isinstance(etag, str) and ETAG_RE.match(etag) and parse_version(state.get("latest")):
        headers["If-None-Match"] = etag
    return headers


def check(state: dict[str, Any], fetcher: Fetcher, now: float) -> dict[str, Any]:
    """One request; returns the new state. Never raises. A failed check keeps the last version found."""
    known = state.get("latest") if parse_version(state.get("latest")) else ""
    new: dict[str, Any] = {
        "checked_at": int(now),
        "ok": False,
        "error": "",
        "latest": known,
        "published_at": str(state.get("published_at") or "") if known else "",
        "etag": str(state.get("etag") or "") if known else "",
        "last_ok_at": state.get("last_ok_at") if isinstance(state.get("last_ok_at"), int) else 0,
    }
    try:
        response = fetcher(API_URL, request_headers(state))
        if response.status == 304 and known and "If-None-Match" in request_headers(state):
            pass  # unchanged: the stored version stays
        elif response.status == 200:
            new.update(parse_answer(response.body))
            etag = response.headers.get("ETag") or response.headers.get("etag") or ""
            new["etag"] = etag if ETAG_RE.match(etag) else ""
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


def read_state(state_dir: str) -> dict[str, Any]:
    try:
        with open(state_path(state_dir), encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError, RecursionError):
        return {}
    return state if isinstance(state, dict) else {}


def save_state(state_dir: str, state: dict[str, Any]) -> None:
    os.makedirs(state_dir, exist_ok=True)
    path = state_path(state_dir)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


class UpdateCheck:
    """One per `openwaf serve` process. `enabled` reads openwaf.yml's `update_check` (False or an unreadable config:
    no request). `fetcher`, `clock` and `jitter_fn` are replaced in tests - there is no setting for another URL."""

    def __init__(
        self,
        state_dir: str,
        enabled: Callable[[], bool],
        fetcher: Fetcher | None = None,
        clock: Callable[[], float] = time.time,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.state_dir = state_dir
        self.enabled = enabled
        self.fetcher = fetcher
        self.clock = clock
        self.jitter_fn = jitter_fn
        last = _number(read_state(state_dir).get("checked_at"))
        now = clock()
        # after a restart keep the rhythm (a restart loop must not ask more often); never checked: a little later
        self.next_run = max(now, last + self._delay()) if last else now + jitter_fn(*FIRST_RUN)

    def _delay(self) -> float:
        return INTERVAL + self.jitter_fn(0.0, JITTER)

    def tick(self) -> dict[str, Any] | None:
        """Check if a check is due and allowed; returns the new state, else None."""
        if self.clock() < self.next_run:
            return None
        try:
            allowed = self.enabled()
        except Exception as error:  # an invalid openwaf.yml: we do not know the admin's choice -> no request
            log.info("update check skipped: %s", error)
            allowed = False
        if not allowed:
            return None  # asked again next tick (switching it back on checks then)
        now = self.clock()
        state = check(read_state(self.state_dir), self.fetcher or https_get, now)
        self.next_run = now + self._delay()
        state["next_check"] = int(self.next_run)
        save_state(self.state_dir, state)
        if state["ok"]:
            log.info("update check: latest release %s", state["latest"] or "-")
        else:
            log.info("update check: could not check: %s", state["error"])
        return state


def status(state_dir: str, enabled: bool, current: str) -> dict[str, Any]:
    """For `openwaf status`, REST and MCP: the last check and whether a newer release than `current` exists."""
    out: dict[str, Any] = {"enabled": enabled, "current": current}
    if not enabled:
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
            "published_at": state.get("published_at") if latest and isinstance(state.get("published_at"), str) else "",
            "checked_at": int(_number(state.get("checked_at"))),
            "next_check": int(_number(state.get("next_check"))),
            "ok": state.get("ok") is True,
            "error": str(state.get("error") or "")[:200],
        }
    )
    if not running:
        out["note"] = "the running version is unknown (a development build): no comparison"
    return out
