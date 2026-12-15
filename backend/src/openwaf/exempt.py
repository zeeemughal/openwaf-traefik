# SPDX-License-Identifier: Apache-2.0
"""Paths that skip the country, Tor / VPN / datacenter and direct-IP (bare IP) rules: openwaf.yml
`network_exempt_paths` (default `/.well-known/`).

One list for all three rule families: Let's Encrypt HTTP-01 validators (and other domain validators) connect from
datacenters in many countries, and Traefik answers /.well-known/acme-challenge/ with its own router
(acme-http@internal) behind the entrypoint middlewares - so the WAF sees every validation request. The skip jumps
only those rule blocks: the IP block list, access rules, URL allowlist, rate limits and the OWASP rules still apply
on these paths. Same design as OpenWAF for aaPanel 1.6.1.

Matching follows this repo's rule for paths that RELAX protection (generator.strict_path_conds): the decoded,
normalised path must match, case-sensitively, AND the raw path must contain nothing a decoder or normaliser could
read as another path (`%`, `\\`, `;`, `//`, dot segments) - such a request is never exempt. An entry ending in "/"
covers everything below it; any other entry covers that path and what is below it as a whole segment
(`/.well-known` covers /.well-known and /.well-known/x, never /.well-knownx).

Only requests that look like a validation fetch are exempt: GET or HEAD, no query string (not even a bare "?") and
no request body (no Transfer-Encoding, Content-Length absent or 0). Anything else on an exempt path is checked like
any other request.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .util import rx_escape

if TYPE_CHECKING:
    from .config import Config

DEFAULT = ["/.well-known/"]  # HTTP-01 (acme-challenge), pki-validation (DCV), security.txt, ...
MAX = 20
ACME_SAMPLE = "/.well-known/acme-challenge/token"  # what a Let's Encrypt HTTP-01 validator requests
ACME_PREFIX = "/.well-known/acme-challenge/"
METHODS = ("GET", "HEAD")
# an entry: a plain path - URL-safe characters, no `%`, `;`, `\`, `//`, dot segments (it must read the same before
# and after decoding / normalising)
ENTRY_RE = re.compile(r"\A/[A-Za-z0-9_\-\./~=:@!,()*]{0,200}\Z", re.ASCII)
CONFUSING_RE = re.compile(r"(?:%|\\|;|//|/\.\.?(?:/|$))")  # = generator.PATH_CONFUSION_RX on a path


def entry_rx(path: str) -> str:
    return rx_escape(path) if path.endswith("/") else rx_escape(path) + "(?:/|$)"


def rx(paths: list[str] | None) -> str | None:
    """Anchored regex over the decoded, normalised request path (REQUEST_FILENAME after PATH_T), or None."""
    parts = [entry_rx(p) for p in paths or [] if p and not check_one(p)]
    return "^(?:" + "|".join(parts) + ")" if parts else None


def covers(paths: list[str] | None, raw_path: str) -> bool:
    """Does the path of a request (raw, as sent; no query string) skip the rules? Mirrors the generated rules: a
    raw path a decoder could read as another path never does."""
    expression = rx(paths)
    if not expression or CONFUSING_RE.search(raw_path) or not raw_path.startswith("/"):
        return False
    return bool(re.match(expression, raw_path))


def applies(paths: list[str] | None, method: str, target: str, headers: dict[str, str] | None = None) -> bool:
    """Would this request skip the rules? GET/HEAD, no "?" in the request target, no Transfer-Encoding,
    Content-Length absent or 0, and an exempt path."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if method not in METHODS or "?" in target or "transfer-encoding" in h:
        return False
    if h.get("content-length", "").strip().strip("0") != "":
        return False
    return covers(paths, target)


def check_one(path: str) -> str | None:
    """Why an entry cannot be used, or None."""
    if not ENTRY_RE.match(path or ""):
        return (
            f"invalid exempt path {path!r}: it must start with / and contain only plain URL characters "
            "(no %-encoding, ;, + or spaces)"
        )
    if CONFUSING_RE.search(path):
        return f"invalid exempt path {path!r}: write it plainly (no //, /./ or /../)"
    if path == "/":
        return "exempt path / would switch the country, network and bare-IP rules off for every path"
    return None


def clean(paths: list[str]) -> tuple[list[str], list[str]]:
    """(usable entries without duplicates, reasons for the dropped ones) - for migrating older openwaf.yml files."""
    out: list[str] = []
    dropped: list[str] = []
    for path in (str(p).strip() for p in paths or []):
        if not path or path in out:
            continue
        problem = check_one(path)
        if problem:
            dropped.append(problem)
        else:
            out.append(path)
    return out, dropped


def blockers(cfg: Config) -> tuple[list[str], list[str]]:
    """(domain, ip): the enabled rule families that would deny a validation fetch for a domain certificate (Host = a
    site) and for an IP-address certificate (Host = an IP address)."""
    from . import countries  # config.py imports this module

    domain: list[str] = []
    ip: list[str] = []
    global_mode, _codes = countries.global_rule(cfg)
    names_all = set(cfg.sites) | set(cfg.countries.sites)
    if global_mode != "off" or any(countries.effective(cfg, n)["mode"] != "off" for n in names_all):
        domain.append("country rules")
    if global_mode != "off":  # a bare-IP request matches no site: the global rule applies
        ip.append("country rules")
    anon = cfg.anon
    names = {"tor": "Tor", "vpn": "VPN", "datacenter": "Datacenter"}
    blocked = [names[c] for c in ("tor", "vpn", "datacenter") if getattr(anon, c) == "block"]
    scope = [p.lower() for p in anon.paths]
    if blocked and (not scope or any(ACME_SAMPLE.startswith(p) for p in scope)):
        what = " / ".join(blocked) + " = block"
        domain.append(what)  # exempt_sites cannot cover hosts openwaf.yml does not list
        ip.append(what)
    return domain, ip


def _url_allowed(cfg: Config) -> bool:
    """A URL allowlist prefix for every site that covers the validation path: it runs before the country and network
    rules (so it lets validators through those), but after direct-IP blocking."""
    return any(
        not entry.site and entry.match == "prefix" and ACME_PREFIX.startswith(entry.path) for entry in cfg.url_allow
    )


def acme_warning(cfg: Config) -> str | None:
    """Warning text when an enabled rule would deny Let's Encrypt HTTP-01 validation, else None."""
    if covers(cfg.network_exempt_paths, ACME_SAMPLE):
        return None
    domain, ip = blockers(cfg)
    if _url_allowed(cfg):
        domain, ip = [], []
    if cfg.block_direct_ip:
        ip.append("direct IP blocking")
    where = "no entry of network_exempt_paths (openwaf.yml) covers it - add /.well-known/"
    if domain:
        return (
            f"Let's Encrypt renewals will fail: {', '.join(domain)} can deny {ACME_PREFIX} (Traefik's HTTP-01 "
            f"challenge router is behind the WAF) and {where}"
        )
    if ip:
        return (
            f"Let's Encrypt renewals of IP-address certificates will fail: {', '.join(ip)} can deny {ACME_PREFIX} on "
            f"the server's IP address and {where}. Domain certificates are not affected."
        )
    return None
