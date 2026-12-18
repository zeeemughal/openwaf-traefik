# SPDX-License-Identifier: Apache-2.0
"""Small pure helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import re

# The only characters an IP / CIDR may contain (ASCII), checked before `ipaddress` parses it: `ipaddress` is lenient
# about IPv6 scope ids (`%...`), which are never accepted here - they mean nothing to a WAF rule.
IP_TEXT_RE = re.compile(r"[0-9A-Fa-f:./]+", re.ASCII)
PREFIX_RE = re.compile(r"0|[1-9][0-9]{0,2}", re.ASCII)
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def ip_network(raw: str) -> IPNetwork:
    """`ipaddress.ip_network(raw, strict=False)` for text made only of IP characters (no scope id, whitespace or
    control characters). Raises ValueError."""
    if not isinstance(raw, str) or not IP_TEXT_RE.fullmatch(raw):
        raise ValueError(f"not an IP address or CIDR: {raw!r}")
    if "/" in raw and not PREFIX_RE.fullmatch(raw.split("/", 1)[1]):  # no netmask / hostmask form, no leading zeros
        raise ValueError(f"not an IP address or CIDR (the prefix must be a length, e.g. /24): {raw!r}")
    return ipaddress.ip_network(raw, strict=False)


def ip_address(raw: str) -> IPAddress:
    """`ipaddress.ip_address(raw)` for text made only of IP characters. Raises ValueError."""
    if not isinstance(raw, str) or "/" in raw or not IP_TEXT_RE.fullmatch(raw):
        raise ValueError(f"not an IP address: {raw!r}")
    return ipaddress.ip_address(raw)


def net_str(net: IPNetwork) -> str:
    """Canonical text of a network: the address alone for a single address (a /32 or /128 entry stops Apache)."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def norm_ip(raw: str | None) -> str | None:
    """Validate an IP / CIDR and return the canonical form @ipMatchFromFile accepts, or None. Surrounding whitespace
    is ignored; anything else that is not an IP character (a scope id, inner whitespace, control characters,
    non-ASCII digits) makes the value invalid."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return net_str(ip_network(raw))
    except ValueError:
        return None


def esc(s: object) -> str:
    """Escape a value for use inside a double-quoted ModSecurity operator/action argument."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def rx_escape(s: str) -> str:
    return re.sub(r"([.^$*+?(){}\[\]|\\/])", r"\\\1", s)


def norm_host(raw: str | None) -> str:
    """Lower-case a Host value, strip a port and trailing dots: 'App.Example.com.:443' -> 'app.example.com'."""
    h = (raw or "").strip().lower()
    if h.startswith("["):
        return h.split("]")[0] + "]"
    return h.split(":")[0].rstrip(".")


_GOOD_LISTS: set[bytes] = set()  # digests of list texts found good (an apply checks the same large lists again)


def bad_list_line(text: str) -> str | None:
    """The first line of an IP list file (one entry a line, each ending with a newline) that is not a plain IP / CIDR
    in canonical form, or None when every line is. An unterminated last line counts as bad."""
    digest = hashlib.sha256(text.encode()).digest()
    if digest in _GOOD_LISTS:
        return None
    lines = text.split("\n")
    for line in lines[:-1]:
        if not IP_TEXT_RE.fullmatch(line) or norm_ip(line) != line:
            return line
    if lines[-1]:
        return lines[-1]
    if len(_GOOD_LISTS) > 64:
        _GOOD_LISTS.clear()
    _GOOD_LISTS.add(digest)
    return None


def list_text_ok(text: str) -> bool:
    return bad_list_line(text) is None
