# SPDX-License-Identifier: Apache-2.0
"""Small pure helpers."""

from __future__ import annotations

import ipaddress
import re

# The only characters an IP / CIDR may contain (ASCII). `ipaddress` alone is not enough: since Python 3.9 it accepts
# any text after a `%` as an IPv6 scope id - spaces, newlines, NUL - and keeps it in str(), so a value could carry a
# second line into a list file. Scope ids are never accepted (they mean nothing to a WAF rule).
IP_TEXT_RE = re.compile(r"[0-9A-Fa-f:./]+", re.ASCII)
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def ip_network(raw: str) -> IPNetwork:
    """`ipaddress.ip_network(raw, strict=False)` for text made only of IP characters (no scope id, whitespace or
    control characters). Raises ValueError."""
    if not isinstance(raw, str) or not IP_TEXT_RE.fullmatch(raw):
        raise ValueError(f"not an IP address or CIDR: {raw!r}")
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
