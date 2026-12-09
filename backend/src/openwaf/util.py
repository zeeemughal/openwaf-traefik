# SPDX-License-Identifier: Apache-2.0
"""Small pure helpers (ported from OpenWAF for aaPanel)."""

import ipaddress
import re


def norm_ip(raw):
    """Validate an IP / CIDR and return the form @ipMatchFromFile accepts (a /32 or /128 entry stops Apache)."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if net.prefixlen == net.max_prefixlen:
                return str(net.network_address)
            return str(net)
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def esc(s):
    """Escape a value for use inside a double-quoted ModSecurity operator/action argument."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def rx_escape(s):
    return re.sub(r"([.^$*+?(){}\[\]|\\/])", r"\\\1", s)


def norm_host(raw):
    """Lower-case a Host value, strip a port and trailing dots: 'App.Example.com.:443' -> 'app.example.com'."""
    h = (raw or "").strip().lower()
    if h.startswith("["):
        return h.split("]")[0] + "]"
    return h.split(":")[0].rstrip(".")
