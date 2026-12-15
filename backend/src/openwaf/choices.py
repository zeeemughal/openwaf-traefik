# SPDX-License-Identifier: Apache-2.0
"""Single source for choices, defaults and limits shared by the config model, the CLI, the MCP server and the REST
API (argparse choices, MCP/pydantic Literals and API models are all built from these)."""

from __future__ import annotations

from typing import Literal

GLOBAL_MODES = ("block", "monitor")
SITE_MODES = ("inherit", "monitor", "block", "off")
CATEGORY_MODES = ("off", "monitor", "block")
COUNTRY_MODES = ("off", "block", "allow")
MATCH_TYPES = ("prefix", "exact", "regex")
ACCESS_ACTIONS = ("only", "block")
IP_LISTS = ("allow", "block")
IP_OPS = ("add", "del")
LOG_ACTIONS = ("attacks", "blocked", "monitored", "counted", "logged", "all")  # attacks = blocked+monitored+counted
LOG_NETWORKS = ("tor", "vpn", "datacenter")  # events.network (collector.NETWORKS)
STORED_ACTIONS = ("blocked", "monitored", "counted", "logged")
ATTACK_ACTIONS = ("blocked", "monitored", "counted")
LIST_NAMES = ("geo", "tor", "vpn", "datacenter", "crawlers", "relay")
GEO_DATABASES = ("user", "dbip")
RATE_WINDOWS = (10, 30, 60, 120, 300, 600)  # seconds (fixed windows, as in OpenWAF for aaPanel)
RATE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
RATE_ACTIONS = ("block", "count")
RATE_PRESET_NAMES = ("login", "api")
# rate limit presets (the same as OpenWAF for aaPanel): login brute force with a ban, and a per-IP API budget
RATE_PRESETS: dict[str, dict[str, object]] = {
    "login": {
        "name": "Login brute force",
        "path": r"^/(?:wp-login\.php|xmlrpc\.php|.*log-?in.*|.*sign-?in.*)",
        "match": "regex",
        "methods": ["POST"],
        "count_static": False,
        "limit": 20,
        "window": 300,
        "action": "block",
        "penalty": 900,
        "status": 429,
    },
    "api": {
        "name": "API",
        "path": "/api/",
        "match": "prefix",
        "methods": [],
        "count_static": True,
        "limit": 300,
        "window": 60,
        "action": "block",
        "penalty": 0,
        "status": 429,
    },
}

# request body limits (openwaf.yml `limits:`, per site and per path). The defaults are the engine image's own limits
# (the behaviour up to 0.1.1); the engine ceilings follow the highest configured limit, never above the hard caps of
# this version (raising them costs engine memory and CPU, see the body limits guide).
DEFAULT_BODY_BYTES = 131072  # 128 KiB of non-file body data (JSON, form fields, text)
DEFAULT_ARGS = 1000  # fields (query + body arguments, JSON keys)
MIN_BODY_BYTES = 1024
MAX_BODY_BYTES = 1048576  # hard cap: 1 MiB
MAX_ARGS = 5000  # hard cap

DEFAULT_LOG_LIMIT = 50
MAX_LOG_LIMIT = 1000
DEFAULT_LOG_HOURS = 24.0
DEFAULT_AUDIT_ENTRIES = 50
MAX_AUDIT_ENTRIES = 1000

GlobalMode = Literal[GLOBAL_MODES]  # type: ignore[valid-type]
SiteMode = Literal[SITE_MODES]  # type: ignore[valid-type]
LogAction = Literal[LOG_ACTIONS]  # type: ignore[valid-type]
LogNetwork = Literal["", "tor", "vpn", "datacenter"]
MatchType = Literal[MATCH_TYPES]  # type: ignore[valid-type]
IpList = Literal[IP_LISTS]  # type: ignore[valid-type]
IpOp = Literal[IP_OPS]  # type: ignore[valid-type]
ListName = Literal[LIST_NAMES]  # type: ignore[valid-type]
RateAction = Literal[RATE_ACTIONS]  # type: ignore[valid-type]
RatePreset = Literal[RATE_PRESET_NAMES]  # type: ignore[valid-type]
# the engine's answer to a request without a valid engine key (generator.engine_auth_rules): reserved - no rule in
# openwaf.yml may deny with it, because the plugin treats it as "engine unavailable" (errorStatus / failOpen)
ENGINE_AUTH_STATUS = 511
