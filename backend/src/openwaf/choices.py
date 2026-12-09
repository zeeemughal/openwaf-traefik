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
LOG_ACTIONS = ("attacks", "blocked", "monitored", "logged", "all")  # attacks = blocked + monitored
STORED_ACTIONS = ("blocked", "monitored", "logged")
LIST_NAMES = ("geo", "tor", "vpn", "datacenter", "crawlers", "relay")
GEO_DATABASES = ("user", "dbip")

DEFAULT_LOG_LIMIT = 50
MAX_LOG_LIMIT = 1000
DEFAULT_LOG_HOURS = 24.0
DEFAULT_AUDIT_ENTRIES = 50
MAX_AUDIT_ENTRIES = 1000

GlobalMode = Literal[GLOBAL_MODES]  # type: ignore[valid-type]
SiteMode = Literal[SITE_MODES]  # type: ignore[valid-type]
LogAction = Literal[LOG_ACTIONS]  # type: ignore[valid-type]
MatchType = Literal[MATCH_TYPES]  # type: ignore[valid-type]
IpList = Literal[IP_LISTS]  # type: ignore[valid-type]
IpOp = Literal[IP_OPS]  # type: ignore[valid-type]
ListName = Literal[LIST_NAMES]  # type: ignore[valid-type]
