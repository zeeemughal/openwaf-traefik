# SPDX-License-Identifier: Apache-2.0
"""Narrow exclusion suggestions from a blocked event, and the matched variables of collected events.

The variable an exclusion targets must be named exactly as ModSecurity reports it. The CRS rules log
`Matched Data: <match> found within <VARIABLE>: <value>`, and this ModSecurity 2.9 build names JSON body fields
`ARGS:<key>` (nested: `ARGS:query.sql`) - no `json.` prefix. So the name is always taken from that text, never
built from the request.

One suggestion per matched variable: the site, the exact path, the variable, and the rules that matched it - or the
CRS tag of their family (`tag:attack-sqli`) when several rules of one family matched.
"""

from __future__ import annotations

import posixpath
import re
import shlex
import urllib.parse
from collections.abc import Iterable
from typing import Any, TypedDict

from . import config
from .collector import SUMMARY_IDS, Message

# "... found within ARGS:sql: value" - the variable runs up to the first ": " (or the end of the text)
FOUND_WITHIN_RE = re.compile(r" found within ([A-Z][A-Z_]*(?::[^\s]+?)?)(?=: |:?$)")
# ModSecurity's own message prefix: `Pattern match "..." at ARGS:sql.` (used when the rule logs no matched data)
AT_VARIABLE_RE = re.compile(r"\" at ([A-Z][A-Z_]*(?::[^\s]+?)?)\.(?=\s|$)")
FAMILY_PREFIX = "attack-"
NOTE = (
    "only if this request was legitimate (a false positive): add the exclusion(s) below - they switch these rules "
    "off just for this variable on this exact path of this site"
)


class Suggestion(TypedDict):
    rules: list[str]
    site: str
    path: str
    match: str
    target: str
    command: str
    note: str


def matched_variable(message: Message) -> str:
    """The variable a rule matched, as ModSecurity reports it (`ARGS:sql`, `REQUEST_HEADERS:User-Agent`), or ""."""
    found = FOUND_WITHIN_RE.search(" " + message.get("data", ""))
    if found:
        return found.group(1)
    at = AT_VARIABLE_RE.findall(message.get("match", ""))
    return at[-1] if at else ""


def family(message: Message) -> str:
    """The CRS attack family tag of a rule (`attack-sqli`), or ""."""
    return next((tag for tag in message.get("tags", []) if tag.startswith(FAMILY_PREFIX)), "")


def crs_messages(messages: Iterable[Message]) -> list[Message]:
    """Rule matches that an exclusion can address (no OpenWAF rules, no CRS score summaries)."""
    return [m for m in messages if m["id"] and not m["id"].startswith("41") and m["id"] not in SUMMARY_IDS]


def same_target(a: str, b: str) -> bool:
    """ModSecurity variable names compare case-insensitively."""
    return a.lower() == b.lower()


def target_seen(target: str, seen: Iterable[str]) -> bool:
    """Is `target` (ARGS:sql, or a whole collection like ARGS) among the matched variables?"""
    collection, _, key = target.partition(":")
    for variable in seen:
        if same_target(variable, target):
            return True
        if not key and same_target(variable.partition(":")[0], collection):
            return True
    return False


def request_path(uri: str) -> str:
    """The path as the generated rules compare it: URL-decoded and normalised (`//`, `/./`, `/../`)."""
    path = urllib.parse.unquote(urllib.parse.urlsplit(uri).path or "/")
    normalised = posixpath.normpath(path) if path not in ("", "/") else "/"
    normalised = "/" + normalised.lstrip("/")
    if path.endswith("/") and not normalised.endswith("/"):
        normalised += "/"
    return normalised


def path_matches(path: str, wanted: str, match: str) -> bool:
    if not wanted:
        return True
    if match == "exact":
        return path == wanted
    if match == "regex":
        try:
            return re.search(wanted, path) is not None
        except re.error:
            return False
    return path.startswith(wanted)


def _rules(group: list[Message]) -> list[str]:
    by_family: dict[str, list[str]] = {}
    for message in group:
        ids = by_family.setdefault(family(message), [])
        if message["id"] not in ids:
            ids.append(message["id"])
    rules: list[str] = []
    for name, ids in by_family.items():
        rules += [f"tag:{name}"] if name and len(ids) > 1 else ids
    return rules


def command(suggestion: dict[str, Any]) -> str:
    """The ready-to-run CLI command (every value shell-quoted: host, path and variable come from the request)."""
    parts = ["openwaf", "exclusion", "add", "--rule", ",".join(suggestion["rules"])]
    for flag in ("site", "path", "match", "target"):
        if suggestion.get(flag):
            parts += [f"--{flag}", suggestion[flag]]
    return " ".join(shlex.quote(part) for part in parts)


def suggestions(event: dict[str, Any]) -> list[Suggestion]:
    """Exclusions that would let this (blocked or monitored) request through, as narrow as possible."""
    if event.get("action") not in ("blocked", "monitored"):
        return []
    groups: dict[str, list[Message]] = {}
    for message in crs_messages(event.get("messages", [])):
        groups.setdefault(matched_variable(message), []).append(message)
    if not groups:
        return []
    site = event.get("site", "")
    try:
        site = config.check_host(site) if site else ""
    except ValueError:
        site = ""
    path, match = request_path(event.get("uri", "")), "exact"
    try:
        config.check_path(path, match)
    except ValueError:  # characters an exact path cannot hold: the same path as an anchored regex
        path, match = "^" + re.escape(path) + "$", "regex"
    out: list[Suggestion] = []
    for variable, group in groups.items():
        target, note = variable, NOTE
        if not variable:
            note += " (the rules reported no matched variable, so they are switched off for the path)"
        elif not config.TARGET_RE.match(variable):
            target = ""
            note += f" ({variable} cannot be used as an exclusion target, so the rules are switched off for the path)"
        item: dict[str, Any] = {"rules": _rules(group), "site": site, "path": path, "match": match, "target": target}
        try:
            config.Exclusion(**item)
        except ValueError:  # never suggest something `exclusion add` would refuse
            continue
        out.append({**item, "command": command(item), "note": note})  # type: ignore[typeddict-item]
    return out


def seen_variables(messages: Iterable[Message]) -> set[str]:
    return {variable for m in crs_messages(messages) if (variable := matched_variable(m))}
