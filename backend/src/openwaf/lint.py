# SPDX-License-Identifier: Apache-2.0
"""Tiny structural checker for generated ModSecurity config.

The real check is `httpd -t` in the engine (watcher); this catches generator bugs early: unbalanced quotes, rules
without ids, duplicate ids, broken chains and side effects on chain starters.
"""

from __future__ import annotations

import re

ID_RE = re.compile(r"\bid:(\d+)")
CHAIN_RE = re.compile(r"[\",]chain[\",]")
SIDE_EFFECT_RE = re.compile(r"\b(ctl|setvar|setenv|expirevar|initcol|setsid|setuid|sanitise\w*):")


def _unescaped_quotes(line: str) -> int:
    n, i = 0, 0
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if line[i] == '"':
            n += 1
        i += 1
    return n


def lint(files: dict[str, str]) -> list[str]:
    """Return a list of problems across {name: text} (empty = OK). Only *.conf files are checked."""
    problems: list[str] = []
    ids: dict[str, str] = {}
    for name, text in files.items():
        if not name.endswith(".conf"):
            continue
        expect_chain = False
        for no, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            where = f"{name}:{no}"
            if _unescaped_quotes(s) % 2:
                problems.append(where + " unbalanced quotes: " + s[:120])
            is_rule = s.startswith(("SecRule ", "SecAction ", "SecRuleScript "))
            if expect_chain and not s.startswith("SecRule "):
                problems.append(where + " chain not continued")
            if is_rule and not expect_chain and CHAIN_RE.search(s) and SIDE_EFFECT_RE.search(s):
                # ModSecurity runs these as soon as the FIRST rule of a chain matches - they belong on the last line
                problems.append(where + " side effect (ctl/setvar/setenv/...) on a chain starter: " + s[:100])
            if is_rule:
                m = ID_RE.search(s)
                if not expect_chain:
                    if not m:
                        problems.append(where + " rule without id")
                    else:
                        if m.group(1) in ids:
                            problems.append(where + f" duplicate id {m.group(1)} (also {ids[m.group(1)]})")
                        ids[m.group(1)] = where
                elif m:
                    problems.append(where + " id inside a chained rule")
                expect_chain = bool(CHAIN_RE.search(s))
        if expect_chain:
            problems.append(name + " ends inside a chain")
    return problems
