# SPDX-License-Identifier: Apache-2.0
"""OpenWAF configuration: one YAML file (openwaf.yml), strict validation with clear errors.

`load()` / `loads()` / `parse()` return a validated `Config` (pydantic); the generator, the collector and the service
work on that model. Everything that ends up in ModSecurity configuration is validated here (hosts, paths, regexes,
IPs, rule ids, targets, custom rules); the generator additionally escapes values. Every option is documented in
docs/reference/configuration.md.
"""

from __future__ import annotations

import builtins
import hashlib
import ipaddress
import logging
import os
import re
from collections.abc import Iterator, Sized
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from . import exempt
from .choices import (
    ACCESS_ACTIONS,
    CATEGORY_MODES,
    COUNTRY_MODES,
    DEFAULT_ARGS,
    DEFAULT_BODY_BYTES,
    ENGINE_AUTH_STATUS,
    GEO_DATABASES,
    GLOBAL_MODES,
    MATCH_TYPES,
    MAX_ARGS,
    MAX_BODY_BYTES,
    MIN_BODY_BYTES,
    RATE_ACTIONS,
    RATE_METHODS,
    RATE_WINDOWS,
    SITE_MODES,
)
from .ruleids import LIMITS, RATE_COLLECTIONS, RATE_RULES_PER_COLLECTION
from .util import norm_host, norm_ip

log = logging.getLogger(__name__)

# Validation patterns: ASCII only and anchored with \A ... \Z (`$` would also match before a trailing newline, which
# would end a generated ModSecurity directive early). Use them with .match().
HOST_RE = re.compile(
    r"\A(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z", re.ASCII
)
PATH_SAFE_RE = re.compile(r"\A/[A-Za-z0-9_\-\./~%+=:@!,;()*]{0,500}\Z", re.ASCII)
TARGET_RE = re.compile(
    r"\A(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|"
    r"REQUEST_HEADERS|REQUEST_HEADERS_NAMES|REQUEST_BODY|XML|FILES|FILES_NAMES|REQUEST_URI|REQUEST_URI_RAW|"
    r"REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING|REQUEST_LINE)(:[A-Za-z0-9_\-\.\[\]/@]{1,128})?\Z",
    re.ASCII,
)
RULE_RE = re.compile(r"\A([0-9]{1,9}(-[0-9]{1,9})?)\Z", re.ASCII)
TAG_RE = re.compile(r"\Atag:[A-Za-z0-9_\-/\.]{1,100}\Z", re.ASCII)
COUNTRY_RE = re.compile(r"\A[A-Z]{2}\Z", re.ASCII)
NAME_RE = re.compile(r"\A[A-Za-z0-9 _\-\.()/]{1,60}\Z", re.ASCII)
RESERVED_ID_RANGES = ((4100000, 4199999), (900000, 999999), (200000, 200099), (9000000, 9999999))
CUSTOM_MAX = 256 * 1024
# directives allowed in custom rules (everything else - Include, LoadModule, Apache directives, engine/log
# settings - is rejected: custom rules can be set over the REST API and the MCP server)
CUSTOM_DIRECTIVES = {
    "SecRule",
    "SecAction",
    "SecMarker",
    "SecRuleRemoveById",
    "SecRuleRemoveByTag",
    "SecRuleRemoveByMsg",
    "SecRuleUpdateTargetById",
    "SecRuleUpdateTargetByTag",
    "SecRuleUpdateTargetByMsg",
    "SecRuleUpdateActionById",
}
CUSTOM_FORBIDDEN_RE = re.compile(
    r"\bexec\s*:|@inspectFile|FromFile\b|@pmf\b|@ipMatchF\b|@gsbLookup|\bSecRuleScript\b"
    # 511 is the engine's "no valid engine key" answer: the plugin handles it like an unreachable engine (errorStatus,
    # or the request passes with failOpen), so a rule denying with it would let attacks through with failOpen
    r"|\bstatus\s*:\s*\+?0*511|\bsetenv\s*:\s*!?\s*OPENWAF_"
    # OpenWAF's markers for the engine's Apache layer (OPENWAF_*): a macro in a setenv name could expand to one
    r"|\bsetenv\s*:[^=,]*%\{"
    # the collections of OpenWAF's rate limits: opened first by a custom rule, they would hold other keys; written by
    # one, they would change OpenWAF's counters (checked with quotes removed: initcol:'resource=x' is the same)
    r"|\binitcol\s*:\s*(?:resource|session|user)\b|\bset(?:sid|uid|rsc)\s*:"
    r"|\b(?:setvar|expirevar|deprecatevar)\s*:\s*!?\s*(?:resource|session|user)\.",
    re.I,
)
# OpenWAF's own rules (configured in openwaf.yml): custom rules may not remove or change them by id
OPENWAF_IDS = (4100000, 4199999)
# directives / ctl actions that take rule ids: every id or range in their id argument(s) is checked
BY_ID_DIRECTIVES = {"secruleremovebyid": "all", "secruleupdateactionbyid": "first", "secruleupdatetargetbyid": "first"}
BY_ID_CTL = ("ruleremovebyid", "ruleremovetargetbyid")
# ... and those that take a tag / msg regex: checked against the tags and msgs of the generated rules
# (generator.custom_rule_conflicts) - the patterns cannot be judged without them
BY_PATTERN_DIRECTIVES = {
    "secruleremovebytag": "tag",
    "secruleremovebymsg": "msg",
    "secruleupdatetargetbytag": "tag",
    "secruleupdatetargetbymsg": "msg",
}
BY_PATTERN_CTL = {
    "ruleremovebytag": "tag",
    "ruleremovebymsg": "msg",
    "ruleremovetargetbytag": "tag",
    "ruleremovetargetbymsg": "msg",
}
ID_TOKEN_RE = re.compile(r"\A([0-9]+)(?:-([0-9]+)|:[0-9]+)?\Z")


def _not_reserved_status(value: int) -> int:
    if value == ENGINE_AUTH_STATUS:
        raise ValueError(
            f"{ENGINE_AUTH_STATUS} is reserved for the engine's authentication answer (the plugin treats it as "
            "'engine unavailable' - with failOpen it would let the request through)"
        )
    return value


# the status of a rule that denies: 400-599 without the engine authentication status
DenyStatus = Annotated[int, Field(ge=400, le=599), AfterValidator(_not_reserved_status)]


def _yaml_bool_to_word(value: Any) -> Any:
    """YAML 1.1 reads `off` / `on` as booleans: accept them as the words the user typed."""
    if value is False:
        return "off"
    if value is True:
        return "on"
    return value


def _mode(value: Any) -> Any:
    """Normalise a mode word; `detect` (the ModSecurity term) is accepted as `monitor`."""
    value = _yaml_bool_to_word(value)
    if isinstance(value, str):
        value = value.strip().lower()
        if value == "detect":
            return "monitor"
    return value


Mode = Annotated[Literal[GLOBAL_MODES], BeforeValidator(_mode)]  # type: ignore[valid-type]
SiteMode = Annotated[Literal[SITE_MODES], BeforeValidator(_mode)]  # type: ignore[valid-type]
Match = Literal[MATCH_TYPES]  # type: ignore[valid-type]
Category = Annotated[Literal[CATEGORY_MODES], BeforeValidator(_mode)]  # type: ignore[valid-type]


class Strict(BaseModel):
    """Base for every config section: unknown keys are errors (typos never pass silently), assignments are
    validated too."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)


def check_host(value: str) -> str:
    """Normalised host (lower-case, no port, no trailing dot); `*.example.com` allowed. Raises ValueError."""
    host = norm_host(value)
    if not HOST_RE.match(host) or len(host) > 253:
        raise ValueError(f"invalid host {value!r} (expected e.g. app.example.com or *.example.com)")
    return host


def check_path(path: str, match: str) -> None:
    """A URL path (prefix / exact) or a valid regular expression. Raises ValueError."""
    if match == "regex":
        if not path or len(path) > 300 or re.search(r"[\"\r\n]", path):
            raise ValueError("invalid regular expression")
        try:
            re.compile(path)
        except re.error as e:
            raise ValueError(f"invalid regular expression: {e}") from e
    elif not PATH_SAFE_RE.match(path or ""):
        raise ValueError(f"invalid path {path!r}: must start with / and contain only URL-safe characters")


def check_ip(value: str) -> str:
    """Normalised IP / CIDR in the form @ipMatchFromFile accepts. Raises ValueError."""
    normalised = norm_ip(str(value))
    if not normalised:
        raise ValueError(f"invalid IP address or CIDR {value!r}")
    return normalised


def check_rule_ref(value: str) -> str:
    """A rule id (942100), an id range (942100-942999) or a tag (tag:attack-sqli). Raises ValueError."""
    value = str(value).strip()
    if not (RULE_RE.match(value) or TAG_RE.match(value)):
        raise ValueError(
            f"invalid rule {value!r} (expected an id like 942100, a range 942100-942999 or tag:attack-sqli)"
        )
    if "-" in value and not value.startswith("tag:"):
        low, high = (int(x) for x in value.split("-"))
        if low > high:
            raise ValueError(f"invalid rule range {value!r}")
    return value


def logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Split like Apache's cfg_getline: a line continues only when it ends with a single backslash immediately before
    the newline (`[^\\]\\\n`). Trailing whitespace or an escaped backslash end the line.

    Yields (first line number, logical line)."""
    buf, start = "", 0
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for no, line in enumerate(lines, 1):
        line = line.removesuffix("\r")
        if not buf:
            start = no
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        yield start, buf
        buf = ""
    if buf:
        yield start, buf


BARE_WORD_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)(?=\s|$)")
PIPE_RE = re.compile(r"[\"']\s*\|")


def check_custom_rules(body: str) -> str:
    """Raise ValueError if custom rules contain anything other than plain, allowed ModSecurity rule directives.

    Two independent checks: (1) every logical line, split exactly like Apache does, must start with an allowed
    directive (case-sensitive); (2) defence in depth: no physical line may start with a section (`<...>`) or with
    a bare word that is not an allowed directive (continuation lines start with a quote, an action or a variable
    list). Piped targets (`"|cmd"`) and `exec:` are rejected anywhere.
    """
    if len(body) > CUSTOM_MAX:
        raise ValueError("custom rules are too large (max 256 KB)")
    for no, line in enumerate(body.split("\n"), 1):
        # Apache joins a line ending in a backslash with the next one, without a space (`41080\` + `07` = 4108007):
        # refused, so every physical line is one directive and the text checked here is the text the engine loads
        # (written to the rules file unchanged) - no second parser to keep in step with Apache (review of #22, M2)
        if line.rstrip().endswith("\\"):
            raise ValueError(
                f"custom rules line {no}: ends with a backslash (a continuation line) - put each directive on one "
                "line: OpenWAF checks exactly the lines the engine loads"
            )
    forbidden = CUSTOM_FORBIDDEN_RE.search(body.replace("'", "").replace('"', ""))
    if forbidden:
        raise ValueError(f"custom rules: {forbidden.group(0).strip()!r} is not allowed")
    if PIPE_RE.search(body):
        raise ValueError('custom rules: piped targets ("|command") are not allowed')
    for no, line in enumerate(body.split("\n"), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("<"):
            raise ValueError(f"custom rules line {no}: Apache sections (<...>) are not allowed")
        bare = BARE_WORD_RE.match(text)
        if bare and bare.group(1) not in CUSTOM_DIRECTIVES:
            raise ValueError(
                f"custom rules line {no}: {bare.group(1)!r} is not allowed "
                f"(allowed directives: {', '.join(sorted(CUSTOM_DIRECTIVES))})"
            )
    for no, line in logical_lines(body):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        word = text.split(None, 1)[0]
        if word not in CUSTOM_DIRECTIVES:
            raise ValueError(
                f"custom rules line {no}: directive {word!r} is not allowed "
                f"(allowed: {', '.join(sorted(CUSTOM_DIRECTIVES))})"
            )
        _check_by_id(no, text)
        _check_actions(no, text)
        for found in re.finditer(r"\bid\s*:\s*'?([0-9]+)", text):
            rule_id = int(found.group(1))
            for low, high in RESERVED_ID_RANGES:
                if low <= rule_id <= high:
                    raise ValueError(
                        f"custom rules line {no}: rule id {rule_id} is reserved (4100000-4199999 OpenWAF, "
                        "900000-999999 CRS, 200000-200099 engine, 9000000-9999999 CRS plugins); "
                        "use 1-99999 or 1000000-3999999"
                    )
    return body


def conf_args(line: str) -> list[str]:
    """Split a directive line into its arguments the way Apache does (ap_getword_conf): separated by whitespace; an
    argument that starts with a double or single quote runs to the matching unescaped quote, and a backslash escapes
    that quote (or a backslash) inside it."""
    out: list[str] = []
    i, n = 0, len(line)
    while True:
        while i < n and line[i].isspace():
            i += 1
        if i >= n:
            return out
        quote = line[i] if line[i] in "\"'" else ""
        word: list[str] = []
        if quote:
            i += 1
            while i < n and line[i] != quote:
                if line[i] == "\\" and i + 1 < n and line[i + 1] in (quote, "\\"):
                    i += 1
                word.append(line[i])
                i += 1
            i += 1  # the closing quote
        else:
            while i < n and not line[i].isspace():
                word.append(line[i])
                i += 1
        out.append("".join(word))


ACTION_ARG = {"secrule": 3, "secaction": 1, "secruleupdateactionbyid": 2}  # argument index of the action list


def rule_actions(args: list[str]) -> list[tuple[str, str]]:
    """(name lower-cased, value) of the actions of a SecRule (third argument), SecAction (first) or
    SecRuleUpdateActionById (second). Split like ModSecurity's action parser: on commas outside single quotes; inside
    them a backslash escapes the next character; a value in single quotes is unquoted."""
    index = ACTION_ARG.get(args[0].lower(), 0) if args else 0
    text = args[index] if index and len(args) > index else ""
    out, part, quoted, escaped = [], "", False, False
    for char in text + ",":
        if escaped:
            escaped = False
            part += char
            continue
        if quoted and char == "\\":
            escaped = True
            part += char
            continue
        if char == "'":
            quoted = not quoted
        if char == "," and not quoted:
            name, _, value = part.strip().partition(":")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == "'":
                value = value[1:-1]
            out.append((name.strip().lower(), value))
            part = ""
            continue
        part += char
    return out


def _id_ranges(no: int, what: str, arg: str) -> list[tuple[int, int]]:
    out = []
    for token in re.split(r"[\s,]+", arg.strip()):
        if not token:
            continue
        found = ID_TOKEN_RE.match(token)
        if not found:
            raise ValueError(f"custom rules line {no}: {what}: {token!r} is not a rule id or id range")
        low = int(found.group(1))
        out.append((low, int(found.group(2) or low)))
    if not out:
        raise ValueError(f"custom rules line {no}: {what} without a rule id")
    return out


def _check_ranges(no: int, what: str, ranges: list[tuple[int, int]]) -> None:
    for low, high in ranges:
        if low <= OPENWAF_IDS[1] and max(low, high) >= OPENWAF_IDS[0]:
            raise ValueError(
                f"custom rules line {no}: {what} {low}{f'-{high}' if high != low else ''} would change OpenWAF's own "
                f"rules ({OPENWAF_IDS[0]}-{OPENWAF_IDS[1]}) - configure them in openwaf.yml"
            )


STATUS_RE = re.compile(r"\A[1-5][0-9]{2}\Z")
LITERAL_RE = re.compile(r"\A[^\[\]\\(){}|.*+?^$]+\Z")  # no regex metacharacter: PCRE and Python agree on it


def _check_actions(no: int, line: str) -> None:
    """status: plain digits 100-599, never the engine authentication's 511 - ModSecurity reads the leading digits
    (`511abc` is 511), so anything but digits is refused (review of #22, M2). Tag / msg selectors (directives and
    ctl:) must be literal text, matched exactly against the generated rules (generator.custom_rule_conflicts):
    Python's re and the engine's PCRE disagree on some syntax (`[[:alpha:]]`), so no regex is accepted (L6)."""
    args = conf_args(line)
    for name, value in rule_actions(args):
        if name == "status" and (not STATUS_RE.match(value) or int(value) == ENGINE_AUTH_STATUS):
            raise ValueError(
                f"custom rules line {no}: status:{value} - a status must be 3 plain digits (100-599), and "
                f"{ENGINE_AUTH_STATUS} is reserved for engine authentication"
            )
    for pno, what, _kind, pattern in custom_rule_patterns(line):
        if not LITERAL_RE.match(pattern):
            raise ValueError(
                f"custom rules line {no + pno - 1}: {what} {pattern!r} - only literal text (no regex characters "
                "[ ] \\ ( ) { } | . * + ? ^ $) is accepted here: it is matched exactly against OpenWAF's own rules, "
                "which a regex could also hit"
            )


def _check_by_id(no: int, line: str) -> None:
    """Directives and ctl actions that address rules by id may not touch OpenWAF's id block - every id / range of
    every id argument, quoted or bare, after the continuation lines were joined (review of #22, M1)."""
    args = conf_args(line)
    if not args:
        return
    mode = BY_ID_DIRECTIVES.get(args[0].lower())
    if mode:
        for arg in args[1:] if mode == "all" else args[1:2]:
            _check_ranges(no, args[0], _id_ranges(no, args[0], arg))
    for name, value in rule_actions(args):
        if name != "ctl":
            continue
        option, _, target = value.partition("=")
        if option.strip().lower() in BY_ID_CTL:
            ids = target.split(";", 1)[0]
            _check_ranges(no, "ctl:" + option.strip(), _id_ranges(no, "ctl:" + option.strip(), ids))


def custom_rule_patterns(body: str) -> list[tuple[int, str, str, str]]:
    """(line, what, "tag" | "msg", regex) of every directive / ctl action in custom rules that addresses rules by tag
    or msg - generator.custom_rule_conflicts checks them against OpenWAF's generated rules."""
    out = []
    for no, line in logical_lines(body):
        args = conf_args(line.strip())
        if not args or args[0].startswith("#"):
            continue
        kind = BY_PATTERN_DIRECTIVES.get(args[0].lower())
        if kind:
            out.append((no, args[0], kind, args[1] if len(args) > 1 else ""))
        for name, value in rule_actions(args):
            option, _, target = value.partition("=")
            kind = BY_PATTERN_CTL.get(option.strip().lower()) if name == "ctl" else None
            if kind:
                pattern = target.split(";", 1)[0].strip()
                if len(pattern) >= 2 and pattern[0] == pattern[-1] == "'":
                    pattern = pattern[1:-1]
                out.append((no, "ctl:" + option.strip(), kind, pattern))
    return out


def _limit(name: str, items: Sized, limit: int) -> None:
    if len(items) > limit:
        raise ValueError(f"{name}: at most {limit} entries (rule id block size), got {len(items)}")


def _ip_list(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("expected a list of IP addresses / CIDRs")
    out: list[str] = []
    for item in value:
        if isinstance(item, dict):  # also accept {ip: ..., note: ...}
            item = item.get("ip", "")
        normalised = check_ip(item)
        if normalised not in out:
            out.append(normalised)
    return out


IPList = Annotated[list[str], BeforeValidator(_ip_list)]
# Shortest prefix an entry that ALLOWS may have (ip_allow, an "only" access rule): a /0 or similar there would let
# everyone in - almost always a mistake (e.g. the netmask form 1.2.3.4/0.0.0.0, which is refused anyway).
MIN_ALLOW_PREFIX = {4: 8, 6: 16}


def _check_allow_width(ips: list[str]) -> None:
    for ip in ips:
        net = ipaddress.ip_network(ip)  # already canonical (check_ip)
        if net.prefixlen < MIN_ALLOW_PREFIX[net.version]:
            raise ValueError(
                f"{ip} is too wide for an entry that allows - the widest accepted is a /{MIN_ALLOW_PREFIX[4]} "
                f"(IPv4) or a /{MIN_ALLOW_PREFIX[6]} (IPv6)"
            )


def _body_bytes(value: int) -> int:
    """0 (inherit) or MIN_BODY_BYTES..MAX_BODY_BYTES."""
    if value and not MIN_BODY_BYTES <= value <= MAX_BODY_BYTES:
        raise ValueError(
            f"body_bytes must be 0 (inherit) or {MIN_BODY_BYTES}-{MAX_BODY_BYTES} (1 MiB is the most this version "
            "allows: larger bodies cost the engine memory and CPU)"
        )
    return value


def _args(value: int) -> int:
    """0 (inherit) or 1..MAX_ARGS."""
    if value and not 1 <= value <= MAX_ARGS:
        raise ValueError(f"args must be 0 (inherit) or 1-{MAX_ARGS} (the most this version allows)")
    return value


BodyBytes = Annotated[int, Field(ge=0), AfterValidator(_body_bytes)]
ArgsCount = Annotated[int, Field(ge=0), AfterValidator(_args)]


class Limits(Strict):
    """Global request body limits: non-file body bytes and fields (query + body arguments, JSON keys). Bodies are
    inspected fully up to these limits; larger ones are refused (413 / 400), in monitor mode only logged."""

    body_bytes: int = Field(DEFAULT_BODY_BYTES, ge=MIN_BODY_BYTES, le=MAX_BODY_BYTES)
    args: int = Field(DEFAULT_ARGS, ge=1, le=MAX_ARGS)


class PathLimit(Strict):
    """Limits for one path of a site. A limit above the site's applies only when the raw request path is exactly
    the configured path (no encoded characters, `;`, backslashes, `//` or dot segments; case-sensitive); a lower
    limit applies to every spelling of the path."""

    path: str
    match: Match = "prefix"
    body_bytes: BodyBytes = 0
    args: ArgsCount = 0
    comment: str = ""

    @field_validator("comment")
    @classmethod
    def _comment(cls, value: Any) -> Any:
        if re.search(r"[\r\n]", value) or len(value) > 200:
            raise ValueError("comment: one line, max 200 characters")
        return value

    @model_validator(mode="after")
    def _check(self) -> Any:
        check_path(self.path, self.match)
        if not self.body_bytes and not self.args:
            raise ValueError("a path limit needs body_bytes or args")
        return self


class SiteLimits(Strict):
    """A site's own limits (0 = the global limit) and its path limits."""

    body_bytes: BodyBytes = 0
    args: ArgsCount = 0
    paths: list[PathLimit] = Field(default_factory=list)


class SiteConfig(Strict):
    mode: SiteMode = "inherit"
    paranoia: int = Field(0, ge=0, le=4, description="0 = inherit")
    inbound_threshold: int = Field(0, ge=0, le=10000, description="0 = inherit")
    aliases: list[str] = Field(default_factory=list, description="more hosts of the same site")
    limits: SiteLimits = Field(default_factory=SiteLimits)

    @field_validator("aliases")
    @classmethod
    def _aliases(cls, value: Any) -> Any:
        return [check_host(x) for x in value]


class AccessRule(Strict):
    name: str = "Access rule"
    enabled: bool = True
    site: str = ""
    path: str = ""
    match: Match = "prefix"
    action: Literal[ACCESS_ACTIONS] = "block"  # type: ignore[valid-type]
    ips: IPList = Field(default_factory=list)
    status: DenyStatus = 403

    @field_validator("name")
    @classmethod
    def _name(cls, value: Any) -> Any:
        if not NAME_RE.match(value):
            raise ValueError("name: 1-60 letters, digits, spaces and _-.()/")
        return value

    @model_validator(mode="after")
    def _check(self) -> Any:
        if self.site:
            self.__dict__["site"] = check_host(self.site)
        if self.path:
            check_path(self.path, self.match)
        if not self.ips:
            raise ValueError("an access rule needs at least one IP / CIDR")
        if self.action == "only":
            _check_allow_width(self.ips)
        return self


class UrlAllow(Strict):
    path: str
    match: Match = "prefix"
    site: str = ""

    @model_validator(mode="after")
    def _check(self) -> Any:
        check_path(self.path, self.match)
        if self.site:
            self.__dict__["site"] = check_host(self.site)
        return self


class Exclusion(Strict):
    rules: list[str]
    target: str = ""
    site: str = ""
    path: str = ""
    match: Match = "prefix"
    comment: str = ""

    @field_validator("rules", mode="before")
    @classmethod
    def _rules(cls, value: Any) -> Any:
        if isinstance(value, (str, int)):
            value = [x for x in re.split(r"[\s,]+", str(value)) if x]
        if not value:
            raise ValueError("at least one rule id, range or tag:... is required")
        return [check_rule_ref(x) for x in value]

    @field_validator("target")
    @classmethod
    def _target(cls, value: Any) -> Any:
        if value and not TARGET_RE.match(value):
            raise ValueError(f"invalid target {value!r} (examples: ARGS:comment, REQUEST_COOKIES:session, ARGS_NAMES)")
        return value

    @field_validator("comment")
    @classmethod
    def _comment(cls, value: Any) -> Any:
        if re.search(r"[\r\n]", value) or len(value) > 200:
            raise ValueError("comment: one line, max 200 characters")
        return value

    @model_validator(mode="after")
    def _check(self) -> Any:
        if self.site:
            self.__dict__["site"] = check_host(self.site)
        if self.path:
            check_path(self.path, self.match)
        return self


def _codes(value: Any) -> list[str]:
    out: list[str] = []
    for item in value or []:
        code = str(item).strip().upper()
        if not COUNTRY_RE.match(code):
            raise ValueError(f"invalid country code {code!r} (two letters, e.g. GB)")
        if code not in out:
            out.append(code)
    return out


Codes = Annotated[list[str], BeforeValidator(_codes)]
CountryMode = Annotated[Literal[COUNTRY_MODES], BeforeValidator(_yaml_bool_to_word)]  # type: ignore[valid-type]


class CountrySite(Strict):
    setting: Literal["default", "changes", "own", "off"] = "default"
    add: Codes = Field(default_factory=list)
    remove: Codes = Field(default_factory=list)
    base_mode: Literal["block", "allow"] = "block"
    own_mode: Literal["block", "allow"] = "block"
    own_list: Codes = Field(default_factory=list)


class Countries(Strict):
    mode: CountryMode = "off"
    list: Codes = Field(default_factory=builtins.list)
    database: Literal[GEO_DATABASES] = "user"  # type: ignore[valid-type]
    sites: dict[str, CountrySite] = Field(default_factory=dict)

    @field_validator("sites")
    @classmethod
    def _sites(cls, value: Any) -> Any:
        _limit("countries.sites", value, LIMITS["country_sites"])
        return {check_host(k): s for k, s in value.items()}


class Anon(Strict):
    tor: Category = "off"
    vpn: Category = "off"
    datacenter: Category = "off"
    allow_crawlers: bool = True
    allow_relay: bool = True
    paths: list[str] = Field(default_factory=list, description="only these path prefixes (empty = all)")
    exempt_sites: list[str] = Field(default_factory=list)
    status: DenyStatus = 403

    @field_validator("paths")
    @classmethod
    def _paths(cls, value: Any) -> Any:
        for p in value:
            check_path(p, "prefix")
        return value

    @field_validator("exempt_sites")
    @classmethod
    def _sites(cls, value: Any) -> Any:
        return [check_host(x) for x in value]


class RateLimit(Strict):
    """A rate limit rule (AWS WAF style): per client IP, fixed window; over the limit the IP is blocked (or only
    counted) until the window ends, or for `penalty` seconds."""

    name: str
    enabled: bool = True
    site: str = ""
    path: str = ""
    match: Match = "prefix"
    methods: list[str] = Field(default_factory=list, description="empty = all methods")
    count_static: bool = False
    limit: int = Field(ge=1, le=1000000)
    window: int = 60
    action: Literal[RATE_ACTIONS] = "block"  # type: ignore[valid-type]
    # at most 3600 s: ModSecurity drops an IP's collection record SecCollectionTimeout (3600 s) after its last write,
    # and a banned IP that stays silent causes no writes - a longer ban would silently end after an hour
    penalty: int = Field(0, ge=0, le=3600, description="seconds the IP stays blocked (block only), 0 = window end")
    status: DenyStatus = 429
    # the engine collection holding this rule's counters (ruleids.RATE_COLLECTIONS); "" = assigned when the config is
    # validated: the one the rule had in the last apply (parse: stored_collections), else the least-full one. Saved by
    # the CLI, MCP and REST API changes, kept from then on - set by OpenWAF, not by hand
    collection: Literal["", "resource", "session", "user"] = ""

    @field_validator("name")
    @classmethod
    def _name(cls, value: Any) -> Any:
        if not NAME_RE.match(value):
            raise ValueError("name: 1-60 letters, digits, spaces and _-.()/")
        return value

    @field_validator("methods", mode="before")
    @classmethod
    def _methods(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = [x for x in re.split(r"[\s,]+", value) if x]
        out: list[str] = []
        for method in value or []:
            method = str(method).strip().upper()
            if method not in RATE_METHODS:
                raise ValueError(f"unknown method {method!r} (one of {', '.join(RATE_METHODS)})")
            if method not in out:
                out.append(method)
        return out

    @field_validator("window")
    @classmethod
    def _window(cls, value: Any) -> Any:
        if value not in RATE_WINDOWS:
            raise ValueError(f"window must be one of {', '.join(str(w) for w in RATE_WINDOWS)} seconds")
        return value

    @model_validator(mode="after")
    def _check(self) -> Any:
        if self.site:
            self.__dict__["site"] = check_host(self.site)
        if self.path:
            check_path(self.path, self.match)
        if self.action == "count":
            self.__dict__["penalty"] = 0  # counting never bans
        return self


# The defaults of a rate limit rule, for the interfaces that list the fields themselves (REST body, MCP tool, CLI
# options): one source, checked by tests/test_rate_and_labels_interfaces.py.
RATE_DEFAULTS: dict[str, Any] = {
    name: info.get_default(call_default_factory=True)
    for name, info in RateLimit.model_fields.items()
    if not info.is_required() and name != "collection"  # assigned by OpenWAF, not an option of the interfaces
}


class Labels(Strict):
    """What per-app settings from Traefik / Docker labels (plugin options mode, paranoia, excludeRules, failOpen,
    skipStaticFiles) may do. Enforced by the generated engine rules."""

    allowed: bool = True
    stricter_only: bool = True
    exclude_rules: list[str] = Field(default_factory=list, description="rule refs apps may exclude (excludeRules)")

    @field_validator("exclude_rules", mode="before")
    @classmethod
    def _refs(cls, value: Any) -> Any:
        if isinstance(value, (str, int)):
            value = [x for x in re.split(r"[\s,]+", str(value)) if x]
        out: list[str] = []
        for ref in value or []:
            ref = check_rule_ref(ref)
            if ref not in out:
                out.append(ref)
        _limit("labels.exclude_rules", out, LIMITS["label_exclusions"])
        return out


# ------------------------------------------------------------------ apps
# An app is a group of routes (host [+ path prefix]) with one configuration: mode, paranoia, inbound_threshold and
# limits apply to every route of the app, path by path (scoping.py, generator.app_scope_rules).
APP_SETTINGS_ENFORCED = True
APP_NAME_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\Z", re.ASCII)
APP_LIMITS = {"apps": 200, "routes_per_app": 100, "routes": 1000}
APP_SETTING_FIELDS = ("mode", "paranoia", "inbound_threshold", "limits")


def check_app_name(value: Any) -> str:
    name = str(value).strip()
    if not APP_NAME_RE.match(name):
        raise ValueError(
            f"invalid app name {name!r}: 1-63 lower-case letters, digits, - and _, starting and ending with a letter "
            "or digit (e.g. shop)"
        )
    return name


def check_route_path(value: Any) -> str:
    """An app route's path prefix as Traefik's PathPrefix compares it (plain string prefix, case-sensitive): "" or "/"
    = the whole host."""
    path = str(value or "").strip()
    if path in ("", "/"):
        return ""
    if not PATH_SAFE_RE.match(path):
        raise ValueError(f"invalid path {path!r}: must start with / and contain only URL-safe characters")
    return path


def parse_route(value: Any) -> dict[str, str]:
    """`shop.example.com`, `api.example.com/v2` or {host, path} -> {host, path} (validated; path "" = whole host)."""
    if isinstance(value, dict):
        host, path = value.get("host", ""), value.get("path", "")
        unknown = set(value) - {"host", "path"}
        if unknown:
            raise ValueError(f"unknown route key(s): {', '.join(sorted(map(str, unknown)))} (expected host, path)")
    else:
        text = str(value or "").strip()
        slash = text.find("/")
        host, path = (text, "") if slash < 0 else (text[:slash], text[slash:])
    host = check_host(str(host))
    if host.startswith("*."):
        raise ValueError(f"invalid route host {host!r}: an app route is one exact host (Traefik's Host() has no "
                         "wildcards)")  # fmt: skip
    return {"host": host, "path": check_route_path(path)}


def route_key(host: str, path: str) -> str:
    """The display form and identity of a route: `host` or `host/path`."""
    return f"{host}{path}"


class AppRoute(Strict):
    """An anchor: a route (one host, optionally a path prefix) the admin put into the app."""

    host: str
    path: str = ""

    @model_validator(mode="before")
    @classmethod
    def _parse(cls, value: Any) -> Any:
        if isinstance(value, BaseModel):
            return value.model_dump()
        return parse_route(value)

    @property
    def key(self) -> str:
        return route_key(self.host, self.path)


class AppLimits(Strict):
    body_bytes: BodyBytes = 0
    args: ArgsCount = 0


class AppConfig(Strict):
    """One app: its anchor routes, whether more routes join automatically, and its settings (refused while
    APP_SETTINGS_ENFORCED is False)."""

    routes: list[AppRoute]
    auto_join: bool = True
    mode: SiteMode = "inherit"
    paranoia: int = Field(0, ge=0, le=4, description="0 = inherit")
    inbound_threshold: int = Field(0, ge=0, le=10000, description="0 = inherit")
    limits: AppLimits = Field(default_factory=AppLimits)

    @field_validator("routes")
    @classmethod
    def _routes(cls, value: list[AppRoute]) -> list[AppRoute]:
        if not value:
            raise ValueError("an app needs at least one route (host or host/path)")
        out: list[AppRoute] = []
        for route in value:
            if all(route.key != seen.key for seen in out):
                out.append(route)
        if len(out) > APP_LIMITS["routes_per_app"]:
            raise ValueError(f"at most {APP_LIMITS['routes_per_app']} routes per app, got {len(out)}")
        return out

    def settings_set(self) -> list[str]:
        """The settings this app sets (not inherited)."""
        out = [name for name in ("mode", "paranoia", "inbound_threshold") if getattr(self, name) != _APP_DEFAULTS[name]]
        if self.limits.body_bytes or self.limits.args:
            out.append("limits")
        return out


_APP_DEFAULTS = {"mode": "inherit", "paranoia": 0, "inbound_threshold": 0}


class Logs(Strict):
    days: int = Field(30, ge=1, le=3650)
    max_mb: int = Field(1024, ge=10, le=1024 * 1024)
    low_score: bool = False


class Config(Strict):
    mode: Mode = "block"
    paranoia: int = Field(1, ge=1, le=4)
    inbound_threshold: int = Field(5, ge=1, le=10000)
    deny_status: DenyStatus = 403
    block_direct_ip: bool = True
    # paths that skip the country, Tor / VPN / datacenter and direct-IP rules (plain GET/HEAD fetches only): exempt.py
    network_exempt_paths: list[str] = Field(default_factory=lambda: list(exempt.DEFAULT))
    ip_allow: IPList = Field(default_factory=list)
    ip_block: IPList = Field(default_factory=list)
    access_rules: list[AccessRule] = Field(default_factory=list)
    url_allow: list[UrlAllow] = Field(default_factory=list)
    countries: Countries = Field(default_factory=Countries)
    anon: Anon = Field(default_factory=Anon)
    exclusions: list[Exclusion] = Field(default_factory=list)
    custom_rules: str = ""
    sites: dict[str, SiteConfig] = Field(default_factory=dict)
    rate_limits: list[RateLimit] = Field(default_factory=list)
    labels: Labels = Field(default_factory=Labels)
    limits: Limits = Field(default_factory=Limits)
    logs: Logs = Field(default_factory=Logs)
    apps: dict[str, AppConfig] = Field(default_factory=dict)
    # `openwaf serve` asks GitHub once a day whether a newer release exists (updatecheck.py; never installs anything)
    update_check: bool = True

    @field_validator("apps", mode="before")
    @classmethod
    def _apps(cls, value: Any) -> Any:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("apps: expected a mapping name -> {routes: [...]}")
        if len(value) > APP_LIMITS["apps"]:
            raise ValueError(f"apps: at most {APP_LIMITS['apps']} apps, got {len(value)}")
        return {check_app_name(k): (a if a is not None else {}) for k, a in value.items()}

    @field_validator("sites", mode="before")
    @classmethod
    def _sites(cls, value: Any) -> Any:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("sites: expected a mapping host -> settings")
        return {check_host(k): (s if s is not None else {}) for k, s in value.items()}

    @field_validator("custom_rules", mode="before")
    @classmethod
    def _custom(cls, value: Any) -> Any:
        return check_custom_rules(value or "")

    @field_validator("ip_allow")
    @classmethod
    def _ip_allow(cls, value: list[str]) -> list[str]:
        _check_allow_width(value)
        return value

    @field_validator("network_exempt_paths", mode="before")
    @classmethod
    def _exempt(cls, value: Any) -> Any:
        if value is not None and not isinstance(value, list):
            raise ValueError("network_exempt_paths: a list of paths, e.g. [/.well-known/] (one path is [/x/])")
        value = [str(p).strip() for p in value or [] if str(p).strip()]
        _limit("network_exempt_paths", value, exempt.MAX)
        for path in value:
            problem = exempt.check_one(path)
            if problem:
                raise ValueError(problem)
        return list(dict.fromkeys(value))

    @model_validator(mode="before")
    @classmethod
    def _migrate_country_exempt_paths(cls, data: Any) -> Any:
        """0.1.2 and older: `countries.exempt_paths` (country rules only; direct-IP blocking had /.well-known/ built
        in). Moved to network_exempt_paths, which now also covers the Tor / VPN / datacenter rules. /.well-known/ stays
        when direct-IP blocking is on (it was always exempt there); entries the new check refuses are dropped and
        logged - an upgrade never makes a valid openwaf.yml invalid."""
        if not isinstance(data, dict) or not isinstance(data.get("countries"), dict):
            return data
        if "exempt_paths" not in data["countries"]:
            return data
        data = {**data, "countries": dict(data["countries"])}
        old = data["countries"].pop("exempt_paths") or []
        if "network_exempt_paths" in data:
            return data
        paths, dropped = exempt.clean([str(p) for p in old] if isinstance(old, list) else [])
        for problem in dropped:
            log.warning("countries.exempt_paths -> network_exempt_paths: dropped: %s", problem)
        if data.get("block_direct_ip", True) is not False and not exempt.covers(paths, exempt.ACME_SAMPLE):
            paths = [*exempt.DEFAULT, *paths]
        if len(paths) > exempt.MAX:
            log.warning("countries.exempt_paths -> network_exempt_paths: kept %d of %d", exempt.MAX, len(paths))
        data["network_exempt_paths"] = paths[: exempt.MAX]
        return data

    @model_validator(mode="after")
    def _cross(self) -> Config:
        for key in ("access_rules", "url_allow", "exclusions", "sites", "rate_limits"):
            _limit(key, getattr(self, key), LIMITS[key])
        names = [rule.name.lower() for rule in self.rate_limits]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise ValueError(f"rate_limits: names must be unique (case-insensitive): {', '.join(duplicates)}")
        _assign_rate_collections(self.rate_limits)
        paths = [path for site in self.sites.values() for path in site.limits.paths]
        _limit("limit paths (all sites)", paths, LIMITS["limit_paths"])
        hosts: set[str] = set()
        configured: set[str] = set()  # hosts of sites with settings (not only path limits)
        for name, site in self.sites.items():
            for host in [name, *site.aliases]:
                if host in hosts:
                    raise ValueError(f"host {host} belongs to more than one site")
                hosts.add(host)
                if site_has_settings(site):
                    configured.add(host)
        if self.countries.mode != "off" and not self.countries.list:
            raise ValueError("countries: mode is block/allow but the country list is empty")
        _check_apps(self, configured)
        return self


def site_has_settings(site: SiteConfig) -> bool:
    """A site with own settings besides path limits (and aliases)."""
    return bool(
        site.mode != "inherit" or site.paranoia or site.inbound_threshold or site.limits.body_bytes or site.limits.args
    )


def _check_apps(cfg: Config, site_hosts: set[str]) -> None:
    """Cross-checks of `apps:`: every route is an anchor of one app only; app settings are refused while the engine
    does not enforce them (APP_SETTINGS_ENFORCED). A host's `sites:` settings stay its own settings: they apply to
    its routes that are not in an app (and its path limits on top of the app's)."""
    owner: dict[str, str] = {}
    total = 0
    for name, app in cfg.apps.items():
        if not APP_SETTINGS_ENFORCED and app.settings_set():
            raise ValueError(
                f"apps.{name}: {', '.join(app.settings_set())} - app settings are not enforced yet: an app only "
                "groups routes, and the engine applies the per-host settings of sites: and the global settings. "
                "Remove them from the app; a host that is not a whole-host route of an app can have its own settings "
                "under sites: (openwaf site set <host> ...)"
            )
        for route in app.routes:
            total += 1
            if route.key in owner and owner[route.key] != name:
                raise ValueError(f"route {route.key} is an anchor of two apps: {owner[route.key]} and {name}")
            owner[route.key] = name
            # a whole-host route next to a `sites:` entry with settings: the site's settings are the host's own
            # (its routes that are not in the app); `openwaf app set` moves them when every route is in the app
    if total > APP_LIMITS["routes"]:
        raise ValueError(f"apps: at most {APP_LIMITS['routes']} routes in all apps, got {total}")


def _assign_rate_collections(rules: list[RateLimit]) -> None:
    """Give every rate limit without a collection the least-full one (ties: RATE_COLLECTIONS order), in list order -
    deterministic, so a config written by an older version migrates the same way every time. A collection holds at
    most RATE_RULES_PER_COLLECTION rules (disabled ones too: enabling one must never fail), so LIMITS["rate_limits"]
    rules always fit. Hand-written collections are kept; one that is over-full is an error."""
    count = dict.fromkeys(RATE_COLLECTIONS, 0)
    for rule in rules:
        if rule.collection:
            count[rule.collection] += 1
    full = [name for name, n in count.items() if n > RATE_RULES_PER_COLLECTION]
    if full:
        raise ValueError(
            f"rate_limits: more than {RATE_RULES_PER_COLLECTION} rules have collection {', '.join(full)} - remove "
            "`collection:` from some of them (OpenWAF assigns a free one)"
        )
    for rule in rules:
        if not rule.collection:
            least = min(count, key=lambda name: count[name])  # min() keeps the first of equals
            rule.__dict__["collection"] = least
            count[least] += 1


class ConfigError(Exception):
    """Invalid configuration; str() is a readable multi-line message."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


def _format(error: ValidationError) -> list[str]:
    out = []
    for err in error.errors():
        loc = ".".join(str(x) for x in err["loc"] if not str(x).startswith("function-"))
        msg = err["msg"].removeprefix("Value error, ")
        out.append(f"{loc}: {msg}" if loc else msg)
    return out


def rate_counter_key(name: str) -> str:
    """The counter variable of the rate limit named `name` (generator.rate_key): stable while the name stays."""
    return "rl" + hashlib.sha256(name.lower().encode()).hexdigest()[:6]


def _with_stored_collections(data: dict[str, Any], stored: dict[str, str]) -> dict[str, Any]:
    """`data` with the stored collection (`stored`: counter key -> collection, see parse) filled in for every rate
    limit that has none - as long as that collection has room next to the ones written in the file."""
    rules = data.get("rate_limits")
    if not stored or not isinstance(rules, list):
        return data
    count = dict.fromkeys(RATE_COLLECTIONS, 0)
    for rule in rules:
        if isinstance(rule, dict) and isinstance(rule.get("collection"), str) and rule["collection"] in count:
            count[rule["collection"]] += 1
    filled: list[Any] = []
    for rule in rules:
        if isinstance(rule, dict) and rule.get("collection") in (None, "") and isinstance(rule.get("name"), str):
            collection = stored.get(rate_counter_key(rule["name"]), "")
            if collection in count and count[collection] < RATE_RULES_PER_COLLECTION:
                rule = {**rule, "collection": collection}
                count[collection] += 1
        filled.append(rule)
    return {**data, "rate_limits": filled}


def parse(data: Any, stored_collections: dict[str, str] | None = None) -> Config:
    """Validate parsed YAML / JSON data. Raises ConfigError with one readable line per problem.

    `stored_collections` (counter key -> collection, from the backend's state: the rules last applied) gives a rate
    limit without `collection` in the data the one it had before; the others get the least-full one. So a rule written
    by hand keeps its counters across later hand edits without OpenWAF writing to openwaf.yml."""
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(["the config file must contain a mapping (key: value)"])
    try:
        return Config.model_validate(_with_stored_collections(data, stored_collections or {}))
    except ValidationError as error:
        raise ConfigError(_format(error)) from None


def loads(text: str, stored_collections: dict[str, str] | None = None) -> Config:
    """Parse and validate YAML text (`stored_collections`: see parse). Raises ConfigError."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise ConfigError([f"YAML syntax error: {error}"]) from None
    return parse(data, stored_collections)


def load(path: str) -> Config:
    """Load and validate; a missing file means all defaults."""
    if not os.path.exists(path):
        return Config()
    with open(path, encoding="utf-8") as f:
        return loads(f.read())


def to_dict(cfg: Config) -> dict[str, Any]:
    """Plain JSON-compatible dict (for display, the API and saving)."""
    return cfg.model_dump(mode="json")


def _compact_apps(apps: dict[str, Any]) -> dict[str, Any]:
    """`apps:` as written to openwaf.yml: routes as `host` / `host/path` strings, inherited settings left out."""
    out: dict[str, Any] = {}
    for name, app in apps.items():
        entry: dict[str, Any] = {"routes": [route_key(r["host"], r["path"]) for r in app["routes"]]}
        if not app["auto_join"]:
            entry["auto_join"] = False
        for key, default in _APP_DEFAULTS.items():
            if app[key] != default:
                entry[key] = app[key]
        limits = {k: v for k, v in app["limits"].items() if v}
        if limits:
            entry["limits"] = limits
        out[name] = entry
    return out


def dumps(cfg: Config) -> str:
    """YAML text of the config with all defaults filled in. `apps:` is left out when there are none (a file written
    by this version then still loads in 0.1.3, which refuses the unknown key) and written compactly otherwise. For the
    same reason `update_check` is written only when it is off."""
    head = "# OpenWAF for Traefik configuration. Docs: https://github.com/zeeemughal/openwaf-traefik\n"
    data = to_dict(cfg)
    if data.get("apps"):
        data["apps"] = _compact_apps(data["apps"])
    else:
        data.pop("apps", None)
    if data.get("update_check") is True:
        data.pop("update_check")
    return head + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)


def save(cfg: Config, path: str) -> None:
    """Write atomically (temp file + rename) with mode 0600."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(dumps(cfg))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
