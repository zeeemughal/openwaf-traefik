# SPDX-License-Identifier: Apache-2.0
"""OpenWAF configuration: one YAML file (openwaf.yml), strict validation with clear errors.

The model is validated with pydantic and handed to the generator as a plain dict (`Config.model_dump()`), so the
generator ported from OpenWAF for aaPanel keeps working on dicts.

Everything that ends up in ModSecurity configuration is validated here (hosts, paths, regexes, IPs, rule ids,
targets, custom rules); the generator additionally escapes values.
"""
from __future__ import annotations

import builtins
import os
import re
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, field_validator, model_validator

from .ruleids import LIMITS
from .util import norm_host, norm_ip

HOST_RE = re.compile(r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
PATH_SAFE_RE = re.compile(r"^/[A-Za-z0-9_\-\./~%+=:@!,;()*]{0,500}$")
TARGET_RE = re.compile(r"^(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|"
                       r"REQUEST_HEADERS|REQUEST_HEADERS_NAMES|REQUEST_BODY|XML|FILES|FILES_NAMES|REQUEST_URI|REQUEST_FILENAME|"
                       r"REQUEST_BASENAME|QUERY_STRING|REQUEST_LINE)(:[A-Za-z0-9_\-\.\[\]/@]{1,128})?$")
RULE_RE = re.compile(r"^(\d{1,9}(-\d{1,9})?)$")
TAG_RE = re.compile(r"^tag:[A-Za-z0-9_\-/\.]{1,100}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
NAME_RE = re.compile(r"^[A-Za-z0-9 _\-\.()/]{1,60}$")
RESERVED_ID_RANGES = ((4100000, 4199999), (900000, 999999), (200000, 200099), (9000000, 9999999))
CUSTOM_MAX = 256 * 1024
# directives allowed in custom rules (everything else - Include, LoadModule, Apache directives, engine/log
# settings - is rejected: custom rules can be set over the REST API and the MCP server)
CUSTOM_DIRECTIVES = {
    "SecRule", "SecAction", "SecMarker", "SecRuleRemoveById", "SecRuleRemoveByTag", "SecRuleRemoveByMsg",
    "SecRuleUpdateTargetById", "SecRuleUpdateTargetByTag", "SecRuleUpdateTargetByMsg", "SecRuleUpdateActionById",
}
CUSTOM_FORBIDDEN_RE = re.compile(r"\bexec\s*:|@inspectFile|FromFile\b|@pmf\b|@ipMatchF\b|@gsbLookup|\bSecRuleScript\b", re.I)


def _yaml_bool_to_word(v: Any) -> Any:
    """YAML 1.1 reads `off` / `on` as booleans: accept them as the words the user typed."""
    if v is False:
        return "off"
    if v is True:
        return "on"
    return v


def _mode(v: Any) -> Any:
    v = _yaml_bool_to_word(v)
    if isinstance(v, str):
        v = v.strip().lower()
        if v == "detect":
            return "monitor"
    return v


Mode = Annotated[Literal["monitor", "block"], BeforeValidator(_mode)]
SiteMode = Annotated[Literal["inherit", "monitor", "block", "off"], BeforeValidator(_mode)]
Match = Literal["prefix", "exact", "regex"]
Category = Annotated[Literal["off", "monitor", "block"], BeforeValidator(_mode)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


def check_host(v: str) -> str:
    h = norm_host(v)
    if not HOST_RE.match(h) or len(h) > 253:
        raise ValueError(f"invalid host {v!r} (expected e.g. app.example.com or *.example.com)")
    return h


def check_path(path: str, match: str) -> None:
    if match == "regex":
        if not path or len(path) > 300 or re.search(r"[\"\r\n]", path):
            raise ValueError("invalid regular expression")
        try:
            re.compile(path)
        except re.error as e:
            raise ValueError(f"invalid regular expression: {e}") from e
    elif not PATH_SAFE_RE.match(path or ""):
        raise ValueError(f"invalid path {path!r}: must start with / and contain only URL-safe characters")


def check_ip(v: str) -> str:
    n = norm_ip(str(v))
    if not n:
        raise ValueError(f"invalid IP address or CIDR {v!r}")
    return n


def check_rule_ref(v: str) -> str:
    v = str(v).strip()
    if not (RULE_RE.match(v) or TAG_RE.match(v)):
        raise ValueError(f"invalid rule {v!r} (expected an id like 942100, a range 942100-942999 or tag:attack-sqli)")
    if "-" in v and not v.startswith("tag:"):
        lo, hi = (int(x) for x in v.split("-"))
        if lo > hi:
            raise ValueError(f"invalid rule range {v!r}")
    return v


def logical_lines(text: str):
    """Split like Apache's cfg_getline: a line continues only when it ends with a single backslash immediately before
    the newline (`[^\\]\\\n`). Trailing whitespace or an escaped backslash end the line. Yields (first line no, line)."""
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
    m = CUSTOM_FORBIDDEN_RE.search(body)
    if m:
        raise ValueError(f"custom rules: {m.group(0).strip()!r} is not allowed")
    if PIPE_RE.search(body):
        raise ValueError("custom rules: piped targets (\"|command\") are not allowed")
    for no, line in enumerate(body.split("\n"), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("<"):
            raise ValueError(f"custom rules line {no}: Apache sections (<...>) are not allowed")
        w = BARE_WORD_RE.match(s)
        if w and w.group(1) not in CUSTOM_DIRECTIVES:
            raise ValueError(f"custom rules line {no}: {w.group(1)!r} is not allowed "
                             f"(allowed directives: {', '.join(sorted(CUSTOM_DIRECTIVES))})")
    for no, line in logical_lines(body):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        word = s.split(None, 1)[0]
        if word not in CUSTOM_DIRECTIVES:
            raise ValueError(f"custom rules line {no}: directive {word!r} is not allowed "
                             f"(allowed: {', '.join(sorted(CUSTOM_DIRECTIVES))})")
        for m in re.finditer(r"\bid\s*:\s*'?(\d+)", s):
            i = int(m.group(1))
            for lo, hi in RESERVED_ID_RANGES:
                if lo <= i <= hi:
                    raise ValueError(f"custom rules line {no}: rule id {i} is reserved (4100000-4199999 OpenWAF, "
                                     "900000-999999 CRS, 200000-200099 engine, 9000000-9999999 CRS plugins); "
                                     "use 1-99999 or 1000000-3999999")
    return body


def _limit(name: str, items, limit: int) -> None:
    if len(items) > limit:
        raise ValueError(f"{name}: at most {limit} entries (rule id block size), got {len(items)}")


def _ip_list(v: Any) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise ValueError("expected a list of IP addresses / CIDRs")
    out: list[str] = []
    for x in v:
        if isinstance(x, dict):          # also accept {ip: ..., note: ...}
            x = x.get("ip", "")
        n = check_ip(x)
        if n not in out:
            out.append(n)
    return out


IPList = Annotated[list[str], BeforeValidator(_ip_list)]


class SiteConfig(Strict):
    mode: SiteMode = "inherit"
    paranoia: int = Field(0, ge=0, le=4, description="0 = inherit")
    inbound_threshold: int = Field(0, ge=0, le=10000, description="0 = inherit")
    aliases: list[str] = Field(default_factory=list, description="more hosts of the same site")

    @field_validator("aliases")
    @classmethod
    def _aliases(cls, v):
        return [check_host(x) for x in v]


class AccessRule(Strict):
    name: str = "Access rule"
    enabled: bool = True
    site: str = ""
    path: str = ""
    match: Match = "prefix"
    action: Literal["only", "block"] = "block"
    ips: IPList = Field(default_factory=list)
    status: int = Field(403, ge=400, le=599)

    @field_validator("name")
    @classmethod
    def _name(cls, v):
        if not NAME_RE.match(v):
            raise ValueError("name: 1-60 letters, digits, spaces and _-.()/")
        return v

    @model_validator(mode="after")
    def _check(self):
        if self.site:
            self.__dict__["site"] = check_host(self.site)
        if self.path:
            check_path(self.path, self.match)
        if not self.ips:
            raise ValueError("an access rule needs at least one IP / CIDR")
        return self


class UrlAllow(Strict):
    path: str
    match: Match = "prefix"
    site: str = ""

    @model_validator(mode="after")
    def _check(self):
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
    def _rules(cls, v):
        if isinstance(v, (str, int)):
            v = [x for x in re.split(r"[\s,]+", str(v)) if x]
        if not v:
            raise ValueError("at least one rule id, range or tag:... is required")
        return [check_rule_ref(x) for x in v]

    @field_validator("target")
    @classmethod
    def _target(cls, v):
        if v and not TARGET_RE.match(v):
            raise ValueError(f"invalid target {v!r} (examples: ARGS:comment, REQUEST_COOKIES:session, ARGS_NAMES)")
        return v

    @field_validator("comment")
    @classmethod
    def _comment(cls, v):
        if re.search(r"[\r\n]", v) or len(v) > 200:
            raise ValueError("comment: one line, max 200 characters")
        return v

    @model_validator(mode="after")
    def _check(self):
        if self.site:
            self.__dict__["site"] = check_host(self.site)
        if self.path:
            check_path(self.path, self.match)
        return self


def _codes(v):
    out = []
    for c in v or []:
        c = str(c).strip().upper()
        if not COUNTRY_RE.match(c):
            raise ValueError(f"invalid country code {c!r} (two letters, e.g. GB)")
        if c not in out:
            out.append(c)
    return out


Codes = Annotated[list[str], BeforeValidator(_codes)]
CountryMode = Annotated[Literal["off", "block", "allow"], BeforeValidator(_yaml_bool_to_word)]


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
    exempt_paths: builtins.list[str] = Field(default_factory=lambda: ["/.well-known/"])
    database: Literal["user", "dbip"] = "user"
    sites: dict[str, CountrySite] = Field(default_factory=dict)

    @field_validator("exempt_paths")
    @classmethod
    def _paths(cls, v):
        _limit("exempt_paths", v, LIMITS["country_exempt_paths"])
        for p in v:
            check_path(p, "prefix")
        return v

    @field_validator("sites")
    @classmethod
    def _sites(cls, v):
        _limit("countries.sites", v, LIMITS["country_sites"])
        return {check_host(k): s for k, s in v.items()}


class Anon(Strict):
    tor: Category = "off"
    vpn: Category = "off"
    datacenter: Category = "off"
    allow_crawlers: bool = True
    allow_relay: bool = True
    paths: list[str] = Field(default_factory=list, description="only these path prefixes (empty = all)")
    exempt_sites: list[str] = Field(default_factory=list)
    status: int = Field(403, ge=400, le=599)

    @field_validator("paths")
    @classmethod
    def _paths(cls, v):
        for p in v:
            check_path(p, "prefix")
        return v

    @field_validator("exempt_sites")
    @classmethod
    def _sites(cls, v):
        return [check_host(x) for x in v]


class Logs(Strict):
    days: int = Field(30, ge=1, le=3650)
    max_mb: int = Field(1024, ge=10, le=1024 * 1024)
    low_score: bool = False


class Config(Strict):
    mode: Mode = "block"
    paranoia: int = Field(1, ge=1, le=4)
    inbound_threshold: int = Field(5, ge=1, le=10000)
    deny_status: int = Field(403, ge=400, le=599)
    block_direct_ip: bool = True
    ip_allow: IPList = Field(default_factory=list)
    ip_block: IPList = Field(default_factory=list)
    access_rules: list[AccessRule] = Field(default_factory=list)
    url_allow: list[UrlAllow] = Field(default_factory=list)
    countries: Countries = Field(default_factory=Countries)
    anon: Anon = Field(default_factory=Anon)
    exclusions: list[Exclusion] = Field(default_factory=list)
    custom_rules: str = ""
    sites: dict[str, SiteConfig] = Field(default_factory=dict)
    logs: Logs = Field(default_factory=Logs)

    @field_validator("sites", mode="before")
    @classmethod
    def _sites(cls, v):
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("sites: expected a mapping host -> settings")
        return {check_host(k): (s if s is not None else {}) for k, s in v.items()}

    @field_validator("custom_rules", mode="before")
    @classmethod
    def _custom(cls, v):
        return check_custom_rules(v or "")

    @model_validator(mode="after")
    def _cross(self):
        for key in ("access_rules", "url_allow", "exclusions", "sites"):
            _limit(key, getattr(self, key), LIMITS[key])
        hosts = set()
        for name, s in self.sites.items():
            for h in [name] + s.aliases:
                if h in hosts:
                    raise ValueError(f"host {h} belongs to more than one site")
                hosts.add(h)
        if self.countries.mode != "off" and not self.countries.list:
            raise ValueError("countries: mode is block/allow but the country list is empty")
        return self


class ConfigError(Exception):
    """Invalid configuration; str() is a readable multi-line message."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


def _format(e: ValidationError) -> list[str]:
    out = []
    for err in e.errors():
        loc = ".".join(str(x) for x in err["loc"] if not str(x).startswith("function-"))
        msg = err["msg"].removeprefix("Value error, ")
        out.append(f"{loc}: {msg}" if loc else msg)
    return out


def parse(data: Any) -> Config:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(["the config file must contain a mapping (key: value)"])
    try:
        return Config.model_validate(data)
    except ValidationError as e:
        raise ConfigError(_format(e)) from None


def loads(text: str) -> Config:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ConfigError([f"YAML syntax error: {e}"]) from None
    return parse(data)


def load(path: str) -> Config:
    """Load and validate; a missing file means all defaults."""
    if not os.path.exists(path):
        return Config()
    with open(path, encoding="utf-8") as f:
        return loads(f.read())


def to_dict(cfg: Config) -> dict:
    return cfg.model_dump(mode="json")


def dumps(cfg: Config) -> str:
    head = "# OpenWAF for Traefik configuration. Docs: https://github.com/zeeemughal/openwaf-traefik\n"
    return head + yaml.safe_dump(to_dict(cfg), sort_keys=False, allow_unicode=True, default_flow_style=False)


def save(cfg: Config, path: str) -> None:
    """Write atomically (temp file + rename) with mode 0600."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(dumps(cfg))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def site_hosts(cfg: dict) -> dict:
    """{site: {"domains": [host, *aliases]}} - the shape the generator ported from aaPanel expects."""
    return {name: {"domains": [name] + list(s.get("aliases") or [])} for name, s in (cfg.get("sites") or {}).items()}
