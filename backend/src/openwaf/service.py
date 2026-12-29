# SPDX-License-Identifier: Apache-2.0
"""The one core behind every interface (CLI, MCP server, REST API).

Error contract: operations return data; every failure raises `OpError` (its `.result` carries the details, its
`.status` the HTTP status the REST API uses). Changing operations edit openwaf.yml and apply the rules in one
transaction under the apply lock: if the engine rejects the new rules - or writing them fails - both the rule files
and openwaf.yml are restored. Every change, successful or not, is appended to the audit trail with the interface
it came from.

Dry run (`Service(dry_run=True)`, REST `?dry_run=true`): a change is validated and the rules are generated and
linted, but nothing is saved, applied or written to the audit trail, and the audit log is not collected; the result
has the openwaf.yml `diff` and its `config_hash` (SHA-256 of openwaf.yml as previewed). A dry run does not take the
apply lock. The engine's own check (`httpd -t`) only runs on the real change.

Preview binding (`Service(expect=<config_hash>)`, REST `?expect=`): the real change is refused with status 409
(result `stale_preview: true`) when openwaf.yml is no longer the file the preview was made from (another tab, the
CLI, MCP) - the user confirms exactly the change that was shown.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import difflib
import hashlib
import http.client
import ipaddress
import logging
import os
import sqlite3
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from typing import Any, NotRequired, TypedDict

from . import (
    __version__,
    audit,
    autoupdate,
    collector,
    config,
    countries,
    discovery,
    enginekey,
    engineprobe,
    exempt,
    generator,
    hostgroups,
    labels,
    lists,
    ratestate,
    remoteip,
    ruleids,
    scoping,
    sites,
    suggest,
    updatecheck,
)
from . import apply as applymod
from . import apps as appsmod
from .choices import (
    DEFAULT_AUDIT_ENTRIES,
    DEFAULT_LOG_LIMIT,
    LOG_ACTIONS,
    LOG_NETWORKS,
    MAX_AUDIT_ENTRIES,
    MAX_LOG_LIMIT,
    RATE_PRESETS,
)
from .config import Config, ConfigError
from .lint import lint
from .settings import UI_MIN_TOKEN_LENGTH, Settings
from .sites import SiteModes
from .util import norm_host, norm_ip

log = logging.getLogger(__name__)

CANARY_QUERY = "/?openwaf_canary=1%27%20UNION%20SELECT%20password%20FROM%20users--"
CANARY_TIMEOUT = 10.0
EXPLAIN_IP_EVENTS = 20
TARGET_CHECK_DAYS = 7  # `exclusion add --target`: look for the variable in the events of the last N days
TARGET_CHECK_EVENTS = 2000  # ... at most this many (the most recent)
STATS_MAX_HOURS = 24 * 90
STATS_CACHE_SECONDS = 30.0  # /api/stats: the same period is computed at most every 30 s
STALE_PREVIEW = 409  # REST status (with stale_preview: true): openwaf.yml changed since the preview


class OpError(Exception):
    """An operation failed. `.result` has the details (also written to the audit trail for changes); `.status` is
    the HTTP status for the REST API (409 = rejected / failed, 404 = not found, 502 = upstream failed)."""

    def __init__(self, message: str, result: dict[str, Any] | None = None, status: int = 409) -> None:
        super().__init__(message)
        self.result: dict[str, Any] = result or {"ok": False, "error": message}
        self.result.setdefault("ok", False)
        self.result.setdefault("error", message)
        self.status = status


class ChangeResult(TypedDict):
    ok: bool
    change: Any
    apply: NotRequired[dict[str, Any]]
    warnings: NotRequired[list[str]]
    dry_run: NotRequired[bool]  # only previewed: nothing saved or applied
    diff: NotRequired[str]  # dry run: unified diff of openwaf.yml
    files: NotRequired[dict[str, int]]  # dry run: generated rule files and their sizes
    config_hash: NotRequired[str]  # dry run: openwaf.yml as previewed (pass it back as `expect`)


class ApplyOutcome(TypedDict):
    ok: bool
    result: str
    message: str
    checksum: str
    changed: list[str]
    rolled_back: bool
    rollback_result: str
    rate_state_saved: bool


class ApplyPreview(TypedDict):
    ok: bool
    dry_run: bool
    changed: list[str]  # rule files `apply` would write or remove
    config_hash: str  # openwaf.yml as previewed (pass it back as `expect`)


class StatusResult(TypedDict, total=False):
    engine: dict[str, Any]
    config_file: str
    config_error: str
    collector: collector.CollectorStatus
    lists: dict[str, Any]
    lists_auto: dict[str, Any]
    update: dict[str, Any]  # update notice (updatecheck.status): only the last check, nothing is fetched for it
    mode: str
    paranoia: int
    inbound_threshold: int
    sites: dict[str, str]
    counts: dict[str, Any]
    rules_in_sync: bool
    engine_key: bool  # an engine key is set (the engine refuses every request without one); never the key itself
    engine_key_rotation: dict[str, Any]  # rotation in progress: {"previous_until": unix time}
    engine_auth: str  # enforced | not enforced | unknown (checked against the running engine)
    engine_auth_reason: str  # why, when not enforced / unknown
    limits: dict[str, Any]  # effective request body limits and the engine ceilings (Service.limits_summary)
    warnings: list[str]


class ValidateResult(TypedDict):
    ok: bool
    files: dict[str, int]


class SitesResult(TypedDict):
    global_mode: str
    configured: dict[str, Any]
    discovered: list[hostgroups.Site]  # one per host, with its routers
    discovery: str
    unhosted_routers: list[hostgroups.Router]  # HTTP routers without a fixed host (HostRegexp, catch-all, ...)
    tcp_routers: list[hostgroups.TcpRouter]  # never inspected by the HTTP plugin
    middlewares: dict[str, hostgroups.Middleware]  # OpenWAF middlewares in Traefik and their own options
    labels_policy: dict[str, Any]  # openwaf.yml `labels:`


class CanaryTarget(TypedDict):
    url: str
    url_source: str  # argument | OPENWAF_TEST_URL | OPENWAF_TRAEFIK_API
    host: str
    host_source: str  # argument | OPENWAF_TEST_HOST | Traefik | config | url
    host_mode: str  # the host's mode (block | monitor | off), "" if the config is invalid


class CanaryResult(CanaryTarget):
    ok: bool
    status: int
    message: str


def config_hash(text: str | None, files: dict[str, str] | None = None) -> str:
    """SHA-256 of openwaf.yml as stored (None = no file, the same as an empty one: all defaults) - for apply also of
    the rule files generated from it (they depend on the lists too). The engine key rule is left out: the apply
    itself may create the key or end a rotation (Service._prepare_key) - nothing the preview showed. The same holds for
    the key gate's digests (openwaf-gate.conf)."""
    digest = hashlib.sha256((text or "").encode())
    for name in sorted(files or {}):
        if name == generator.GATE:
            continue
        content = "\n".join(line for line in (files or {})[name].split("\n") if f'"id:{ruleids.LABEL_KEY},' not in line)
        digest.update(b"\0" + name.encode() + b"\0" + content.encode())
    return digest.hexdigest()


_stats_cache: dict[tuple[str, float], tuple[float, collector.Stats]] = {}
_stats_lock = threading.Lock()  # REST handlers run in a thread pool
LABEL_WARNINGS_SECONDS = 60.0  # `status` (polled by the UI) asks the Traefik API for the label check at most this often
_label_cache: dict[tuple[str, str, str], tuple[float, list[str]]] = {}
AUTH_STATUS_SECONDS = 30.0  # `status` checks engine authentication against the engine at most this often
_auth_cache: dict[tuple[str, str], tuple[float, engineprobe.Result]] = {}
ROTATION_RETRY_SECONDS = 300  # finish_key_rotation: wait this long after a failed apply
_rotation_retry_at = 0.0


def traefik_entrypoint_url(traefik_api: str) -> str:
    """http://traefik:8080 -> http://traefik (same host, plain HTTP on port 80), "" if it has no host."""
    hostname = urllib.parse.urlsplit(traefik_api).hostname
    if not hostname:
        return ""
    return f"http://[{hostname}]" if ":" in hostname else f"http://{hostname}"


def limits_summary(cfg: Config, every_site: bool = False) -> dict[str, Any]:
    """Effective request body limits: global, the engine ceilings (generator.ceilings) and the sites with their own
    limits or path limits (every_site: all configured sites, with what applies to them)."""
    ceil_body, ceil_args = generator.ceilings(cfg)
    out: dict[str, Any] = {
        "body_bytes": cfg.limits.body_bytes,
        "args": cfg.limits.args,
        "ceilings": {"body_bytes": ceil_body, "args": ceil_args},
        "sites": {},
    }
    for host, site in sorted(cfg.sites.items()):
        own = site.limits
        if not every_site and not (own.body_bytes or own.args or own.paths):
            continue
        out["sites"][host] = {  # a host configured as its own site never gets a wildcard site's limits
            "body_bytes": generator.site_limit(cfg, host, "body_bytes"),
            "args": generator.site_limit(cfg, host, "args"),
            "from": {name: "site" if getattr(own, name) else "global" for name in ("body_bytes", "args")},
            "paths": [path.model_dump() for path in own.paths],
        }
    return out


APP_SETTING_KEYS = ("mode", "paranoia", "inbound_threshold", "body_bytes", "args")


def _set_app_settings(entry: dict[str, Any], settings: dict[str, Any]) -> None:
    """Write the given app settings (None = unchanged) into an app's openwaf.yml entry."""
    unknown = set(settings) - set(APP_SETTING_KEYS)
    if unknown:
        raise ValueError(f"unknown app setting(s): {', '.join(sorted(unknown))}")
    limits = dict(entry.get("limits") or {})
    for key, value in settings.items():
        if value is None:
            continue
        if key in ("body_bytes", "args"):
            limits[key] = int(value)
        else:
            entry[key] = value if key == "mode" else int(value)
    if limits:
        entry["limits"] = limits


def _move_sites(
    before: Config,
    data: dict[str, Any],
    entry: dict[str, Any],
    hosts: list[str],
    only_members: Callable[[str], bool],
) -> dict[str, Any]:
    """Whole-host routes added to an app whose host has its own `sites:` settings: the app takes the strictest of each
    setting (app or site). The site's settings are removed (it keeps its path limits, or goes) only when every route
    Traefik has for the host is a member of the app (`only_members`); otherwise they stay as the host's own settings
    for its other routes - a move never loosens a route outside the app. Returns {host: {setting: [site, app,
    result], "site_kept": bool}}. Refused for a site with aliases, a wildcard site or an alias (split it first)."""
    moved: dict[str, Any] = {}
    glob = appsmod.global_settings(before)
    for host in hosts:
        found = next(((n, s) for n, s in before.sites.items() if host in (n, *s.aliases)), None)
        if found is None or not config.site_has_settings(found[1]):
            continue
        site_name, site = found
        if site_name != host or site.aliases or site_name.startswith("*."):
            raise ValueError(
                f"{host}: its settings come from the site {site_name} (aliases {', '.join(site.aliases) or '-'}) - "
                "only a site of exactly this host can move into an app: split the site first"
            )
        site_values = appsmod.host_settings(before, host)
        app_values = _entry_settings(entry, glob)
        merged = {key: appsmod.strictest(key, [site_values[key], app_values[key]]) for key in APP_SETTING_KEYS}
        changes: dict[str, Any] = {key: [site_values[key], app_values[key], merged[key]] for key in APP_SETTING_KEYS
                                   if site_values[key] != app_values[key]}  # fmt: skip
        _set_app_settings(entry, {k: merged[k] for k in APP_SETTING_KEYS if merged[k] != app_values[k]})
        moved[host] = changes
        if not only_members(host):
            changes["site_kept"] = True  # other routes of the host keep the site's settings
            continue
        target = data["sites"][site_name]
        target.update({"mode": "inherit", "paranoia": 0, "inbound_threshold": 0})
        target["limits"] = {**target.get("limits", {}), "body_bytes": 0, "args": 0}
        if not target["limits"].get("paths"):
            del data["sites"][site_name]
    return moved


def _entry_settings(entry: dict[str, Any], glob: dict[str, Any]) -> dict[str, Any]:
    """An app entry's settings (openwaf.yml form) resolved against the global settings."""
    limits = entry.get("limits") or {}
    mode = entry.get("mode", "inherit")
    return {
        "mode": glob["mode"] if mode == "inherit" else mode,
        "paranoia": int(entry.get("paranoia") or 0) or glob["paranoia"],
        "inbound_threshold": int(entry.get("inbound_threshold") or 0) or glob["inbound_threshold"],
        "body_bytes": int(limits.get("body_bytes") or 0) or glob["body_bytes"],
        "args": int(limits.get("args") or 0) or glob["args"],
    }


def _loosening(before: Config, after: Config, app_name: str) -> dict[str, list[str]]:
    """Anchor routes of the app whose settings become looser than before the change: their settings before (their
    app's if they were an anchor, else their host's own) against the app's now."""
    out: dict[str, list[str]] = {}
    now = appsmod.app_settings(after, app_name)
    old_owner = {r.key: n for n, a in before.apps.items() for r in a.routes}
    for route in after.apps[app_name].routes:
        owner = old_owner.get(route.key)
        was = appsmod.app_settings(before, owner) if owner else appsmod.host_settings(before, route.host)
        looser = [k for k in APP_SETTING_KEYS if appsmod.stricter(k, was[k], now[k])]
        if looser:
            out[route.key] = looser
    return out


class Service:
    """All operations. One instance per request / command; `interface` and `actor` go into the audit trail."""

    def __init__(
        self,
        settings: Settings | None = None,
        interface: str = "cli",
        actor: str = "",
        dry_run: bool = False,
        expect: str | None = None,
    ) -> None:
        self.settings = settings or Settings.from_env()
        self.interface = interface
        self.actor = actor
        self.dry_run = dry_run  # changes are only previewed (see the module docstring)
        self.expect = expect  # config_hash of the preview a change was confirmed from (see the module docstring)
        self._key_override: str | None = None  # engine_key(): rules for a key not stored yet
        self._previous_override: str | None = None  # digest of the previous key to accept ("" = none; None = state)
        self._dropping_previous = False  # _prepare_key(): this apply drops the previous key (rotation finished)
        self.lists = lists.Lists(self.settings.data_dir)
        self._pending_rate: ratestate.State | None = None  # generate(): the rate state to save (ratestate)
        self._pending_plan: scoping.Plan | None = None  # generate(): the app plan to save once applied

    # ------------------------------------------------------------------ helpers
    def load(self) -> Config:
        """The validated config. Raises ConfigError."""
        return self._loads(self._read_config_text())

    def _loads(self, text: str | None) -> Config:
        """openwaf.yml text (None = no file: all defaults) validated, every rate limit without `collection` in the
        file getting the collection it had in the last apply (ratestate keys) - the same everywhere (status,
        previews, apply), so a hand-written rule keeps its counters and openwaf.yml is never rewritten for it.
        Raises ConfigError."""
        if text is None:
            return Config()
        return config.loads(text, self._stored_collections())

    def _stored_collections(self) -> dict[str, str]:
        """Counter key -> collection of the rate limits in the config last applied."""
        return {key: collection for collection, key in sorted(ratestate.load(self.settings.state_dir).keys)}

    def context(self) -> generator.Context:
        return generator.Context(
            lists_path=self.settings.engine_rules_dir.rstrip("/") + "/" + generator.LISTS_DIR,
            geo_nets=self.lists.geo_nets,
            list_text=self.lists.text,
            held_list_text=self.lists.held_text,
            engine_key_sha1=self.engine_key_sha1(),
            engine_key_previous_sha1=self.engine_key_previous_sha1(),
            ui_domain=self.settings.ui_domain if config.HOST_RE.match(self.settings.ui_domain) else "",
            ui_token_sha1=self._ui_token_sha1(),
        )

    def _ui_token_sha1(self) -> str:
        """SHA-1 of "Bearer <API token>" for the web UI's exemption (generator.ui_api_rule); "" without a UI domain
        or a token of at least UI_MIN_TOKEN_LENGTH characters (the digest is in the rule files: safe for a long random
        token only - `openwaf serve` refuses a shorter one with OPENWAF_UI_DOMAIN)."""
        if not self.settings.ui_domain:
            return ""
        try:
            token = self.settings.api_token()
        except OSError as error:
            log.warning("OPENWAF_UI_DOMAIN: the API token is not readable (%s) - the dashboard's API requests are "
                        "inspected like any request", error)  # fmt: skip
            return ""
        if len(token) < UI_MIN_TOKEN_LENGTH:
            return ""
        return hashlib.sha1(f"Bearer {token}".encode(), usedforsecurity=False).hexdigest()

    def _removed_rate_keys(self, cfg: Config, now: float) -> ratestate.State:
        """The rate state after applying `cfg` at `now` (ratestate): the counters removed in the last
        REMOVED_RATE_KEEP seconds - the stored ones plus the rules the engine runs now (the rule files on disk) or the
        last applied config had (disabled rules are not in the rule files) that `cfg` no longer has."""
        state = ratestate.load(self.settings.state_dir)
        try:
            with open(os.path.join(self.settings.rules_dir, generator.BEFORE), encoding="utf-8") as f:
                live = generator.rate_keys_in_rules(f.read())
        except OSError:
            live = set()
        current: set[tuple[str, str]] = {
            (rule.collection or "resource", generator.rate_key(rule)) for rule in cfg.rate_limits
        }
        removed = ratestate.update(state.removed, live | state.keys, current, now)
        return ratestate.State(int(now), current, removed)

    def _rate_clock(self) -> float | None:
        """The time removed rate counters are aged against for status and preview: the last apply's (ratestate), so
        a delete ending 2 h later is no change of the config - status, preview and the preview check agree; the next
        apply drops it. None (the current time) before the first apply."""
        return ratestate.load(self.settings.state_dir).applied_at or None

    def generate(self, cfg: Config, now: float | None = None) -> dict[str, str]:
        """Generate (once) and lint OpenWAF's own output. Raises GenerateError / ConfigError. `now`: the time the
        removed rate counters are aged against (ratestate) - the current time unless given."""
        rate = self._removed_rate_keys(cfg, time.time() if now is None else now)
        plan = self.app_plan(cfg)
        ctx = dataclasses.replace(
            self.context(),
            removed_rate_keys=tuple((e["collection"], e["key"]) for e in rate.removed),
            app_plan=dict(plan),
        )
        files = generator.generate(cfg, ctx)
        self._pending_rate = rate  # saved by _apply_files once the engine loaded these rules
        self._pending_plan = plan  # ... and the app plan (the collector reads the applied one)
        # custom rules are the user's own text: `httpd -t` checks them; the linter checks what OpenWAF generates
        problems = lint(generator.without_custom_rules(files))
        if problems:
            raise ConfigError(["generator produced invalid rules (please report this bug):", *problems])
        conflicts = generator.custom_rule_conflicts(files, cfg.custom_rules)
        if conflicts:
            raise ConfigError(conflicts)
        return files

    def app_plan(self, cfg: Config) -> scoping.Plan:
        """Where app settings apply: from openwaf.yml, the last Traefik snapshot and the last-known membership (both
        written by `apps()`, i.e. `openwaf app list`, the REST API / MCP and `openwaf serve` every APPS_EVERY s) -
        never a request to Traefik: external state never fails or slows an apply. A damaged snapshot = none."""
        state_dir = self.settings.state_dir
        previous, conflicts = appsmod.load_state(state_dir), appsmod.load_conflicts(state_dir)
        try:
            return scoping.build_plan(cfg, scoping.load_snapshot(state_dir), previous, conflicts=conflicts)
        except (ValueError, TypeError, KeyError) as error:  # a damaged snapshot: no routing information
            log.warning("apps: the Traefik snapshot is not usable (%s) - every app host gets its strictest", error)
            return scoping.build_plan(cfg, None, previous, conflicts=conflicts)

    def _audit(self, command: str, arguments: dict[str, Any], result: dict[str, Any]) -> None:
        try:
            audit.record(self.settings.audit_trail, self.interface, command, arguments, result, self.actor)
        except OSError as error:
            log.error("could not write the audit trail %s: %s", self.settings.audit_trail, error)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with applymod.lock(self.settings.lock_file):
            yield

    def _read_config_text(self) -> str | None:
        if not os.path.exists(self.settings.config_file):
            return None
        with open(self.settings.config_file, encoding="utf-8") as f:
            return f.read()

    def _load_for_apply(self) -> tuple[str | None, Config]:
        """(Under the lock.) openwaf.yml for applying its rules. Rate limits without `collection` in the file (a rule
        written by hand, or by an older version) get the one they had in the last apply (_loads); the apply stores
        the collections it used in the rate state, so the next apply - after any further hand edit - finds them again
        and no counter moves. openwaf.yml itself is not written."""
        text = self._read_config_text()
        return text, self._loads(text)

    def _check_expected(self, text: str | None, files: dict[str, str] | None = None) -> None:
        """Under the lock, before a real change: openwaf.yml (apply: and the rules generated from it, which also
        depend on the lists and the engine key) must still be what was previewed."""
        digest = config_hash(text, files)
        if self.expect is not None and not self.dry_run and digest != self.expect:
            raise OpError(
                "openwaf.yml or the rules generated from it changed since the preview (another tab, the CLI, MCP, a "
                "list update) - nothing was changed; preview the change again",
                {"stale_preview": True, "config_hash": digest},
                status=STALE_PREVIEW,
            )

    def _apply_files(self, files: dict[str, str]) -> applymod.ApplyResult:
        outcome = applymod.apply_files(
            files,
            self.settings.rules_dir,
            self.settings.engine_rules_dir,
            self.settings.status_file,
            self.settings.reload_timeout,
            verify=self._verify_auth,
        )
        with _stats_lock:
            _auth_cache.clear()  # the next status checks the rules now loaded
        if outcome.ok and self._pending_plan is not None:
            try:
                scoping.save_applied(self.settings.state_dir, self._pending_plan)
            except OSError as error:
                log.warning("apps: could not save the applied plan: %s", error)
        if outcome.ok and self._pending_rate is not None:
            try:
                ratestate.save(self.settings.state_dir, self._pending_rate)
            except OSError as error:
                log.error("rate limits: could not save %s: %s", ratestate.STATE_FILE, error)
                outcome.rate_state_saved = False
        if outcome.ok and self._dropping_previous:  # the engine no longer accepts the previous key
            enginekey.rotation_end(self.settings.state_dir)
            self._dropping_previous = False
            log.info("engine key rotation finished: the previous key is no longer accepted")
        return outcome

    def _probe_hosts(self) -> list[str]:
        """Real site hosts for the authentication check (besides its random host): up to three configured sites (a
        wildcard gets a random label) and the canary host - a rule scoped to the check's host cannot pass it."""
        hosts: list[str] = []
        try:
            names = list(self.load().sites)
        except ConfigError:
            names = []
        for name in [*names[:3], self.settings.test_host]:
            if name:
                hosts.append(name.replace("*", engineprobe.random_host().split(".", 1)[0]))
        return list(dict.fromkeys(hosts))

    def _verify_auth(self) -> str:
        """After the engine loaded new rules: check it refuses requests without the engine key and accepts the key the
        plugin reads (engineprobe; a safety net behind the refusal rule and the custom-rule checks). "" = enforced;
        otherwise the apply is rolled back."""
        key = self._key_override or enginekey.read(self.settings.engine_key_file)
        state, why = engineprobe.check(self.settings.engine_url, key, self._probe_hosts())
        if state != engineprobe.ENFORCED:
            log.error("engine authentication %s: %s", state, why)
            return why if state == engineprobe.NOT_ENFORCED else "engine authentication unknown: " + why
        return ""

    def _prepare_key(self) -> None:
        """(Under the lock, before the rules of a real apply are generated.) Create the engine key when there is
        none yet (the first apply; the engine refuses every request without one), and leave out the previous key of
        a rotation whose grace period is over (the state is removed once the engine loaded the rules). Raises
        GenerateError for a key file that exists but is not a valid key (never overwritten here)."""
        self._previous_override = None  # a long-lived Service (the list updater): nothing left from an earlier apply
        self._dropping_previous = False
        path = self.settings.engine_key_file
        if not enginekey.read(path):
            if os.path.exists(path) and not os.access(path, os.R_OK):
                raise generator.GenerateError(
                    f"cannot read the engine key file {path} (permissions: it must be readable by the backend, uid "
                    "999, and by Traefik) - nothing was changed"
                )
            if os.path.exists(path):
                raise generator.GenerateError(
                    f"the engine key file {path} is not a valid key (32-128 characters A-Z a-z 0-9 _ -) - fix it, "
                    "or replace it with `openwaf key --rotate`"
                )
            enginekey.create(path, self.settings.engine_key_gid)
            log.warning("engine key created in %s - Traefik reads it with the plugin option engineKeyFile", path)
        state = enginekey.rotation(self.settings.state_dir)
        if state and time.time() - state["since"] >= self.settings.key_rotation_grace:
            self._previous_override = ""
            self._dropping_previous = True

    def _restore_config(self, old_text: str | None) -> None:
        path = self.settings.config_file
        if old_text is None:
            if os.path.exists(path):
                os.remove(path)
            return
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(old_text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def _change(
        self, command: str, arguments: dict[str, Any], mutate: Callable[[dict[str, Any]], Any], apply_now: bool = True
    ) -> ChangeResult:
        """Load config, mutate its dict, validate, generate, save + apply (restore openwaf.yml on failure), audit."""
        result: dict[str, Any] = {}
        guard: AbstractContextManager[Any] = nullcontext() if self.dry_run else self._locked()
        try:
            with guard:  # a preview reads openwaf.yml once and never waits for a running apply
                old_text = self._read_config_text()
                self._check_expected(old_text)
                current = self._loads(old_text)
                data = config.to_dict(current)
                summary = mutate(data)
                new = config.parse(data, self._stored_collections())
                if not self.dry_run:
                    self._prepare_key()
                files = self.generate(new)
                if self.dry_run:
                    return self._preview(current, new, summary, files, config_hash(old_text))
                config.save(new, self.settings.config_file)
                result = {"ok": True, "change": summary}
                if apply_now:
                    try:
                        outcome = self._apply_files(files)
                    except Exception:
                        self._restore_config(old_text)
                        raise
                    result["apply"] = outcome.as_dict()
                    if not outcome.ok:
                        self._restore_config(old_text)
                        result["ok"] = False
                        result["error"] = (
                            f"engine rejected the new rules ({outcome.result}): {outcome.message} - "
                            "previous rules and config restored"
                        )
        except (ConfigError, generator.GenerateError, ValueError, OSError) as error:
            result = {"ok": False, "error": str(error)}
            if isinstance(error, ConfigError):
                result["errors"] = error.errors
        if not self.dry_run:
            self._audit(command, arguments, result)
        if not result.get("ok"):
            raise OpError(result.get("error", "failed"), result)
        return result  # type: ignore[return-value]

    @staticmethod
    def _preview(old: Config, new: Config, summary: Any, files: dict[str, str], digest: str) -> ChangeResult:
        """Dry run result: what would change in openwaf.yml (unified diff of the normalised files)."""
        diff = difflib.unified_diff(
            config.dumps(old).splitlines(keepends=True),
            config.dumps(new).splitlines(keepends=True),
            "openwaf.yml",
            "openwaf.yml (new)",
        )
        return {
            "ok": True,
            "change": summary,
            "dry_run": True,
            "diff": "".join(diff),
            "files": {name: len(content) for name, content in files.items()},
            "config_hash": digest,
        }

    def collect(self) -> int:
        """Read new audit log entries into the database now. Returns the number of stored events."""
        audit_reader = collector.Collector(
            self.settings.audit_log,
            self.settings.db_file,
            self.settings.state_dir,
            self.lists.lookup,
            secrets=[enginekey.read(self.settings.engine_key_file)],
        )
        return audit_reader.run(self.load())

    def _collect_quietly(self) -> None:
        """Collect new events before a read; a failure (also an invalid openwaf.yml) leaves the stored events."""
        try:
            self.collect()
        except (OSError, ConfigError) as error:
            log.warning("collecting the audit log failed: %s", error)

    # ------------------------------------------------------------------ read-only
    def status(self) -> StatusResult:
        """Engine reload status, config summary, rules in sync, collector and lists (never raises for a bad config)."""
        engine = applymod.read_status(self.settings.status_file)
        out: StatusResult = {
            "engine": engine or {"result": "unknown", "message": f"no status at {self.settings.status_file}"},
            "config_file": self.settings.config_file,
            "config_error": "",
            "collector": collector.Collector(
                self.settings.audit_log, self.settings.db_file, self.settings.state_dir
            ).status(),
            "lists": self.lists.summary(),
            "lists_auto": self.lists_auto_status(),
            "engine_key": bool(self.engine_key_sha1()),
            "warnings": self._warnings() + self._key_warnings(),
        }
        rotation = enginekey.rotation(self.settings.state_dir)
        if rotation:
            out["engine_key_rotation"] = {"previous_until": int(rotation["since"] + self.settings.key_rotation_grace)}
        state, why = self._auth_status()
        out["engine_auth"] = state
        if state != engineprobe.ENFORCED:
            out["engine_auth_reason"] = why
            out["warnings"].append(f"engine authentication {state}: {why}")
        out["warnings"] += [  # review of #13, M4: a refused list update is visible, with the way to accept it
            str(item["refused"].get("reason", f"{name}: update held"))
            for name, item in out["lists"].items()
            if isinstance(item.get("refused"), dict)
        ]
        out["warnings"] += [str(item["stale_hold"]) for item in out["lists"].values() if item.get("stale_hold")]
        try:
            cfg = self.load()
        except ConfigError as error:
            out["config_error"] = str(error)
            out["update"] = self.update_status(None)
            return out
        out["update"] = self.update_status(cfg)
        out.update(
            {
                "mode": cfg.mode,
                "paranoia": cfg.paranoia,
                "inbound_threshold": cfg.inbound_threshold,
                "sites": {host: site.mode for host, site in cfg.sites.items()},
                "counts": {
                    "ip_allow": len(cfg.ip_allow),
                    "ip_block": len(cfg.ip_block),
                    "exclusions": len(cfg.exclusions),
                    "access_rules": len(cfg.access_rules),
                    "url_allow": len(cfg.url_allow),
                    "custom_rules": bool(cfg.custom_rules.strip()),
                },
            }
        )
        out["limits"] = limits_summary(cfg)
        for name in lists.MONITOR_HELD:  # a held update a category in monitor mode uses (never for blocking)
            refused = out["lists"].get(name, {}).get("refused")
            if isinstance(refused, dict):
                refused["used_by_monitor"] = getattr(cfg.anon, name) == "monitor" and bool(self.lists.held_text(name))
        out["warnings"] += self._label_warnings(cfg)
        acme = exempt.acme_warning(cfg)
        if acme:
            out["warnings"].append(acme)
        try:
            expected = {k: v.encode() for k, v in self.generate(cfg, now=self._rate_clock()).items()}
            out["rules_in_sync"] = applymod.managed_files(self.settings.rules_dir) == expected
        except (ConfigError, generator.GenerateError, OSError) as error:
            log.info("rules_in_sync unknown: %s", error)
            out["rules_in_sync"] = False
        return out

    def engine_key_sha1(self) -> str:
        """Digest of the engine key ("" = none). The key itself never leaves the key file."""
        if self._key_override:
            return enginekey.digest(self._key_override)
        return enginekey.digest(enginekey.read(self.settings.engine_key_file))

    def _auth_status(self) -> engineprobe.Result:
        """engineprobe against the running engine, at most every AUTH_STATUS_SECONDS (the UI polls status)."""
        key = enginekey.read(self.settings.engine_key_file)
        cache_key = (self.settings.engine_url, enginekey.digest(key))
        with _stats_lock:
            cached = _auth_cache.get(cache_key)
        if cached and time.monotonic() - cached[0] < AUTH_STATUS_SECONDS:
            return cached[1]
        result = engineprobe.check(self.settings.engine_url, key, self._probe_hosts(), budget=engineprobe.TIMEOUT)
        with _stats_lock:
            _auth_cache.clear()
            _auth_cache[cache_key] = (time.monotonic(), result)
        return result

    def engine_key_previous_sha1(self) -> str:
        """Digest of the previous engine key while a rotation is in progress ("" = none)."""
        if self._previous_override is not None:
            return self._previous_override
        return str(enginekey.rotation(self.settings.state_dir).get("previous_sha1", ""))

    def _key_warnings(self) -> list[str]:
        """Engine key problems for `status`: no key yet, an invalid key file, the wrong group / mode for
        OPENWAF_ENGINE_KEY_GID, an overdue rotation."""
        path = self.settings.engine_key_file
        out = []
        if not self.engine_key_sha1():
            what = "is not a valid key" if os.path.exists(path) else "does not exist yet"
            out.append(
                f"engine key {path} {what}: the engine refuses every request (the plugin answers its errorStatus, "
                "or lets requests through uninspected with failOpen) - `openwaf apply` creates it"
            )
        if problem := enginekey.access_problem(path, self.settings.engine_key_gid):
            out.append(problem)
        rotation = enginekey.rotation(self.settings.state_dir)
        if rotation and time.time() - rotation["since"] >= self.settings.key_rotation_grace:
            out.append(
                "engine key rotation: the previous key is still accepted by the engine - `openwaf apply` drops it "
                "(`openwaf serve` does it on its own)"
            )
        return out

    def finish_key_rotation(self) -> bool:
        """Drop the previous engine key once the rotation's grace period is over (`openwaf serve` calls it every
        collect round; after a failed apply - engine down, invalid openwaf.yml - it waits ROTATION_RETRY_SECONDS
        before the next try, so it neither holds the apply lock every round nor fills the audit trail). Returns True
        when the rules were applied."""
        global _rotation_retry_at
        rotation = enginekey.rotation(self.settings.state_dir)
        now = time.time()
        if not rotation or now - rotation["since"] < self.settings.key_rotation_grace or now < _rotation_retry_at:
            return False
        try:
            self.apply()
        except OpError as error:
            _rotation_retry_at = now + ROTATION_RETRY_SECONDS
            log.error("dropping the previous engine key failed (next try in %d s): %s", ROTATION_RETRY_SECONDS, error)
            return False
        _rotation_retry_at = 0.0
        return True

    def lists_auto_status(self) -> dict[str, Any]:
        """Automatic list updates by `openwaf serve`: schedule, last round, its error."""
        settings = self.settings
        return autoupdate.status(settings.state_dir, settings.lists_update_interval, settings.lists_update_jitter)

    def update_status(self, cfg: Config | None) -> dict[str, Any]:
        """The update notice: the last check by `openwaf serve` against the running version - no request is made
        here. An invalid openwaf.yml: skipped (`openwaf serve` makes no request then either). Never raises: the status
        must not depend on this optional feature."""
        enabled = bool(cfg and cfg.update_check)
        try:
            return updatecheck.status(
                self.settings.state_dir, enabled, __version__, "" if cfg else updatecheck.CONFIG_INVALID
            )
        except Exception as error:  # a damaged state file the checks above did not foresee
            log.warning("update notice state unreadable: %s", error)
            return {"enabled": enabled, "current": __version__, "error": "update state unreadable", "ok": False}

    def update_check_now(self) -> dict[str, Any]:
        """The "Check now" button: ask GitHub for the latest release without waiting for the daily check (at most once
        a minute, shared by every interface). `update_check: false` or an invalid openwaf.yml: no request (`checked:
        false`). Returns {"checked", "retry_after" (only when refused by the cooldown), "update" (the notice)}."""
        try:
            cfg: Config | None = self.load()
        except ConfigError:
            cfg = None
        result: dict[str, Any] = {"checked": False}
        if cfg and cfg.update_check:
            result = updatecheck.check_now(self.settings.state_dir)
        return {**result, "update": self.update_status(cfg)}

    def _label_warnings(self, cfg: Config) -> list[str]:
        """Engine key problems seen in the Traefik API, and apps with per-app settings the engine ignores (needs the
        Traefik API; read-only; cached)."""
        if not self.settings.traefik_api:
            return []
        key = (self.settings.traefik_api, config_hash(config.dumps(cfg)), self.engine_key_sha1())
        with _stats_lock:
            cached = _label_cache.get(key)
        if cached and time.monotonic() - cached[0] < LABEL_WARNINGS_SECONDS:
            return cached[1]
        warnings = self._label_warnings_now(cfg)
        with _stats_lock:
            _label_cache.clear()  # one entry: the newest
            _label_cache[key] = (time.monotonic(), warnings)
        return warnings

    def _label_warnings_now(self, cfg: Config) -> list[str]:
        out = self._traefik_key_warnings()
        if not cfg.labels.allowed:
            return out
        try:
            found = self.sites(tcp_routers=False)["discovered"]
        except (OSError, ValueError, ConfigError, OpError) as error:
            log.info("label check skipped: %s", error)
            return out
        problems: dict[str, set[str]] = {}
        for site in found:
            for router in site["routers"]:
                for ignored in router["labels"]["ignored"] if "labels" in router else []:
                    if ignored["kind"] == "key":
                        problems.setdefault(ignored["reason"], set()).add(router.get("name", ""))
        return out + [
            f"per-app settings of {', '.join(sorted(routers))}: {reason}" for reason, routers in problems.items()
        ]

    def _traefik_key_warnings(self) -> list[str]:
        """What Traefik's API shows about the engine key: the key itself (an inline engineKey, or the key pasted
        anywhere into the dynamic configuration - readable by every container that reaches the API), inline engineKey
        options (refused by the plugin), inspecting middlewares without engineKeyFile (the engine refuses their
        requests). Read-only."""
        api, auth = self.settings.traefik_api, self.settings.traefik_api_auth
        out: list[str] = []
        key = enginekey.read(self.settings.engine_key_file)
        try:
            middlewares = discovery.openwaf_middlewares(api, auth)
            texts = [discovery.http_get_text(f"{api.rstrip('/')}/api/rawdata", auth=auth)]
            texts += discovery.middleware_pages(api, auth)
        except (OSError, ValueError) as error:
            log.info("engine key check in the Traefik API skipped: %s", error)
            return out
        if key and any(key in text for text in texts):
            out.append(
                "the engine key is visible in Traefik's API (/api/rawdata, /api/http/middlewares): every container "
                "that reaches the API can read it - remove it from Traefik's dynamic configuration (the plugin reads "
                "it from engineKeyFile) and replace it: `openwaf key --rotate`"
            )
        for name, options in sorted(middlewares.items()):
            lowered = {str(k).lower(): v for k, v in options.items()}
            if "enginekey" in lowered:
                out.append(
                    f"{name} has an inline engineKey: the plugin refuses it (Traefik shows the key in its API) - use "
                    "engineKeyFile"
                )
            elif not labels._bool(lowered.get("settingsonly")) and not lowered.get("enginekeyfile"):
                out.append(
                    f"{name} has no engineKeyFile: the engine refuses its requests (its sites answer errorStatus, or "
                    "pass uninspected with failOpen)"
                )
        return out

    def _warnings(self) -> list[str]:
        """Problems worth a look that do not make the status fail."""
        try:
            ips = collector.recent_client_ips(
                self.settings.db_file, int(time.time()) - remoteip.SAMPLE_HOURS * 3600, remoteip.SAMPLE
            )
        except (OSError, sqlite3.Error) as error:
            log.info("client address check skipped: %s", error)
            return []
        warning = remoteip.client_ip_warning(ips, self.settings.trusted_proxies)
        return [warning] if warning else []

    def validate(self, text: str | None = None) -> ValidateResult:
        """Validate openwaf.yml (or the given YAML text) and the rules generated from it. Raises OpError."""
        try:
            cfg = self._loads(text) if text is not None else self.load()
            files = self.generate(cfg)
        except ConfigError as error:
            raise OpError("invalid config", {"errors": error.errors}) from None
        except generator.GenerateError as error:
            raise OpError(str(error), {"errors": [str(error)]}) from None
        return {"ok": True, "files": {name: len(content) for name, content in files.items()}}

    def show_config(self) -> dict[str, Any]:
        """The effective config with all defaults."""
        return config.to_dict(self.load())

    def limits(self) -> dict[str, Any]:
        """Request body limits: global, the engine ceilings, every site's effective limits and its path limits."""
        return limits_summary(self.load(), every_site=True)

    def sites(self, tcp_routers: bool = True) -> SitesResult:
        """Configured sites plus hosts discovered from the Traefik API (with the mode each one is in).
        tcp_routers=False: skip reading the TCP routers (the label check needs HTTP only)."""
        cfg = self.load()
        out: SitesResult = {
            "global_mode": cfg.mode,
            "configured": {host: site.model_dump() for host, site in cfg.sites.items()},
            "discovered": [],
            "discovery": "off",
            "unhosted_routers": [],
            "tcp_routers": [],
            "middlewares": {},
            "labels_policy": cfg.labels.model_dump(),
        }
        if self.settings.traefik_api:
            api, auth = self.settings.traefik_api, self.settings.traefik_api_auth
            try:
                routers = discovery.http_routers(api, auth)
            except (OSError, ValueError) as error:  # discovery is optional
                log.warning("Traefik discovery failed: %s", error)
                out["discovery"] = f"error: {error}"
                return out
            out["discovery"] = "ok"
            known = True
            try:
                raw_middlewares = discovery.http_middlewares(api, auth)
                middlewares = discovery.openwaf_of(raw_middlewares)
                types = scoping.middleware_types(raw_middlewares)  # chains resolved as the scoping plan does
            except (OSError, ValueError) as error:  # the hosts are still worth listing: verdicts "unknown"
                log.warning("reading the OpenWAF middlewares from Traefik failed: %s", error)
                out["discovery"] = f"error: OpenWAF middlewares not readable, inspection unknown: {error}"
                middlewares, types, known = {}, {}, False
            tcp: list[dict[str, Any]] = []
            try:
                tcp = discovery.tcp_routers(api, auth) if tcp_routers else []
            except (OSError, ValueError) as error:
                log.info("Traefik TCP routers not read: %s", error)
            grouped = hostgroups.group(
                discovery.flatten(routers), middlewares, cfg, self.engine_key_sha1(), routers, tcp, known, types
            )
            out["discovered"] = grouped["discovered"]
            out["unhosted_routers"] = grouped["unhosted_routers"]
            out["tcp_routers"] = grouped["tcp_routers"]
            out["middlewares"] = grouped["middlewares"]
        return out

    def logs(
        self,
        site: str = "",
        ip: str = "",
        action: str = "attacks",
        rule_id: str = "",
        hours: float = 0,
        limit: int = DEFAULT_LOG_LIMIT,
        collect: bool = True,
        category: str = "",
        network: str = "",
    ) -> list[collector.Event]:
        """Recent events, newest first (collects new audit log entries first). hours=0: no time limit. category: an
        attack type or other event category (collector.CATEGORIES); network: tor | vpn | datacenter - events from such
        a network, whatever their category."""
        if action not in LOG_ACTIONS:
            raise OpError(f"action must be one of {', '.join(LOG_ACTIONS)}", status=400)
        if category and category not in collector.CATEGORIES:
            raise OpError(f"category must be one of {', '.join(collector.CATEGORIES)}", status=400)
        if network and network not in LOG_NETWORKS:
            raise OpError(f"network must be one of {', '.join(LOG_NETWORKS)}", status=400)
        if collect:
            self._collect_quietly()
        since = int(time.time() - hours * 3600) if hours else 0
        return collector.query(
            self.settings.db_file,
            site=site,
            ip=ip,
            action=action,
            rule_id=rule_id,
            since=since,
            limit=max(1, min(limit, MAX_LOG_LIMIT)),
            category=category,
            network=network,
        )

    def explain(self, key: str) -> dict[str, Any]:
        """Explain an event (ModSecurity unique id / event number) or an IP address. Raises OpError (404)."""
        key = (key or "").strip()
        self._collect_quietly()
        ip = norm_ip(key) if "/" not in key else None
        if ip:
            cfg = self.load()
            address = ipaddress.ip_address(ip)

            def containing(networks: list[str]) -> list[str]:
                return [n for n in networks if address in ipaddress.ip_network(n, strict=False)]

            return {
                "type": "ip",
                "ip": ip,
                "country": self.lists.lookup(ip),
                "in_ip_allow": containing(cfg.ip_allow),
                "in_ip_block": containing(cfg.ip_block),
                "events": collector.query(self.settings.db_file, ip=ip, action="all", limit=EXPLAIN_IP_EVENTS),
            }
        event = collector.detail(self.settings.db_file, unique_id=key)
        if event is None and key.isdigit():
            event = collector.detail(self.settings.db_file, event_id=int(key))
        if event is None:
            raise OpError(f"no event {key!r} (unique id or number) and not an IP address", status=404)
        return {**event, "type": "event", "suggested_exclusions": suggest.suggestions(dict(event))}

    def stats(self, hours: float = 24) -> collector.Stats:
        """Event counts over time (per label) and the top rules / IPs / countries / sites of the attacks in the last
        `hours` (collects new audit log entries first). Buckets: 5 minutes up to 6 h, 1 hour up to 7 days, else 1
        day."""
        if not 0 < hours <= STATS_MAX_HOURS:
            raise OpError(f"hours must be more than 0 and at most {STATS_MAX_HOURS}", status=400)
        key = (self.settings.db_file, float(hours))
        with _stats_lock:
            cached = _stats_cache.get(key)
        if cached and time.monotonic() - cached[0] < STATS_CACHE_SECONDS:  # a polling client costs one query a 30 s
            return cached[1]
        self._collect_quietly()
        bucket = 300 if hours <= 6 else 3600 if hours <= 24 * 7 else 86400
        now = int(time.time())
        result = collector.stats(self.settings.db_file, now - int(hours * 3600), now, bucket)
        with _stats_lock:
            now_m = time.monotonic()
            for stale in [k for k, (stamp, _) in _stats_cache.items() if now_m - stamp >= STATS_CACHE_SECONDS]:
                del _stats_cache[stale]
            _stats_cache[key] = (now_m, result)
        return result

    def audit_trail(self, entries: int = DEFAULT_AUDIT_ENTRIES) -> list[dict[str, Any]]:
        """Recent changes (who, what, when, result), oldest first."""
        return audit.tail(self.settings.audit_trail, max(1, min(entries, MAX_AUDIT_ENTRIES)))

    def canary_target(self, url: str = "", host: str = "") -> CanaryTarget:
        """Where the canary goes. URL: argument, OPENWAF_TEST_URL, else http://<host of OPENWAF_TRAEFIK_API> (port 80).
        Host header: argument, OPENWAF_TEST_HOST, else a site discovered from Traefik, else a configured site
        (sites in block mode first), else the host of an explicitly given URL. Raises OpError (400)."""
        url_source = "argument" if url else ""
        if not url and self.settings.test_url:
            url, url_source = self.settings.test_url, "OPENWAF_TEST_URL"
        if not url and self.settings.traefik_api:
            url, url_source = traefik_entrypoint_url(self.settings.traefik_api), "OPENWAF_TRAEFIK_API"
        if not url:
            raise OpError(
                "no target: pass --url (and --host), or set OPENWAF_TEST_URL or OPENWAF_TRAEFIK_API "
                "(the canary then uses http://<Traefik host>:80)",
                status=400,
            )
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise OpError("url must be http(s)://host[:port]", status=400)
        host_source, mode = "argument" if host else "", ""
        if not host and self.settings.test_host:
            host, host_source = self.settings.test_host, "OPENWAF_TEST_HOST"
        try:
            cfg: Config | None = self.load()
        except ConfigError:
            cfg = None
        modes = sites.site_modes(cfg) if cfg else None
        if not host:
            host, host_source = self._canary_host(cfg, modes)
        if not host and url_source != "OPENWAF_TRAEFIK_API":
            host, host_source = parts.netloc, "url"
        if not host:
            raise OpError(
                "no target host: pass --host or set OPENWAF_TEST_HOST (no site was discovered from Traefik "
                "and none is configured)",
                status=400,
            )
        if modes:
            mode = sites.host_mode(modes, host)
        return {"url": url, "url_source": url_source, "host": host, "host_source": host_source, "host_mode": mode}

    def _canary_host(self, cfg: Config | None, modes: SiteModes | None) -> tuple[str, str]:
        """A protected host for the canary: discovered from Traefik, else configured. Block mode first, and among
        discovered hosts one on the `web` entrypoint (the canary's default URL is Traefik's port 80)."""
        candidates: list[tuple[str, str, bool]] = []  # host, source, on the web entrypoint
        if self.settings.traefik_api:
            try:
                for found in discovery.discover(self.settings.traefik_api, self.settings.traefik_api_auth):
                    candidates.append((found["host"], "Traefik", "web" in found.get("entrypoints", [])))
            except (OSError, ValueError) as error:  # fall back to the configured sites
                log.warning("Traefik discovery failed: %s", error)
        if cfg:
            candidates += [(name, "config", False) for name in cfg.sites]
        candidates = [c for c in candidates if "*" not in c[0] and config.HOST_RE.match(c[0])]
        if not candidates:
            return "", ""

        def rank(candidate: tuple[str, str, bool]) -> tuple[bool, bool]:
            blocking = modes is None or sites.host_mode(modes, candidate[0]) == "block"
            return (not blocking, not candidate[2])

        host, source, _web = min(candidates, key=rank)  # min() keeps the first of equals: discovery order
        return host, source

    def canary(self, url: str = "", host: str = "", timeout: float = CANARY_TIMEOUT) -> CanaryResult:
        """Send a harmless SQL-injection-looking request through Traefik; ok if it is blocked (403). Raises OpError
        when it is not blocked or the request fails. Without url / host the target comes from the settings and
        the discovered or configured sites (see canary_target)."""
        target = self.canary_target(url, host)
        parts = urllib.parse.urlsplit(target["url"])
        connection_class = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        connection = connection_class(parts.hostname or "", parts.port, timeout=timeout)
        path = parts.path.rstrip("/") + CANARY_QUERY
        described = f"{target['url']} with Host {target['host']} (from {target['host_source']}"
        described += f", mode {target['host_mode']})" if target["host_mode"] else ")"
        try:
            connection.request("GET", path, headers={"Host": target["host"], "User-Agent": collector.CANARY_UA})
            status = connection.getresponse().status
        except OSError as error:
            raise OpError(f"canary request to {described} failed: {error}", dict(target), status=502) from None
        finally:
            connection.close()
        result: CanaryResult = {
            **target,
            "ok": status == 403,
            "status": status,
            "message": f"attack blocked - protection is on ({described})"
            if status == 403
            else f"attack NOT blocked (HTTP {status}) at {described}: the site is in monitor/off mode, "
            "or the WAF is not in the path",
        }
        if not result["ok"]:
            raise OpError(result["message"], dict(result))
        return result

    # ------------------------------------------------------------------ changes
    def apply(self) -> ApplyOutcome:
        """Generate the rules from openwaf.yml and load them (previous rules restored on failure). Raises OpError."""
        if self.dry_run:
            raise OpError("apply has no dry run here: use apply_preview", status=400)
        result: dict[str, Any]
        try:
            with self._locked():
                text = self._read_config_text()
                cfg = self._loads(text)
                self._prepare_key()
                if self.expect is not None:  # what was previewed - generated the way the preview did
                    self._check_expected(text, self.generate(cfg, now=self._rate_clock()))
                files = self.generate(cfg)
                outcome = self._apply_files(files)
            result = outcome.as_dict()
            if not outcome.ok:
                result["error"] = (
                    f"engine rejected the new rules ({outcome.result}): {outcome.message} - previous rules restored"
                )
        except (ConfigError, generator.GenerateError, OSError) as error:
            result = {"ok": False, "error": str(error)}
        self._audit("apply", {}, result)
        if not result["ok"]:
            raise OpError(result["error"], result)
        return result  # type: ignore[return-value]

    def apply_preview(self) -> ApplyPreview:
        """What `apply` would do: the rule files that would be written or removed (nothing is written). Raises
        OpError for an invalid config."""
        text = self._read_config_text()
        try:
            cfg = self._loads(text)
            expected = {k: v.encode() for k, v in self.generate(cfg, now=self._rate_clock()).items()}
        except ConfigError as error:
            raise OpError("invalid config", {"errors": error.errors}) from None
        except generator.GenerateError as error:
            raise OpError(str(error), {"errors": [str(error)]}) from None
        current = applymod.managed_files(self.settings.rules_dir)
        changed = sorted(name for name in expected.keys() | current.keys() if expected.get(name) != current.get(name))
        files = {name: content.decode() for name, content in expected.items()}
        return {"ok": True, "dry_run": True, "changed": changed, "config_hash": config_hash(text, files)}

    def site_set(
        self,
        host: str,
        mode: str | None = None,
        paranoia: int | None = None,
        inbound_threshold: int | None = None,
        apply_now: bool = True,
    ) -> ChangeResult:
        """Set a host's mode / paranoia / inbound threshold (creates the site entry)."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            name = config.check_host(host)
            site = data["sites"].setdefault(
                name, {"mode": "inherit", "paranoia": 0, "inbound_threshold": 0, "aliases": []}
            )
            if mode is not None:
                site["mode"] = mode
            if paranoia is not None:
                site["paranoia"] = int(paranoia)
            if inbound_threshold is not None:
                site["inbound_threshold"] = int(inbound_threshold)
            return {"site": name, **site}

        arguments = {"host": host, "mode": mode, "paranoia": paranoia, "inbound_threshold": inbound_threshold}
        return self._change("site set", arguments, mutate, apply_now)

    def site_remove(self, host: str, apply_now: bool = True) -> ChangeResult:
        """Remove a host's own settings (it then follows the global settings)."""
        name = norm_host(host)

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            if name not in data["sites"]:
                raise ValueError(f"site {name} has no settings")
            del data["sites"][name]
            return {"removed": name}

        return self._change("site remove", {"host": name}, mutate, apply_now)

    def set_mode(self, mode: str, apply_now: bool = True) -> ChangeResult:
        """Set the global mode (block | monitor)."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            data["mode"] = mode
            return {"mode": mode}

        return self._change("mode set", {"mode": mode}, mutate, apply_now)

    def ip(self, list_name: str, op: str, ip: str, apply_now: bool = True) -> ChangeResult:
        """Add an IP / CIDR to or remove it from the global allow or block list."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            if list_name not in ("allow", "block") or op not in ("add", "del"):
                raise ValueError("list must be allow|block and op add|del")
            normalised = config.check_ip(ip)
            entries = data["ip_" + list_name]
            if op == "add":
                if normalised in entries:
                    raise ValueError(f"{normalised} is already in the {list_name} list")
                entries.append(normalised)
            else:
                if normalised not in entries:
                    raise ValueError(f"{normalised} is not in the {list_name} list")
                entries.remove(normalised)
            return {"list": list_name, "op": op, "ip": normalised, "entries": len(entries)}

        return self._change(f"ip {list_name} {op}", {"ip": ip}, mutate, apply_now)

    def exclusion_add(
        self,
        rules: str | list[str],
        site: str = "",
        path: str = "",
        match: str = "prefix",
        target: str = "",
        comment: str = "",
        apply_now: bool = True,
    ) -> ChangeResult:
        """Add a rule exclusion (false positive), as narrow as possible: site, path, target. The result has
        `warnings` when the target never appeared as a matched variable in the recent events of that site / path
        (a misspelt target silently excludes nothing)."""
        exclusion = {"rules": rules, "site": site, "path": path, "match": match, "target": target, "comment": comment}

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            data["exclusions"].append(exclusion)
            return {"exclusion": exclusion, "index": len(data["exclusions"]) - 1}

        result = self._change("exclusion add", exclusion, mutate, apply_now)
        warning = self.target_warning(target, site, path, match, collect=not self.dry_run)
        if warning:
            result["warnings"] = [warning]
        return result

    def target_warning(
        self, target: str, site: str = "", path: str = "", match: str = "prefix", collect: bool = True
    ) -> str:
        """A warning if `target` never appeared as a matched variable in the events of the last TARGET_CHECK_DAYS
        days for this site / path, else "". collect=False (dry runs): only the events stored so far, nothing is
        written."""
        if not target:
            return ""
        if collect:
            self._collect_quietly()
        since = int(time.time()) - TARGET_CHECK_DAYS * 86400
        try:
            events = collector.event_messages(self.settings.db_file, site, since, TARGET_CHECK_EVENTS)
        except (OSError, sqlite3.Error) as error:
            log.info("target check skipped: %s", error)
            return ""
        seen: set[str] = set()
        count = 0
        for uri, messages in events:
            if suggest.path_matches(suggest.request_path(uri), path, match):
                count += 1
                seen |= suggest.seen_variables(messages)
        if suggest.target_seen(target, seen):
            return ""
        scope = " ".join(x for x in (f"site {site}" if site else "all sites", f"path {path}" if path else "") if x)
        if not count:
            return (
                f"no events for {scope} in the last {TARGET_CHECK_DAYS} days, so target {target} could not be "
                "checked - make sure it is the name ModSecurity reports (`openwaf explain`), e.g. ARGS:sql, "
                "not ARGS:json.sql"
            )
        return (
            f"target {target} never seen - it was not a matched variable in {count} event{'s' if count != 1 else ''} "
            f"for {scope} in the last "
            f"{TARGET_CHECK_DAYS} days (seen: {', '.join(sorted(seen)) or 'none'}): check the name, e.g. ARGS:sql "
            "not ARGS:json.sql (`openwaf explain <event>` prints the exact one)"
        )

    def exclusion_remove(
        self, index: int, expected: dict[str, Any] | None = None, apply_now: bool = True
    ) -> ChangeResult:
        """Remove exclusion number `index`. `expected`: the fields the exclusion at that position must have (e.g.
        `{"rules": "942100"}`, compared after validation) - refused when the list changed and another exclusion is
        at that position now."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            position = int(index)
            exclusions = data["exclusions"]
            if not 0 <= position < len(exclusions):
                raise ValueError(f"no exclusion #{position} (there are {len(exclusions)})")
            if expected:
                wanted = config.Exclusion.model_validate({**exclusions[position], **expected}).model_dump()
                if wanted != config.Exclusion.model_validate(exclusions[position]).model_dump():
                    raise ValueError(
                        f"exclusion #{position} is not the expected one (the list changed?) - nothing was removed"
                    )
            return {"removed": exclusions.pop(position)}

        return self._change("exclusion remove", {"index": index, "expected": expected}, mutate, apply_now)

    def custom_rules_set(self, text: str, apply_now: bool = True) -> ChangeResult:
        """Replace the custom ModSecurity rules (validated; checked by `httpd -t`, rolled back if rejected)."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            data["custom_rules"] = text or ""
            return {"bytes": len(text or "")}

        return self._change("custom-rules set", {"rules": text}, mutate, apply_now)

    # ------------------------------------------------------------------ apps (membership only until A2)
    def apps(self) -> appsmod.Membership:
        """Apps and their routes: anchors, members that joined automatically (and why), conflicts, suggested apps
        and possible members. Reads Traefik's API; keeps the last-known membership (data/state/apps.json) and writes
        joins / leaves to the audit trail (interface "discovery"). Each route's `settings` are what its app gives it;
        `plan` is where the engine applies them (scoping.py: per host, ambiguous hosts get their strictest)."""
        cfg = self.load()
        state_dir = self.settings.state_dir
        if not self.settings.traefik_api:
            return appsmod.last_known(cfg, {}, "off")
        api, auth = self.settings.traefik_api, self.settings.traefik_api_auth
        try:
            routers = discovery.http_routers(api, auth)
            services = discovery.http_services(api, auth)
            # a partial read is no read: without the middlewares every `app:` option claim would be lost at once
            middlewares = discovery.openwaf_middlewares(api, auth)
            raw_middlewares = discovery.http_middlewares(api, auth)
        except (OSError, ValueError) as error:  # keep the last-known membership; the state is not touched
            log.warning("apps: Traefik's API could not be read (routers, services or middlewares): %s", error)
            return appsmod.last_known(cfg, appsmod.load_state(state_dir), f"unverified: {error}")
        if self.dry_run:
            result, _state = appsmod.compute(cfg, routers, services, middlewares, appsmod.load_state(state_dir))
        else:
            with appsmod.state_lock(state_dir):
                previous = appsmod.load_state(state_dir)
                result, state = appsmod.compute(cfg, routers, services, middlewares, previous)
                try:
                    complete = not any(discovery.truncated(x) for x in (routers, services, raw_middlewares))
                    types = scoping.middleware_types(raw_middlewares)
                    scoping.save_snapshot(state_dir, routers, services, middlewares, types=types, complete=complete)
                    conflicts = {r["route"]: list(r.get("claimants") or []) for r in result["conflicts"]}
                    appsmod.save_state(state_dir, state, conflicts)
                except OSError as error:  # the events are recorded once the state they lead to is saved
                    log.error("apps: could not save the membership state (joins / leaves not recorded): %s", error)
                    result["events"] = []
            result["plan"] = self.app_plan(cfg)  # type: ignore[typeddict-unknown-key]
            for event in result["events"]:
                try:
                    audit.record(
                        self.settings.audit_trail,
                        "discovery",
                        f"app membership: {event['change']}",
                        {"app": event["app"], "route": event["route"]},
                        {"ok": True, "why": event["why"]},
                    )
                except OSError as error:
                    log.error("could not write the audit trail %s: %s", self.settings.audit_trail, error)
        return result

    def app_set(
        self,
        name: str,
        add_routes: list[str] | None = None,
        remove_routes: list[str] | None = None,
        auto_join: bool | None = None,
        apply_now: bool = True,
        command: str = "app set",
        settings: dict[str, Any] | None = None,
        confirm_looser: bool = False,
        accepted: frozenset[str] = frozenset(),
    ) -> ChangeResult:
        """Create an app or change it: add / remove anchor routes (`host` or `host/path`), switch auto_join, set its
        settings (`settings`: mode, paranoia, inbound_threshold, body_bytes, args; None values are left alone).

        A whole-host route whose host has its own `sites:` settings MOVES them into the app in the same write: the
        app gets the strictest of each setting (app or site), the site keeps only its path limits (or is removed). The
        result lists the moves and every route whose settings become looser (`loosens`: the routing plan before and
        after, and every anchor's settings before and after). A change that loosens a route is refused unless
        `confirm_looser` (routes in `accepted` - app_confirm's route - need no extra confirmation); a dry run shows
        the list."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            before = config.parse(copy.deepcopy(data))
            app_name = config.check_app_name(name)
            apps_ = data.setdefault("apps", {})
            entry = apps_.get(app_name)
            created = entry is None
            if entry is None:
                entry = {"routes": [], "auto_join": True}
            routes = [config.route_key(r["host"], r["path"]) for r in entry["routes"]]
            added = []
            for route in add_routes or []:
                key = config.route_key(**config.parse_route(route))
                if key not in routes:
                    routes.append(key)
                    added.append(key)
            for route in remove_routes or []:
                key = config.route_key(**config.parse_route(route))
                if key not in routes:
                    raise ValueError(f"{key} is not a route of app {app_name} (routes: {', '.join(routes) or 'none'})")
                routes.remove(key)
            if not routes:
                raise ValueError(f"app {app_name} needs at least one route (host or host/path) - to delete it: "
                                 f"openwaf app remove {app_name}")  # fmt: skip
            entry["routes"] = routes
            if auto_join is not None:
                entry["auto_join"] = bool(auto_join)
            _set_app_settings(entry, settings or {})
            apps_[app_name] = entry
            after_routes = config.parse(copy.deepcopy(data))
            moved = _move_sites(before, data, entry, [k for k in added if "/" not in k],
                                lambda host: self._only_members(after_routes, host, app_name))  # fmt: skip
            after = config.parse(copy.deepcopy(data))
            loosens = self._loosens(before, after, app_name)
            self._require_confirmation(loosens, confirm_looser, accepted)
            summary: dict[str, Any] = {
                "app": app_name,
                "created": created,
                "routes": routes,
                "auto_join": entry["auto_join"],
                "settings": appsmod.app_settings(after, app_name),
            }
            if moved:
                summary["moved_from_sites"] = moved
            if loosens:
                summary["loosens"] = loosens
            return summary

        given = {k: v for k, v in (settings or {}).items() if v is not None}
        arguments = {"name": name, "add_routes": add_routes or [], "remove_routes": remove_routes or [],
                     "auto_join": auto_join, "settings": given}  # fmt: skip
        result = self._change(command, arguments, mutate, apply_now)
        loosens = result["change"].get("loosens") if isinstance(result["change"], dict) else None
        if loosens:
            result.setdefault("warnings", []).append(
                "these anchor routes get settings looser than they had: "
                + "; ".join(f"{route}: {', '.join(names)}" for route, names in loosens.items())
            )
        return result

    def app_remove(self, name: str, apply_now: bool = True, confirm_looser: bool = False) -> ChangeResult:
        """Remove an app: its routes follow their own (per-host) settings again. Refused when that loosens a route,
        unless `confirm_looser` (a dry run lists them)."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            if name not in (data.get("apps") or {}):
                raise ValueError(f"no app {name!r}")
            before = config.parse(copy.deepcopy(data))
            del data["apps"][name]
            loosens = self._plan_loosening(before, config.parse(copy.deepcopy(data)))
            self._require_confirmation(loosens, confirm_looser, frozenset())
            return {"removed": name, **({"loosens": loosens} if loosens else {})}

        return self._change("app remove", {"name": name}, mutate, apply_now)

    def _only_members(self, cfg: Config, host: str, app: str) -> bool:
        """Does every route Traefik has for the host (last snapshot) belong to the app? False when unknown."""
        snapshot = scoping.load_snapshot(self.settings.state_dir)
        if (
            not snapshot
            or snapshot.get("complete") is False
            or time.time() - float(snapshot["time"]) > appsmod.GRACE_SECONDS
        ):
            return False
        previous = appsmod.load_state(self.settings.state_dir)
        routers, services = list(snapshot.get("routers") or []), list(snapshot.get("services") or [])
        result, _state = appsmod.compute(cfg, routers, services, dict(snapshot.get("middlewares") or {}), previous)
        mine = [r for r in result["routes"] if r["host"] == host and r["routers"]]
        return bool(mine) and all(r["status"] == "member" and r.get("app") == app for r in mine)

    def _plan_loosening(self, before: Config, after: Config) -> dict[str, list[str]]:
        """Routes (host + path prefix, and `host (unclean paths)`) whose settings in the routing plan get looser."""
        out: dict[str, list[str]] = {}
        old, new = self.app_plan(before), self.app_plan(after)
        hosts = {h["host"] for h in (*old["hosts"], *new["hosts"])}
        for cfg in (before, after):
            for site, entry in cfg.sites.items():
                hosts |= {h for h in (site, *entry.aliases) if not h.startswith("*.")}
        for host in sorted(hosts):
            paths = {""} | {p["path"] for plan in (old, new) for h in plan["hosts"] if h["host"] == host
                            for p in h["prefixes"]}  # fmt: skip
            for path in sorted(paths):
                for clean in (True, False):
                    uri = path or "/"
                    was = scoping.effective(old, host, uri, clean) or appsmod.host_settings(before, host)
                    now = scoping.effective(new, host, uri, clean) or appsmod.host_settings(after, host)
                    looser = [k for k in APP_SETTING_KEYS if appsmod.stricter(k, was[k], now[k])]
                    key = config.route_key(host, path) + ("" if clean else " (unclean paths)")
                    if looser:
                        out[key] = sorted(set(out.get(key, [])) | set(looser))
        return out

    def _loosens(self, before: Config, after: Config, app_name: str) -> dict[str, list[str]]:
        """The plan diff plus every anchor of the app (its settings once Traefik routes it)."""
        out = self._plan_loosening(before, after)
        for route, names in _loosening(before, after, app_name).items():
            out[route] = sorted(set(out.get(route, [])) | set(names))
        return out

    def _require_confirmation(self, loosens: dict[str, list[str]], confirm: bool, accepted: frozenset[str]) -> None:
        unconfirmed = {k: v for k, v in loosens.items() if k.split(" ")[0] not in accepted}
        if unconfirmed and not confirm and not self.dry_run:
            raise ValueError(
                "this change makes routes less strict: "
                + "; ".join(f"{route}: {', '.join(names)}" for route, names in unconfirmed.items())
                + " - preview it (--dry-run) and repeat with --confirm-looser (REST / MCP: confirm_looser) to go ahead"
            )

    def app_configure(
        self, suggestion: str, name: str = "", apply_now: bool = True, confirm_looser: bool = False
    ) -> ChangeResult:
        """Create the app a suggestion describes (`apps` -> suggestions: groups of routes rules a/b/c put together),
        with every route of the group as an anchor."""
        found = next((s for s in self.apps()["suggestions"] if s["id"] == suggestion), None)
        if found is None:
            raise OpError(f"no suggested app {suggestion!r} (the suggestions change with Traefik's routers: list them "
                          "again with `openwaf app list`)", status=404)  # fmt: skip
        app_name = name or found["name"]
        cfg = self.load()
        if app_name in cfg.apps:
            raise OpError(f"app {app_name} exists already - choose another name (--name)")
        result = self.app_set(app_name, add_routes=found["routes"], apply_now=apply_now, command="app configure",
                              confirm_looser=confirm_looser)  # fmt: skip
        # the preview (and the result) say why each route is in the group: configure is the admin's explicit
        # decision to make every one of them an anchor (anchors may take looser app settings once enforced)
        result["change"]["route_reasons"] = found["route_reasons"]
        result["change"]["label_only"] = found["label_only"]
        if found["label_only"]:
            result.setdefault("warnings", []).append(
                "only a Docker / Swarm router name (set by labels) links these routes to the group: "
                + ", ".join(found["label_only"])
                + " - make sure they belong to this app"
            )
        return result

    def app_confirm(self, name: str, route: str, apply_now: bool = True, confirm_looser: bool = False) -> ChangeResult:
        """Confirm that a route that joined an app automatically (or that the app claims in a conflict) takes the
        app's settings, also where they are looser: the route is written to openwaf.yml as an anchor of the app."""
        key = config.route_key(**config.parse_route(route))
        info = next((r for r in self.apps()["routes"] if r["route"] == key), None)
        ok = info is not None and (
            (info["status"] == "member" and info.get("app") == name and info.get("via") != appsmod.VIA[appsmod.ANCHOR])
            or (info["status"] == "conflict" and name in info.get("claimants", []))
        )
        if not ok:
            raise OpError(f"route {key} is not an automatic member of app {name}, nor claimed by it in a conflict - "
                          f"add it explicitly with `openwaf app set {name} --route {key}`")  # fmt: skip
        # confirming IS the admin's explicit choice for this route; other routes it would loosen need confirm_looser
        return self.app_set(name, add_routes=[key], apply_now=apply_now, command="app confirm",
                            confirm_looser=confirm_looser, accepted=frozenset({key}))  # fmt: skip

    # ------------------------------------------------------------------ rate limits
    def rate_list(self) -> list[dict[str, Any]]:
        """The rate limit rules (openwaf.yml rate_limits) with their position."""
        return [{"index": n, **rule.model_dump()} for n, rule in enumerate(self.load().rate_limits)]

    def rate_add(self, rule: dict[str, Any], replace: bool = False, apply_now: bool = True) -> ChangeResult:
        """Add a rate limit rule (validated). A rule with the same name (case-insensitive) is an error unless
        `replace` - then it is replaced in place (its counters keep running: they are keyed by the name)."""
        rule = {k: v for k, v in rule.items() if v is not None}

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            name = str(rule.get("name", "")).strip()
            rules = data["rate_limits"]
            same = [n for n, existing in enumerate(rules) if existing["name"].lower() == name.lower()]
            if same and not replace:
                raise ValueError(f"a rate limit named {rules[same[0]]['name']!r} exists (use replace to change it)")
            if same:
                # the same counter collection: replacing a rule keeps its counters (and running bans)
                rules[same[0]] = {**rule, "collection": rules[same[0]].get("collection", "")}
                return {"rule": rule, "index": same[0], "replaced": True}
            rules.append(rule)
            return {"rule": rule, "index": len(rules) - 1, "replaced": False}

        return self._change("rate add", {"rule": rule, "replace": replace}, mutate, apply_now)

    def rate_preset(
        self, preset: str, site: str = "", name: str = "", replace: bool = False, apply_now: bool = True
    ) -> ChangeResult:
        """Add a preset rate limit (login brute force with a ban, API budget), optionally for one site."""
        if preset not in RATE_PRESETS:
            raise OpError(f"unknown preset {preset!r} (one of {', '.join(RATE_PRESETS)})", status=400)
        rule: dict[str, Any] = dict(RATE_PRESETS[preset])
        if site:
            rule["site"] = config.check_host(site)
            rule["name"] = (name or f"{rule['name']} {rule['site']}")[:60]
        elif name:
            rule["name"] = name
        return self.rate_add(rule, replace=replace, apply_now=apply_now)

    def rate_remove(self, name: str, apply_now: bool = True) -> ChangeResult:
        """Remove a rate limit rule by name (case-insensitive); a number is a position (`rate_list` index) only when
        no rule has that name - names may be digits."""
        wanted = name.strip()

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            rules = data["rate_limits"]
            for n, rule in enumerate(rules):
                if rule["name"].lower() == wanted.lower():
                    return {"removed": rules.pop(n)}
            if wanted.isascii() and wanted.isdigit() and int(wanted) < len(rules):
                return {"removed": rules.pop(int(wanted))}
            raise ValueError(f"no rate limit named {name!r}")

        return self._change("rate remove", {"name": name}, mutate, apply_now)

    # ------------------------------------------------------------------ request body limits
    def limits_set(
        self, site: str = "", body_bytes: int | None = None, args: int | None = None, apply_now: bool = True
    ) -> ChangeResult:
        """Set the global request body limits (site "") or a site's own (0 = the global limit; creates the site
        entry): non-file body bytes and fields."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            if body_bytes is None and args is None:
                raise ValueError("nothing to change: give body_bytes and / or args")
            if site:
                name = config.check_host(site)
                target = data["sites"].setdefault(name, config.to_dict(config.Config(sites={name: {}}))["sites"][name])
                target = target["limits"]
            else:
                name, target = "", data["limits"]
            if body_bytes is not None:
                target["body_bytes"] = int(body_bytes)
            if args is not None:
                target["args"] = int(args)
            return {"site": name, "body_bytes": target["body_bytes"], "args": target["args"]}

        arguments = {"site": site, "body_bytes": body_bytes, "args": args}
        return self._change("limits set", arguments, mutate, apply_now)

    def limit_path_add(
        self,
        site: str,
        path: str,
        match: str = "prefix",
        body_bytes: int = 0,
        args: int = 0,
        comment: str = "",
        replace: bool = False,
        apply_now: bool = True,
    ) -> ChangeResult:
        """Add limits for a path of a site (a site is required: a path limit never applies to other sites). replace:
        change the existing path limit with the same path and match."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            name = config.check_host(site)
            target = data["sites"].setdefault(name, config.to_dict(config.Config(sites={name: {}}))["sites"][name])
            paths = target["limits"]["paths"]
            rule = {"path": path, "match": match, "body_bytes": int(body_bytes), "args": int(args), "comment": comment}
            same = [i for i, p in enumerate(paths) if p["path"] == path and p["match"] == match]
            if same and not replace:
                raise ValueError(f"site {name} already has a path limit for {path} ({match}) - use replace")
            if same:
                paths[same[0]] = rule
            else:
                paths.append(rule)
            return {"site": name, **rule, "replaced": bool(same)}

        arguments = {"site": site, "path": path, "match": match, "body_bytes": body_bytes, "args": args,
                     "comment": comment, "replace": replace}  # fmt: skip
        return self._change("limits path add", arguments, mutate, apply_now)

    def limit_path_remove(self, site: str, path: str, match: str | None = None, apply_now: bool = True) -> ChangeResult:
        """Remove a site's path limit (by path; with match only the one with that match type)."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            name = config.check_host(site)
            paths = (data["sites"].get(name) or {}).get("limits", {}).get("paths", [])
            found = [i for i, p in enumerate(paths) if p["path"] == path and match in (None, p["match"])]
            if not found:
                raise ValueError(f"site {name} has no path limit for {path}")
            if len(found) > 1:
                raise ValueError(f"site {name} has {len(found)} path limits for {path}: give the match type")
            return {"site": name, "removed": paths.pop(found[0])}

        return self._change("limits path remove", {"site": site, "path": path, "match": match}, mutate, apply_now)

    # ------------------------------------------------------------------ per-app settings (labels)
    def labels_set(
        self,
        allowed: bool | None = None,
        stricter_only: bool | None = None,
        exclude_rules: list[str] | str | None = None,
        apply_now: bool = True,
    ) -> ChangeResult:
        """What per-app settings from Traefik / Docker labels may do (openwaf.yml `labels:`): allowed at all,
        stricter only, and the rule refs apps may exclude (replaces the list)."""

        def mutate(data: dict[str, Any]) -> dict[str, Any]:
            policy = data["labels"]
            if allowed is not None:
                policy["allowed"] = bool(allowed)
            if stricter_only is not None:
                policy["stricter_only"] = bool(stricter_only)
            if exclude_rules is not None:
                policy["exclude_rules"] = exclude_rules
            return dict(policy)

        arguments = {"allowed": allowed, "stricter_only": stricter_only, "exclude_rules": exclude_rules}
        return self._change("labels set", arguments, mutate, apply_now)

    def engine_key(self, new: bool = False) -> dict[str, Any]:
        """The engine key file: created when missing, replaced with `new` (a rotation). Returns what was done, never
        the key - nobody needs it: the plugin reads the file (engineKeyFile), the rules hold its digest.

        Everything runs under the apply lock (two concurrent calls never create two keys). A new key is written to a
        temp file next to the key file first, the rules accepting it (and the previous key, during a rotation) are
        applied, and only then the file is renamed into place: when the engine rejects the rules, nothing changes;
        when the rename fails, the rules of the previous key are applied again. The previous key stays accepted for
        OPENWAF_KEY_ROTATION_GRACE seconds (the plugin re-reads the file every 2 s), then `openwaf serve` drops it on
        its own (finish_key_rotation; without serve: the first apply after that time). A key file that exists but is
        not a valid key (e.g. a mounted secret) is never overwritten without `new`. Raises OpError."""
        path = self.settings.engine_key_file
        result: dict[str, Any] = {"ok": False, "created": False, "rotated": False, "file": path}
        with self._locked():
            current = enginekey.read(path)
            if not new:
                if current:
                    return {**result, "ok": True}
                if os.path.exists(path):
                    raise OpError(f"{path} exists but is not a valid engine key (32-128 characters A-Z a-z 0-9 _ -) "
                                  "- fix or remove it, or replace it with --rotate", status=409)  # fmt: skip
            key = enginekey.new_key()
            result.update({"created": not current, "rotated": bool(current)})
            try:
                tmp = enginekey.write_temp(path, key, self.settings.engine_key_gid)
            except OSError as error:
                result["error"] = f"cannot write the engine key next to {path}: {error} - nothing was changed"
            else:
                result.update(self._install_key(path, key, tmp, enginekey.digest(current)))
        self._audit("key", {"rotate": new}, result)
        if not result["ok"]:
            raise OpError(result["error"], result)
        return result

    def _install_key(self, path: str, key: str, tmp: str, previous_sha1: str) -> dict[str, Any]:
        """(Under the lock.) Apply the rules for `key` (and `previous_sha1`), then move its temp file into place."""
        try:
            self._key_override = key  # generate the rules with the new key's digest
            self._previous_override = previous_sha1
            try:
                outcome = self._apply_files(self.generate(self._load_for_apply()[1]))
            finally:
                self._key_override = None
                self._previous_override = None
        except (ConfigError, generator.GenerateError, OSError) as error:
            os.remove(tmp)
            return {"apply": {"ok": False, "error": str(error)}, "error": f"the key was not changed: {error}"}
        if not outcome.ok:
            os.remove(tmp)
            return {"apply": outcome.as_dict(),
                    "error": f"the engine rejected the rules ({outcome.result}): the key was not changed"}  # fmt: skip
        try:
            if previous_sha1:
                enginekey.rotation_start(self.settings.state_dir, previous_sha1)
            else:
                enginekey.rotation_end(self.settings.state_dir)
            os.replace(tmp, path)
        except OSError as error:
            with contextlib.suppress(OSError):
                os.remove(tmp)
            with contextlib.suppress(OSError):
                enginekey.rotation_end(self.settings.state_dir)
            try:
                restored = self._apply_files(self.generate(self.load())).ok  # the rules of the key file again
            except (ConfigError, generator.GenerateError, OSError):
                restored = False
            again = "the rules of the previous key were applied again" if restored else (
                "re-applying the rules of the previous key FAILED - run `openwaf apply`")  # fmt: skip
            return {"apply": outcome.as_dict(), "error": f"cannot store the new key in {path}: {error}; {again}"}
        out: dict[str, Any] = {"ok": True, "apply": outcome.as_dict()}
        if previous_sha1:
            out["previous_until"] = int(time.time() + self.settings.key_rotation_grace)
        return out

    def lists_update(
        self,
        names: list[str] | None = None,
        force: bool = False,
        accept_large_change: bool = False,
        beyond_hard_cap: bool = False,
        expected_sha256: str = "",
    ) -> dict[str, Any]:
        """Download lists (default: the ones the config uses, else all) and re-apply when they changed. Raises
        OpError if any list failed or the re-apply failed (lists in use are kept). `force` downloads even unchanged
        lists. `accept_large_change` applies lists the change check refused (lists.change_problem) - only for lists
        named explicitly, after an admin looked at them."""
        if accept_large_change and not names:
            raise OpError("accept_large_change needs the names of the lists to accept", status=400)
        if beyond_hard_cap and not accept_large_change:
            raise OpError("beyond_hard_cap only goes with accept_large_change", status=400)
        if accept_large_change and (not names or len(names) != 1):
            raise OpError("accept_large_change takes exactly one list (with the SHA-256 you reviewed)", status=400)
        if accept_large_change and not expected_sha256:
            raise OpError(
                "accept_large_change needs the SHA-256 of the held list you reviewed (expected_sha256; CLI --sha256): "
                "`openwaf lists status` / `openwaf status` show it next to the summary",
                status=400,
            )
        if expected_sha256 and not accept_large_change:
            raise OpError("expected_sha256 only goes with accept_large_change", status=400)
        cfg = self.load()
        selected = list(names or lists.needed(cfg) or ["geo", *lists.ANON_SOURCES])
        expected = {selected[0]: expected_sha256} if accept_large_change else None
        downloaded = self.lists.update(selected, cfg.countries.database, force, accept_large_change, beyond_hard_cap,
                                       expected, geo_watch=countries.watched(cfg))  # fmt: skip
        result: dict[str, Any] = {"ok": all("error" not in r for r in downloaded.values()), "lists": downloaded}
        # a new held update of a category in monitor mode changes its rules too (lists.MONITOR_HELD)
        held_used = [
            n for n, r in downloaded.items() if r.get("held_changed") and getattr(cfg.anon, n, "") == "monitor"
        ]
        if any(r.get("updated") for r in downloaded.values()) or held_used:
            try:
                with self._locked():
                    # the downloads took a while without the lock: apply openwaf.yml as it is NOW, so a change made
                    # in the meantime (CLI, MCP, REST API) is not replaced by the rules of the config read before
                    current = self._load_for_apply()[1]
                    if lists.needed(current):
                        self._prepare_key()
                        outcome = self._apply_files(self.generate(current))
                        result["apply"] = outcome.as_dict()
                        result["ok"] = result["ok"] and outcome.ok
            except (ConfigError, generator.GenerateError, OSError) as error:
                result["apply"] = {"ok": False, "error": str(error)}
                result["ok"] = False
        arguments = {"names": selected, "force": force, "accept_large_change": accept_large_change,
                     "beyond_hard_cap": beyond_hard_cap, "expected_sha256": expected_sha256}  # fmt: skip
        self._audit("lists update", arguments, result)
        if not result["ok"]:
            held = [name for name, r in downloaded.items() if r.get("held")]
            failed = [name for name, r in downloaded.items() if "error" in r and not r.get("held")]
            reasons = [f"lists failed: {', '.join(failed)}"] if failed else []
            reasons += [f"updates held for review: {', '.join(held)}"] if held else []
            reason = "; ".join(reasons) or "re-applying the rules failed"
            raise OpError(reason, result, status=502 if failed or held else 409)
        return result
