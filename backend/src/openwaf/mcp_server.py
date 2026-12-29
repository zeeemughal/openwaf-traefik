# SPDX-License-Identifier: Apache-2.0
"""MCP server (official `mcp` Python SDK): the CLI's operations as tools for AI assistants.

Read-only tools are annotated read_only_hint=True. Tools that change the WAF are annotated read_only_hint=False and
destructive_hint=True, so MCP clients ask the user before calling them (snake_case in the SDK 2.x; on the wire
readOnlyHint / destructiveHint). The tool sets are READ_ONLY_TOOLS / CHANGING_TOOLS (`openwaf mcp-check`). Every
change is written to the audit trail with interface "mcp". Failures are returned as tool errors with the reason.

Transports:
  stdio            `openwaf mcp` (e.g. `docker exec -i openwaf-backend openwaf mcp`) - no network port
  streamable HTTP  `openwaf mcp --transport http` or `openwaf serve --mcp-http`: path /mcp, bearer token required
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations

from .choices import (
    DEFAULT_AUDIT_ENTRIES,
    DEFAULT_LOG_HOURS,
    DEFAULT_LOG_LIMIT,
    GlobalMode,
    IpList,
    IpOp,
    ListName,
    LogAction,
    LogNetwork,
    MatchType,
    RateAction,
    RatePreset,
    SiteMode,
)
from .config import RATE_DEFAULTS, ConfigError
from .generator import GenerateError
from .service import OpError, Service
from .settings import MIN_TOKEN_LENGTH, Settings

READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
READ_NET = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)
CHANGE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)
CHANGE_NET = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True)

# every tool, by kind (`openwaf mcp-check` and the tests verify the annotations against these)
READ_ONLY_TOOLS = frozenset(
    {
        "status",
        "validate",
        "show_config",
        "sites",
        "logs",
        "explain",
        "audit_trail",
        "test_protection",
        "rate_limits",
        "limits",
        "apps",
    }
)
CHANGING_TOOLS = frozenset(
    {
        "apply",
        "site_set",
        "site_remove",
        "mode_set",
        "ip_list",
        "exclusion_add",
        "exclusion_remove",
        "custom_rules_set",
        "lists_update",
        "update_check",
        "rate_add",
        "rate_preset",
        "rate_remove",
        "labels_set",
        "limits_set",
        "limit_path_add",
        "limit_path_remove",
        "app_set",
        "app_remove",
        "app_configure",
        "app_confirm",
    }
)

INSTRUCTIONS = """OpenWAF for Traefik: a web application firewall (OWASP ModSecurity Core Rule Set) in front of the
sites on a Traefik entrypoint. Sites are identified by their host name. Typical workflow for a false positive: `logs` ->
`explain` an event -> `exclusion_add` with the narrowest scope (site + path + target). Changing tools apply the rules
immediately; if the engine rejects them, the previous rules are restored and the tool reports the error."""

ServiceFactory = Callable[[], Service]


def _run[T](operation: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Anticipated failures go back to the model as a tool error with the reason (not as a crash)."""
    try:
        return operation(*args, **kwargs)
    except OpError as error:
        details = error.result.get("errors")
        raise ToolError(f"{error}" + (": " + "; ".join(details) if details else "")) from None
    except ConfigError as error:
        raise ToolError("invalid config (openwaf.yml): " + "; ".join(error.errors)) from None
    except (GenerateError, ValueError, OSError) as error:
        raise ToolError(str(error)) from None


def build(service_factory: ServiceFactory | None = None) -> MCPServer:
    """The MCP server with all tools. `service_factory` makes the Service for each call (tests pass their own)."""
    make: ServiceFactory = service_factory or (lambda: Service(interface="mcp"))
    mcp: MCPServer = MCPServer(name="openwaf", title="OpenWAF for Traefik", instructions=INSTRUCTIONS)

    # ---------------- read-only ----------------
    @mcp.tool(annotations=READ)
    def status() -> dict[str, Any]:
        """Engine reload status, global mode, per-site modes, list and log statistics, whether the rules in the
        engine match the config, and the update notice (`update`: a newer OpenWAF release, from the last check)."""
        return dict(_run(make().status))

    @mcp.tool(annotations=READ)
    def validate(yaml_text: str = "") -> dict[str, Any]:
        """Validate the current openwaf.yml, or the given YAML text, and the rules generated from it (nothing is
        changed)."""
        return dict(_run(make().validate, yaml_text or None))

    @mcp.tool(annotations=READ)
    def show_config() -> dict[str, Any]:
        """The effective configuration (openwaf.yml with all defaults)."""
        return _run(make().show_config)

    @mcp.tool(annotations=READ_NET)
    def sites() -> dict[str, Any]:
        """Sites with settings, plus hosts discovered from the Traefik API: one entry per host with its Traefik
        routers (one per entrypoint, e.g. web + websecure). `inspected` is yes / partial / no - partial means some
        router for the host has no inspecting OpenWAF middleware (`uninspected_routers`: requests there are not
        checked), or an uninspected router without a fixed host (catch-all, PathPrefix-only, HostRegexp) can take
        its requests (`uninspected_catch_all`); `unknown` when the middlewares could not be read. Routers without a
        fixed host are in `unhosted_routers`, TCP routers (never inspected by the HTTP plugin) in `tcp_routers`.
        `mode` is the mode of the inspected routers ("mixed" when they differ, "none" when nothing inspects).
        Per router: the per-app settings from its own settingsOnly middlewares (Traefik / Docker labels): what is
        applied and what is ignored and why (openwaf.yml `labels:` policy). `middlewares` lists the OpenWAF
        middlewares in Traefik with their own options once (failOpen, errorStatus, timeoutMillis, ... of the
        entrypoint instance)."""
        return dict(_run(make().sites))

    @mcp.tool(annotations=READ_NET)
    def apps() -> dict[str, Any]:
        """Apps (groups of routes with one configuration) and their routes: anchors from openwaf.yml, routes that
        joined automatically and why (same backend URL name, same Dokploy app, same Traefik service - never by IP),
        conflicts (a route two apps claim: it joins none and gets the strictest settings), suggested apps (route
        groups with no app yet: create one with app_configure) and possible members (same backend IP right now:
        never automatic). `pending` lists settings an app would loosen for an automatic member (app_confirm). Also
        keeps the last-known membership (bookkeeping: data/state/apps.json, joins / leaves in the audit trail). Each
        route's `settings` are what the engine applies to it."""
        return dict(_run(make().apps))

    @mcp.tool(annotations=READ)
    def rate_limits() -> dict[str, Any]:
        """The rate limit rules (per client IP, fixed window; block with 429 + Retry-After, or count = log only)."""
        return {"rules": _run(make().rate_list)}

    @mcp.tool(annotations=READ)
    def logs(
        site: str = "",
        ip: str = "",
        action: LogAction = "attacks",
        rule_id: str = "",
        hours: float = DEFAULT_LOG_HOURS,
        limit: int = DEFAULT_LOG_LIMIT,
        category: str = "",
        network: LogNetwork = "",
    ) -> dict[str, Any]:
        """Recent WAF events, newest first. Filter by host, client IP, action (attacks = blocked + monitored +
        counted, i.e. rate limits in count mode), rule id, category (the attack type, e.g. "SQL injection") and
        network (tor | vpn | datacenter: events from such a network, whatever the attack). hours=0: no time limit.
        Each event has `category` (the attack when there was one), `network` and `tags` (network, country or IP
        list rules the request also hit)."""
        events = _run(make().logs, site=site, ip=ip, action=action, rule_id=rule_id, hours=hours, limit=limit,
                      category=category, network=network)  # fmt: skip
        return {"events": events}

    @mcp.tool(annotations=READ)
    def explain(key: str) -> dict[str, Any]:
        """Explain an event (ModSecurity unique id or event number from `logs`) - matched rules, matched data and
        suggested_exclusions (the narrowest exclusions that would let it through: rules or CRS tag, site, exact path,
        the matched variable; each with a ready-to-run CLI command) - or an IP address (country, list membership,
        recent events)."""
        return _run(make().explain, key)

    @mcp.tool(annotations=READ)
    def audit_trail(entries: int = DEFAULT_AUDIT_ENTRIES) -> dict[str, Any]:
        """Recent changes made through the CLI, MCP or REST API (who, what, when, result)."""
        return {"entries": _run(make().audit_trail, entries)}

    @mcp.tool(annotations=READ_NET)
    def test_protection(url: str = "", host: str = "") -> dict[str, Any]:
        """Canary: send a harmless fake SQL injection through Traefik; succeeds when it was blocked (HTTP 403).
        url / host are optional: by default the settings (OPENWAF_TEST_URL, else Traefik's host on port 80) and a
        site discovered from Traefik or configured (block mode first) are used; the result names the target."""
        return dict(_run(make().canary, url, host))

    @mcp.tool(annotations=CHANGE_NET)  # sends a request to GitHub and writes the check's state
    def update_check() -> dict[str, Any]:
        """Ask GitHub now whether a newer OpenWAF release exists (otherwise checked once a day; at most once a minute;
        nothing when update_check is false in openwaf.yml). `update` is the notice, as in status; `upgrade_command`
        is what the admin runs on the host to upgrade - this tool installs nothing."""
        return dict(_run(make().update_check_now))

    # ---------------- changes ----------------
    @mcp.tool(annotations=CHANGE)
    def apply() -> dict[str, Any]:
        """Generate the rules from openwaf.yml and load them into the engine (previous rules restored on failure)."""
        return dict(_run(make().apply))

    @mcp.tool(annotations=CHANGE)
    def site_set(
        host: str, mode: SiteMode | None = None, paranoia: int | None = None, inbound_threshold: int | None = None
    ) -> dict[str, Any]:
        """Set a site's (host's) mode - monitor (log only), block, off (no WAF) or inherit - and optionally its
        paranoia level (1-4, 0 = inherit) and inbound anomaly threshold (0 = inherit). Applies immediately."""
        return dict(_run(make().site_set, host, mode, paranoia, inbound_threshold))

    @mcp.tool(annotations=CHANGE)
    def app_set(
        name: str, add_routes: list[str] | None = None, remove_routes: list[str] | None = None,
        auto_join: bool | None = None, mode: SiteMode | None = None, paranoia: int | None = None,
        inbound_threshold: int | None = None, body_bytes: int | None = None, args: int | None = None,
        confirm_looser: bool = False,
    ) -> dict[str, Any]:  # fmt: skip
        """Create an app or change it: add / remove anchor routes ("host" or "host/path"), switch auto_join (routes on
        the same backend join automatically), set the app's settings (mode block / monitor / off / inherit, paranoia
        1-4, inbound_threshold, body_bytes, args; 0 / inherit = the global value). A whole-host route whose host has
        its own sites: settings moves them into the app (the strictest of each). The result lists anchor routes that
        get looser settings (`loosens`); such a change is refused unless confirm_looser (ask the user first). Applies
        immediately."""
        settings = {"mode": mode, "paranoia": paranoia, "inbound_threshold": inbound_threshold,
                    "body_bytes": body_bytes, "args": args}  # fmt: skip
        return dict(_run(make().app_set, name, add_routes, remove_routes, auto_join, settings=settings,
                         confirm_looser=confirm_looser))  # fmt: skip

    @mcp.tool(annotations=CHANGE)
    def app_remove(name: str, confirm_looser: bool = False) -> dict[str, Any]:
        """Remove an app; its routes follow their own (per-host) settings. Refused when that makes routes less strict
        unless confirm_looser (ask the user first)."""
        return dict(_run(make().app_remove, name, confirm_looser=confirm_looser))

    @mcp.tool(annotations=CHANGE_NET)
    def app_configure(suggestion: str, name: str = "", confirm_looser: bool = False) -> dict[str, Any]:
        """Create the suggested app with this id (from `apps` -> suggestions), every route of the group as an anchor."""
        return dict(_run(make().app_configure, suggestion, name, confirm_looser=confirm_looser))

    @mcp.tool(annotations=CHANGE_NET)
    def app_confirm(name: str, route: str, confirm_looser: bool = False) -> dict[str, Any]:
        """Confirm that a route which joined the app automatically takes the app's settings, also where they are
        looser than its own: the route is written to openwaf.yml as an anchor of the app."""
        return dict(_run(make().app_confirm, name, route, confirm_looser=confirm_looser))

    @mcp.tool(annotations=CHANGE)
    def site_remove(host: str) -> dict[str, Any]:
        """Remove a host's own settings; it then follows the global settings. Applies immediately."""
        return dict(_run(make().site_remove, host))

    @mcp.tool(annotations=CHANGE)
    def mode_set(mode: GlobalMode) -> dict[str, Any]:
        """Set the global mode: monitor (log only) or block. Applies immediately."""
        return dict(_run(make().set_mode, mode))

    @mcp.tool(annotations=CHANGE)
    def ip_list(list_name: IpList, op: IpOp, ip: str) -> dict[str, Any]:
        """Add an IP / CIDR to or remove it from the global allow list (bypasses the WAF entirely) or block list.
        Applies immediately."""
        return dict(_run(make().ip, list_name, op, ip))

    @mcp.tool(annotations=CHANGE)
    def exclusion_add(
        rules: str, site: str = "", path: str = "", match: MatchType = "prefix", target: str = "", comment: str = ""
    ) -> dict[str, Any]:
        """Add a rule exclusion for a false positive. rules: ids, ranges or tag:..., comma separated. Narrow it down
        with site (host), path and target (e.g. ARGS:comment) whenever possible - use the values from `explain`'s
        suggested_exclusions (the target exactly as ModSecurity names it: a JSON body field is ARGS:<key>). Applies
        immediately; `warnings` in the result means the target never matched in recent events (check the name)."""
        return dict(_run(make().exclusion_add, rules, site, path, match, target, comment))

    @mcp.tool(annotations=CHANGE)
    def exclusion_remove(index: int, expected_rules: str = "") -> dict[str, Any]:
        """Remove exclusion number `index` (see show_config.exclusions). expected_rules (e.g. "942100"): refuse unless
        the exclusion at that position has exactly these rules - use it, the list may have changed since you read
        it. Applies immediately."""
        return dict(_run(make().exclusion_remove, index, {"rules": expected_rules} if expected_rules else None))

    @mcp.tool(annotations=CHANGE)
    def custom_rules_set(rules: str) -> dict[str, Any]:
        """Replace the custom ModSecurity rules (SecRule/SecAction/SecMarker/SecRuleRemove*/SecRuleUpdate* only; ids
        1-99999 or 1000000-3999999). Applies immediately; rejected rules are rolled back."""
        return dict(_run(make().custom_rules_set, rules))

    @mcp.tool(annotations=CHANGE)
    def rate_add(
        name: str,
        limit: int,
        window: int = RATE_DEFAULTS["window"],
        site: str = RATE_DEFAULTS["site"],
        path: str = RATE_DEFAULTS["path"],
        match: MatchType = RATE_DEFAULTS["match"],
        methods: list[str] | None = None,
        count_static: bool = RATE_DEFAULTS["count_static"],
        action: RateAction = RATE_DEFAULTS["action"],
        penalty: int = RATE_DEFAULTS["penalty"],
        status: int = RATE_DEFAULTS["status"],
        enabled: bool = RATE_DEFAULTS["enabled"],
        replace: bool = False,
    ) -> dict[str, Any]:
        """Add a rate limit: more than `limit` requests per `window` seconds (10, 30, 60, 120, 300 or 600) from one
        client IP, scoped by site (host), path, methods; static files are not counted unless count_static. action
        block answers `status` (429) with Retry-After until the window ends, or for `penalty` seconds (a ban, for
        login pages); count only logs. replace: change the rule with this name. Applies immediately."""
        rule = {
            "name": name,
            "limit": limit,
            "window": window,
            "site": site,
            "path": path,
            "match": match,
            "methods": methods or [],
            "count_static": count_static,
            "action": action,
            "penalty": penalty,
            "status": status,
            "enabled": enabled,
        }
        return dict(_run(make().rate_add, rule, replace))

    @mcp.tool(annotations=CHANGE)
    def rate_preset(preset: RatePreset, site: str = "", name: str = "", replace: bool = False) -> dict[str, Any]:
        """Add a preset rate limit: login (POST to login pages, 20 per 5 min, then a 15 min ban) or api (/api/,
        300 per minute), optionally only for one site (host). Applies immediately."""
        return dict(_run(make().rate_preset, preset, site, name, replace))

    @mcp.tool(annotations=CHANGE)
    def rate_remove(name: str) -> dict[str, Any]:
        """Remove a rate limit by name, or by its number from rate_limits when no rule has that name. Applies
        immediately."""
        return dict(_run(make().rate_remove, name))

    @mcp.tool(annotations=CHANGE)
    def labels_set(
        allowed: bool | None = None, stricter_only: bool | None = None, exclude_rules: list[str] | None = None
    ) -> dict[str, Any]:
        """What per-app settings from Traefik / Docker labels may do (openwaf.yml `labels:`): allowed at all;
        stricter_only (apps may only tighten: mode=block, a higher paranoia level); exclude_rules = the rule refs
        apps may exclude with excludeRules (replaces the list). Applies immediately."""
        return dict(_run(make().labels_set, allowed, stricter_only, exclude_rules))

    @mcp.tool(annotations=READ)
    def limits() -> dict[str, Any]:
        """Request body limits: the global non-file body size (bytes) and field count, every site's effective limits
        and path limits, and the engine ceilings (the highest configured limit; above it the engine refuses itself).
        """
        return _run(make().limits)

    @mcp.tool(annotations=CHANGE)
    def limits_set(site: str = "", body_bytes: int | None = None, args: int | None = None) -> dict[str, Any]:
        """Set the request body limits: global (site "") or a site's own (0 = the global limit). body_bytes =
        non-file body data (JSON, form fields, text; max 1048576), args = fields (query + body arguments, JSON keys;
        max 5000). Larger bodies get 413, more fields 400 (monitor mode: logged only). Raising them costs engine
        memory and CPU - raise them only for a site or path that needs it. Applies immediately."""
        return dict(_run(make().limits_set, site, body_bytes, args))

    @mcp.tool(annotations=CHANGE)
    def limit_path_add(
        site: str,
        path: str,
        match: MatchType = "prefix",
        body_bytes: int = 0,
        args: int = 0,
        comment: str = "",
        replace: bool = False,
    ) -> dict[str, Any]:
        """Limits for one path of one site (0 = the site's limit). A limit above the site's applies only when the
        raw path is exactly that path (no encoded characters, `;`, `//`, dot segments; case-sensitive); a lower one
        to every spelling of it. replace: change the existing one with the same path and match. Applies
        immediately."""
        return dict(_run(make().limit_path_add, site, path, match, body_bytes, args, comment, replace))

    @mcp.tool(annotations=CHANGE)
    def limit_path_remove(site: str, path: str, match: MatchType | None = None) -> dict[str, Any]:
        """Remove a site's path limit (match: only the one with that match type). Applies immediately."""
        return dict(_run(make().limit_path_remove, site, path, match))

    @mcp.tool(annotations=CHANGE_NET)
    def lists_update(
        names: list[ListName] | None = None,
        force: bool = False,
        accept_large_change: bool = False,
        expected_sha256: str = "",
    ) -> dict[str, Any]:
        """Download country / Tor / VPN / datacenter / crawler / iCloud relay lists (default: the ones the config
        uses) and re-apply the rules if they changed. force: download again even when unchanged. An update that
        changes a list far more than normal churn is held (safety check against a broken or compromised source; the
        next download is checked again); accept_large_change applies it for ONE named list, only with
        expected_sha256 = the SHA-256 of the held list the human reviewed (status shows it) and only when a human
        asked for it after looking at that list, never to make an error go away. Never beyond the hard limit (that
        needs the CLI / REST / UI)."""
        return _run(make().lists_update, names, force, accept_large_change, False, expected_sha256)

    return mcp


class BearerAuth:
    """Pure ASGI middleware: every HTTP request needs `Authorization: Bearer <token>` (constant-time compare)."""

    def __init__(self, app: Any, token: str) -> None:
        if len(token or "") < MIN_TOKEN_LENGTH:  # the same rule as the REST API
            raise ValueError(
                f"MCP over HTTP needs a token of at least {MIN_TOKEN_LENGTH} characters (OPENWAF_API_TOKEN)"
            )
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            auth = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not (auth[:7].lower() == b"bearer " and hmac.compare_digest(auth[7:].strip(), self.token)):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"detail":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


def http_app(token: str, settings: Settings | None = None, mcp: MCPServer | None = None) -> BearerAuth:
    """Streamable HTTP app at /mcp behind bearer auth."""
    settings = settings or Settings.from_env()
    mcp = mcp or build(lambda: Service(settings, interface="mcp"))
    allowed = settings.mcp_allowed_hosts
    security = TransportSecuritySettings(allowed_hosts=allowed, allowed_origins=[]) if allowed else None
    return BearerAuth(mcp.streamable_http_app(host=settings.mcp_host, transport_security=security), token)


def run(settings: Settings, transport: str = "stdio", host: str | None = None, port: int | None = None) -> None:
    """Run over stdio, or over streamable HTTP (needs OPENWAF_API_TOKEN)."""
    if transport == "stdio":
        build(lambda: Service(settings, interface="mcp")).run("stdio")
        return
    token = settings.api_token()
    if len(token) < MIN_TOKEN_LENGTH:
        raise SystemExit(
            f"MCP over HTTP needs a token of at least {MIN_TOKEN_LENGTH} characters: set OPENWAF_API_TOKEN "
            "(or OPENWAF_API_TOKEN_FILE)"
        )
    settings.mcp_host = host or settings.mcp_host
    uvicorn.run(
        http_app(token, settings),
        host=settings.mcp_host,
        port=port or settings.mcp_port,
        log_level="warning",
        proxy_headers=False,  # the client address is the peer, never X-Forwarded-For
    )
