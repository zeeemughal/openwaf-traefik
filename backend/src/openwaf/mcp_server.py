# SPDX-License-Identifier: Apache-2.0
"""MCP server (official `mcp` Python SDK): the CLI's operations as tools for AI assistants.

Read-only tools are annotated readOnlyHint=true. Tools that change the WAF are annotated readOnlyHint=false and
destructiveHint=true, so MCP clients ask the user before calling them. Every change is written to the audit trail
with interface "mcp".

Transports:
  stdio            `openwaf mcp` (e.g. `docker exec -i openwaf-backend openwaf mcp`) - no network port
  streamable HTTP  `openwaf mcp --transport http` or `openwaf serve --mcp-http`: path /mcp, bearer token required
"""

from __future__ import annotations

import hmac
import os
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations

from .config import ConfigError
from .generator import GenerateError
from .service import OpError, Service

READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
READ_NET = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)
CHANGE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)
CHANGE_NET = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True)

INSTRUCTIONS = """OpenWAF for Traefik: a web application firewall (OWASP ModSecurity Core Rule Set) in front of the sites
on a Traefik entrypoint. Sites are identified by their host name. Typical workflow for a false positive: `logs` ->
`explain` an event -> `exclusion_add` with the narrowest scope (site + path + target). Changing tools apply the rules
immediately; if the engine rejects them, the previous rules are restored and the tool reports the error."""


def _svc(actor="") -> Service:
    return Service(interface="mcp", actor=actor)


def _run(fn, *args, **kwargs) -> dict:
    """Anticipated failures go back to the model as a tool error with the reason (not as a crash)."""
    try:
        return fn(*args, **kwargs)
    except OpError as e:
        raise ToolError(f"{e} | details: {e.result}") from None
    except ConfigError as e:
        raise ToolError("invalid config (openwaf.yml): " + "; ".join(e.errors)) from None
    except (GenerateError, ValueError, OSError) as e:
        raise ToolError(str(e)) from None


def build(service_factory=_svc) -> MCPServer:
    mcp = MCPServer(name="openwaf", title="OpenWAF for Traefik", instructions=INSTRUCTIONS)
    S = service_factory

    # ---------------- read-only ----------------
    @mcp.tool(annotations=READ)
    def status() -> dict[str, Any]:
        """Engine reload status, global mode, per-site modes, list and log statistics, and whether the rules in the
        engine match the config."""
        return _run(S().status)

    @mcp.tool(annotations=READ)
    def validate(yaml_text: str = "") -> dict[str, Any]:
        """Validate the current openwaf.yml, or the given YAML text, and the rules generated from it (nothing is
        changed)."""
        return _run(S().validate, yaml_text or None)

    @mcp.tool(annotations=READ)
    def show_config() -> dict[str, Any]:
        """The effective configuration (openwaf.yml with all defaults)."""
        return _run(S().show_config)

    @mcp.tool(annotations=READ_NET)
    def sites() -> dict[str, Any]:
        """Sites with settings, plus hosts discovered from the Traefik API and the mode each one is in."""
        return _run(S().sites)

    @mcp.tool(annotations=READ)
    def logs(
        site: str = "",
        ip: str = "",
        action: Literal["attacks", "blocked", "monitored", "logged", "all"] = "attacks",
        rule_id: str = "",
        hours: float = 24,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Recent WAF events, newest first. Filter by host, client IP, action and rule id."""
        import time

        since = int(time.time() - hours * 3600) if hours else 0
        return {
            "events": _run(
                S().logs, site=site, ip=ip, action=action, rule_id=rule_id, since=since, limit=min(limit, 500)
            )
        }

    @mcp.tool(annotations=READ)
    def explain(key: str) -> dict[str, Any]:
        """Explain an event (ModSecurity unique id or event number from `logs`) - matched rules, matched data and a
        suggested exclusion - or an IP address (country, list membership, recent events)."""
        return _run(S().explain, key)

    @mcp.tool(annotations=READ)
    def audit_trail(n: int = 50) -> dict[str, Any]:
        """Recent changes made through the CLI, MCP or REST API (who, what, when, result)."""
        return {"entries": _run(S().audit_trail, n)}

    @mcp.tool(annotations=READ_NET)
    def test_protection(url: str = "", host: str = "") -> dict[str, Any]:
        """Canary: send a harmless fake SQL injection through Traefik; ok=true means it was blocked (HTTP 403)."""
        return _run(S().canary, url, host)

    # ---------------- changes ----------------
    @mcp.tool(annotations=CHANGE)
    def apply() -> dict[str, Any]:
        """Generate the rules from openwaf.yml and load them into the engine (previous rules restored on failure)."""
        return _run(S().apply)

    @mcp.tool(annotations=CHANGE)
    def site_set(
        host: str,
        mode: Literal["monitor", "block", "off", "inherit"] | None = None,
        paranoia: int | None = None,
        inbound_threshold: int | None = None,
    ) -> dict[str, Any]:
        """Set a site's (host's) mode - monitor (log only), block, off (no WAF) or inherit - and optionally its
        paranoia level (1-4, 0 = inherit) and inbound anomaly threshold (0 = inherit). Applies immediately."""
        return _run(S().site_set, host, mode, paranoia, inbound_threshold)

    @mcp.tool(annotations=CHANGE)
    def site_remove(host: str) -> dict[str, Any]:
        """Remove a host's own settings; it then follows the global settings. Applies immediately."""
        return _run(S().site_remove, host)

    @mcp.tool(annotations=CHANGE)
    def mode_set(mode: Literal["monitor", "block"]) -> dict[str, Any]:
        """Set the global mode: monitor (log only) or block. Applies immediately."""
        return _run(S().set_mode, mode)

    @mcp.tool(annotations=CHANGE)
    def ip_list(list_name: Literal["allow", "block"], op: Literal["add", "del"], ip: str) -> dict[str, Any]:
        """Add an IP / CIDR to or remove it from the global allow list (bypasses the WAF entirely) or block list.
        Applies immediately."""
        return _run(S().ip, list_name, op, ip)

    @mcp.tool(annotations=CHANGE)
    def exclusion_add(
        rules: str,
        site: str = "",
        path: str = "",
        match: Literal["prefix", "exact", "regex"] = "prefix",
        target: str = "",
        comment: str = "",
    ) -> dict[str, Any]:
        """Add a rule exclusion for a false positive. rules: ids, ranges or tag:..., comma separated. Narrow it down
        with site (host), path and target (e.g. ARGS:comment) whenever possible. Applies immediately."""
        return _run(S().exclusion_add, rules, site, path, match, target, comment)

    @mcp.tool(annotations=CHANGE)
    def exclusion_remove(index: int) -> dict[str, Any]:
        """Remove exclusion number `index` (see show_config.exclusions). Applies immediately."""
        return _run(S().exclusion_remove, index)

    @mcp.tool(annotations=CHANGE)
    def custom_rules_set(rules: str) -> dict[str, Any]:
        """Replace the custom ModSecurity rules (SecRule/SecAction/SecMarker/SecRuleRemove*/SecRuleUpdate* only; ids
        1-99999 or 1000000-3999999). Applies immediately; rejected rules are rolled back."""
        return _run(S().custom_rules_set, rules)

    @mcp.tool(annotations=CHANGE_NET)
    def lists_update(names: list[str] | None = None, force: bool = False) -> dict[str, Any]:
        """Download country / Tor / VPN / datacenter / crawler / iCloud relay lists (default: the ones the config
        uses) and re-apply the rules if they changed."""
        return _run(S().lists_update, names, force)

    return mcp


class BearerAuth:
    """Pure ASGI middleware: every HTTP request needs `Authorization: Bearer <token>` (constant-time compare)."""

    def __init__(self, app, token: str):
        if not token:
            raise ValueError("a token is required")
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            auth = dict(scope.get("headers") or []).get(b"authorization", b"")
            ok = auth[:7].lower() == b"bearer " and hmac.compare_digest(auth[7:].strip(), self.token)
            if not ok:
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


def http_app(token: str, host: str = "127.0.0.1", mcp: MCPServer | None = None):
    """Streamable HTTP app at /mcp behind bearer auth."""
    mcp = mcp or build()
    allowed = [h.strip() for h in os.environ.get("OPENWAF_MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    security = TransportSecuritySettings(allowed_hosts=allowed, allowed_origins=[]) if allowed else None
    app = mcp.streamable_http_app(host=host, transport_security=security)
    return BearerAuth(app, token)


def run(transport="stdio", host="127.0.0.1", port=8081):
    if transport == "stdio":
        build().run("stdio")
        return
    import uvicorn

    from .settings import api_token

    token = api_token()
    if not token:
        raise SystemExit("MCP over HTTP needs a token: set OPENWAF_API_TOKEN (or OPENWAF_API_TOKEN_FILE)")
    uvicorn.run(http_app(token, host), host=host, port=port, log_level="warning")
